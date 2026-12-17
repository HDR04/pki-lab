#!/usr/bin/env python3

import argparse
import configparser
import errno
import hashlib
import inspect
import ipaddress
import os
import re
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent

PKI_DIR = Path("/root/pki")
CONFIG_DIR = Path("/etc/pki-lab/root-ca")
ROOT_CONFIGS = SCRIPT_DIR / "configs" / "root-ca"

INTERMEDIATE_CONFIG_DIR = Path("/etc/pki-lab/intermediate-ca")
INTERMEDIATE_CONFIGS = SCRIPT_DIR / "configs" / "intermediate-ca"

# Endentity: has no CA database and no CA signing config.
# NOTE: The endentity used for the demo is a TLS server. Other end entities
# (e.g. clients) may be added later with different requirements (subject,
# SAN type, key usages), so server-specific choices below are marked.
ENDENTITY_CONFIG_DIR = Path("/etc/pki-lab/endentity")
ENDENTITY_CONFIGS = SCRIPT_DIR / "configs" / "endentity"
EXAMPLE_ENDENTITY_IP = ipaddress.ip_address("192.168.1.100")
# TLS-server specific: other end entities will need their own subject.
ENDENTITY_SUBJECT = "/CN=PKI Lab Server/O=PKI Lab"
# Extension section in the Intermediate CA's openssl.cnf used for end-entity
# certificates. TLS-server specific; must exist in that file.
ENDENTITY_EXTENSIONS = "server_cert"

CONFIGS = {
    "root": CONFIG_DIR / "role.conf",
    "intermediate": INTERMEDIATE_CONFIG_DIR / "role.conf",
    "endentity": ENDENTITY_CONFIG_DIR / "role.conf",
}

# Directories holding sensitive material; must be mode 0700.
PRIVATE_DIRS = (PKI_DIR, PKI_DIR / "private", PKI_DIR / "database")


# --------------------------------------------------------------------------
# OpenSSL command recording
# --------------------------------------------------------------------------
# Every openssl call goes through run_openssl(), so the operation traces show
# the commands that were really executed, not a separate description.

EXECUTED_OPENSSL = []
REDACTED = "<redacted>"
SECRET_FLAGS = {"pass", "passin", "passout", "passwd", "password",
                "srvpass", "keypass", "certpass"}
SECRET_PREFIXES = ("pass:", "env:", "fd:", "file:")


def run_openssl(command, check=False, **kwargs):
    """subprocess.run() that records the command and its exit code."""
    result = subprocess.run(command, **kwargs)
    EXECUTED_OPENSSL.append(([str(part) for part in command],
                             result.returncode))
    if check and result.returncode != 0:
        raise subprocess.CalledProcessError(
            result.returncode, command, result.stdout, result.stderr)
    return result


def redact_command(command):
    """Hide password values: '-passin X', '-passin=X' and '--passin=X'."""
    redacted, hide = [], False
    for part in command:
        flag, equals, _ = part.partition("=")
        is_secret_flag = flag.startswith("-") and flag.lstrip("-") in SECRET_FLAGS
        if hide or part.startswith(SECRET_PREFIXES):
            redacted.append(REDACTED)
            hide = False
        elif is_secret_flag and equals:
            redacted.append(f"{flag}={REDACTED}")
        else:
            redacted.append(part)
            hide = is_secret_flag
    return redacted


# --------------------------------------------------------------------------
# Generic helpers
# --------------------------------------------------------------------------

def err(message, sep=": "):
    """Print an error. sep=' ' gives the 'Error <doing x>: ...' style."""
    print(f"Error{sep}{message}", file=sys.stderr)


def discard(*paths):
    """Remove temporary files, ignoring ones already gone (or moved)."""
    for path in paths:
        if path:
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass


def make_temp(prefix, directory):
    fd, path = tempfile.mkstemp(prefix=prefix, dir=directory)
    os.close(fd)
    return path


def run_guarded(action, failed, context, temps):
    """Run action() translating failures into exit code 1.

    Files listed in temps are always removed afterwards; files that were
    already moved into place no longer exist, so removal is a no-op.
    """
    try:
        return action()
    except subprocess.CalledProcessError as error:
        err(f"{failed} (exit code {error.returncode}).")
    except KeyboardInterrupt:
        print("\nOperation interrupted.", file=sys.stderr)
    except OSError as error:
        err(f"{context}: {error}", sep=" ")
    finally:
        discard(*temps)
    return 1


def read_role_config(path):
    """Return (role, error)."""
    config = configparser.ConfigParser()

    try:
        with path.open() as file:
            config.read_file(file)
    except (OSError, configparser.Error) as error:
        return None, f"{path}: {error}"

    for section in config.sections():
        if section.strip().lower() == "pki":
            role = config.get(section, "role", fallback=None)
            if role:
                return role.strip(), None
            return None, f"{path}: missing 'role' in [{section}]"

    return None, f"{path}: missing [pki] section"


def role_problem(path, expected):
    """Return an error string if the role file is invalid or mismatched."""
    role, problem = read_role_config(path)
    if problem or role != expected:
        return problem or f"expected role {expected}, found {role!r}"
    return None


def require_root():
    if os.geteuid() != 0:
        err("this operation requires root privileges.")
        return False
    return True


def require_host(name):
    if socket.gethostname() != name:
        err(f"this operation must run on the {name} VM.")
        return False
    return True


def require_root_ca():
    return require_host("root-ca")


def require_intermediate_ca():
    return require_host("intermediate-ca")


def confirm_overwrite(paths, yes=False):
    """Confirm replacement of existing files; --yes skips the prompt."""
    print("The following existing files will be overwritten:")
    for path in paths:
        print(f"  {path}")

    if yes:
        print("--yes supplied: skipping confirmation.")
        return True

    try:
        answer = input("Type 'yes' to continue: ")
    except (EOFError, KeyboardInterrupt):
        print("\nOperation cancelled.")
        return False

    if answer != "yes":
        print("Operation cancelled.")
        return False

    return True


def collect_existing(paths):
    """Return the existing regular files among paths, or None on error."""
    existing = []
    for path in paths:
        if path.is_symlink():
            err(f"refusing to overwrite symlink: {path}")
            return None
        if path.exists():
            if not path.is_file():
                err(f"output is not a regular file: {path}")
                return None
            existing.append(path)
    return existing


def existing_pair(paths, force, partial_msg, refuse_msg):
    """Existing key/cert-style outputs, or None if they block the run.

    Existing outputs are replaced only with --force, and a half-present
    pair must be repaired manually.
    """
    existing = collect_existing(paths)
    if existing is None:
        return None
    if existing and len(existing) != len(paths):
        err(partial_msg)
        return None
    if existing and not force:
        err(refuse_msg)
        return None
    return existing


def verify_csr(csr):
    return run_openssl(
        ["openssl", "req", "-verify", "-noout", "-in", str(csr)],
        capture_output=True, text=True,
    )


def csr_subject(csr):
    return run_openssl(
        ["openssl", "req", "-in", str(csr), "-noout",
         "-subject", "-nameopt", "RFC2253"],
        capture_output=True, text=True, check=True,
    ).stdout.strip()


def generate_encrypted_key(out_path):
    """Generate an encrypted RSA-4096 key (prompts for a passphrase)."""
    run_openssl(
        ["openssl", "genpkey", "-algorithm", "RSA", "-aes-256-cbc",
         "-pkeyopt", "rsa_keygen_bits:4096", "-out", out_path],
        check=True,
    )
    os.chmod(out_path, 0o600)


# --------------------------------------------------------------------------
# Workspace validation
# --------------------------------------------------------------------------

def first_symlink(paths):
    for path in paths:
        if path.is_symlink():
            return f"symlink not allowed: {path}"
    return None


def check_private_modes_and_serial():
    for path in PRIVATE_DIRS:
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode != 0o700:
            return f"insecure permissions {oct(mode)} on {path} (want 0o700)"

    if not (PKI_DIR / "database" / "serial").read_text().strip():
        return "serial file is empty"

    return None


def validate_root_workspace(require_ca=False):
    """Return an error string, or None if the Root CA workspace is valid."""
    other_dirs = [PKI_DIR / "certs", PKI_DIR / "crl", PKI_DIR / "newcerts"]
    ca_files = [PKI_DIR / "private" / "ca.key", PKI_DIR / "certs" / "ca.crt"]
    files = [
        CONFIG_DIR / "openssl.cnf",
        CONFIG_DIR / "role.conf",
        PKI_DIR / "database" / "index.txt",
        PKI_DIR / "database" / "serial",
    ]
    if require_ca:
        files += ca_files

    problem = first_symlink([*PRIVATE_DIRS, *other_dirs, *files])
    if problem:
        return problem

    for path in [*PRIVATE_DIRS, *other_dirs]:
        if not path.exists():
            return f"missing directory: {path}. Run 'root init' first."
        if not path.is_dir():
            return f"not a directory: {path}"

    for path in files:
        if not path.exists():
            hint = "root gencert" if path in ca_files else "root init"
            return f"missing file: {path}. Run '{hint}' first."
        if not path.is_file():
            return f"not a regular file: {path}"

    return check_private_modes_and_serial()


def validate_intermediate_workspace():
    """Return an error string, or None if the workspace is valid."""
    other_dirs = [PKI_DIR / name
                  for name in ("certs", "crl", "csr", "newcerts")]
    files = [PKI_DIR / "database" / "index.txt",
             PKI_DIR / "database" / "serial"]

    problem = first_symlink([*PRIVATE_DIRS, *other_dirs, *files])
    if problem:
        return problem

    for path in [*PRIVATE_DIRS, *other_dirs]:
        if not path.is_dir():
            return f"missing directory: {path}"

    for path in files:
        if not path.is_file():
            return f"missing file: {path}"

    return check_private_modes_and_serial()


def root_preflight(require_ca=False):
    """Common checks for Root CA operations that need an initialized CA."""
    if not require_root() or not require_root_ca():
        return False

    problem = (validate_root_workspace(require_ca)
               or role_problem(CONFIG_DIR / "role.conf", "root"))
    if problem:
        err(problem)
        return False

    return True


# --------------------------------------------------------------------------
# Role / environment detection
# --------------------------------------------------------------------------

# NOTE: The endentity role is detected from its config only (no hostname rule).
# Each role is validated separately: the endentity must never be required to
# have CA database files or CA signing configuration.
# NOTE: The only endentity today is the demo TLS server. Other end entities
# (e.g. clients) would need their own role name or a type setting here.
def detect_role():
    detected = {"root-ca": "root",
                "intermediate-ca": "intermediate"}.get(socket.gethostname())
    if detected:
        return detected, "hostname", None

    config_roles = []

    for role, path in CONFIGS.items():
        if not path.is_file():
            continue

        configured_role, problem = read_role_config(path)

        if problem or configured_role != role:
            return None, None, problem or f"Invalid role configuration: {path}"

        config_roles.append(role)

    if len(config_roles) == 1:
        return config_roles[0], "config", None

    if len(config_roles) > 1:
        return None, None, "Multiple role configurations found"

    # No role configuration at all: "unknown" is a valid result, and no
    # Root, Intermediate or Endentity requirements apply to it.
    return "unknown", None, None


def environment_state():
    """Detect the role and sanity-check it (no printing).

    Returns a dict: hostname, role, source, error, ip (endentity only).
    """
    hostname = socket.gethostname()
    role, source, error = detect_role()

    # A hostname match alone is not proof of a healthy setup.
    if not error and source == "hostname":
        config_path = CONFIGS[role]
        if not config_path.is_file():
            error = f"not initialized: missing {config_path} (run '{role} init')"
        else:
            configured, problem = read_role_config(config_path)
            if problem:
                error = problem
            elif configured != role:
                error = f"{config_path} declares {configured!r}, expected {role!r}"

    endentity_ip = None
    if not error and role == "endentity":
        endentity_ip, error = read_endentity_ip(CONFIGS["endentity"])

    return {"hostname": hostname, "role": role, "source": source,
            "error": error, "ip": endentity_ip}


# --------------------------------------------------------------------------
# Shared init helpers
# --------------------------------------------------------------------------

def validate_templates(templates_dir, role_name,
                       names=("openssl.cnf", "role.conf")):
    """Return the template paths if valid, else print an error -> None."""
    required = [templates_dir / name for name in names]

    for path in required:
        if not path.is_file():
            err(f"missing configuration template: {path}")
            return None

    role, problem = read_role_config(templates_dir / "role.conf")

    if problem:
        err(problem)
        return None

    if role != role_name:
        err(f"expected role '{role_name}', found {role!r}")
        return None

    return required


# NOTE: The destination config directory itself is not explicitly checked
# for symlinks before files are deployed.
def deploy_configs(required, config_dir, role_name, force, yes):
    """Copy templates into config_dir (may raise OSError). Returns success."""
    if config_dir.is_symlink():
        err(f"refusing to use symlink: {config_dir}")
        return False

    config_dir.mkdir(parents=True, exist_ok=True)

    overwrite = []
    for source in required:
        destination = config_dir / source.name

        if destination.is_symlink():
            err(f"refusing to replace symlink: {destination}")
            return False

        if destination.exists():
            if not destination.is_file():
                err(f"config destination is not a regular file: {destination}")
                return False
            if force:
                overwrite.append(destination)
            else:
                print(f"Keeping existing configuration: {destination}")

    if overwrite and not confirm_overwrite(overwrite, yes):
        return False

    for source in required:
        destination = config_dir / source.name

        if destination.exists() and not force:
            continue

        shutil.copy2(source, destination)
        action = "Updated" if destination in overwrite else "Installed"
        print(f"{action} configuration: {destination}")

    deployed_role, problem = read_role_config(config_dir / "role.conf")

    if problem:
        err(f"deployed configuration: {problem}")
        return False

    if deployed_role != role_name:
        err(f"expected deployed role '{role_name}', found {deployed_role!r}")
        return False

    return True


def workspace_dirs_safe(names):
    """Refuse symlinked or non-directory workspace paths (before changes)."""
    for path in [PKI_DIR] + [PKI_DIR / name for name in names]:
        if path.is_symlink():
            err(f"refusing to use symlink: {path}")
            return False
        if path.exists() and not path.is_dir():
            err(f"not a directory: {path}")
            return False
    return True


def init_database():
    """Create index/serial without overwriting existing data.

    Return an error string, or None on success.
    """
    index = PKI_DIR / "database" / "index.txt"
    serial = PKI_DIR / "database" / "serial"

    for path in (index, serial):
        if path.is_symlink():
            return f"refusing to write through symlink: {path}"

    index.touch(exist_ok=True)

    if not serial.exists():
        serial.write_text("1000\n")

    return None


# --------------------------------------------------------------------------
# Root CA
# --------------------------------------------------------------------------

def init_root(force=False, yes=False):
    if not require_root() or not require_root_ca():
        return 1

    required = validate_templates(ROOT_CONFIGS, "root")
    if required is None:
        return 1

    # Refuse unsafe workspace paths before changing anything.
    if not workspace_dirs_safe(("private", "certs", "crl", "newcerts",
                                "database")):
        return 1

    try:
        if not deploy_configs(required, CONFIG_DIR, "root", force, yes):
            return 1

        for name in ("private", "certs", "crl", "newcerts", "database"):
            (PKI_DIR / name).mkdir(parents=True, exist_ok=True)

        for path in PRIVATE_DIRS:
            os.chmod(path, 0o700)

        problem = init_database()
        if problem:
            err(problem)
            return 1

        problem = validate_root_workspace()
        if problem:
            err(f"workspace validation failed: {problem}")
            return 1

        print("Root CA workspace initialized.")
        return 0

    except OSError as error:
        err(f"initializing Root CA: {error}", sep=" ")
        return 1


def generate_root_cert(force=False, yes=False):
    if not root_preflight():
        return 1

    key_path = PKI_DIR / "private" / "ca.key"
    cert_path = PKI_DIR / "certs" / "ca.crt"
    config_path = CONFIG_DIR / "openssl.cnf"

    existing = existing_pair(
        (key_path, cert_path), force,
        "only one Root CA output exists. "
        "Resolve the incomplete key/certificate pair manually.",
        "refusing to overwrite existing Root CA key/certificate. "
        "Use --force to replace them.",
    )
    if existing is None:
        return 1

    if existing:
        index = PKI_DIR / "database" / "index.txt"
        if (PKI_DIR / "certs" / "intermediate-ca.crt").exists() \
                or index.stat().st_size > 0:
            print("Warning: certificates issued by the old Root CA key will "
                  "not validate against the new one. CA database entries are "
                  "kept and nothing is revoked.")
        if not confirm_overwrite(existing, yes):
            return 1

    temps = []

    def build():
        temp_key = make_temp(".ca-key-", key_path.parent)
        temps.append(temp_key)
        temp_cert = make_temp(".ca-cert-", cert_path.parent)
        temps.append(temp_cert)

        print("Generating encrypted Root CA private key...")
        generate_encrypted_key(temp_key)

        print("Generating self-signed Root CA certificate...")
        run_openssl(
            ["openssl", "req", "-config", str(config_path),
             "-key", temp_key, "-new", "-x509", "-days", "3650",
             "-sha256", "-extensions", "v3_ca", "-out", temp_cert],
            check=True,
        )
        os.chmod(temp_cert, 0o644)

        # NOTE: Installing the key and certificate is not transactional.
        # If the second replacement fails, the workspace may contain an
        # incomplete pair.
        os.replace(temp_key, key_path)
        os.replace(temp_cert, cert_path)

        print("Root CA certificate generated successfully.")
        print(f"Private key : {key_path}")
        print(f"Certificate : {cert_path}")
        return 0

    return run_guarded(build, "OpenSSL command failed",
                       "generating Root CA certificate", temps)


FALLBACK_DIR = "/tmp"
ALLOWED_HOSTS = ("root-ca", "intermediate-ca", "server", "client")
HOSTS_FILE = Path("/etc/hosts")
# Never prompt and never hang: key-based SSH login is required.
SSH_OPTIONS = ("-o", "BatchMode=yes", "-o", "ConnectTimeout=10")


def ssh(host, command):
    return subprocess.run(["ssh", *SSH_OPTIONS, host, command],
                          capture_output=True, text=True)


def hosts_file_address(host):
    """Return the IP address /etc/hosts gives to host, or None."""
    try:
        lines = HOSTS_FILE.read_text().splitlines()
    except OSError:
        return None

    for line in lines:
        fields = line.split("#", 1)[0].split()
        if len(fields) < 2 or host.lower() not in (
                name.lower() for name in fields[1:]):
            continue
        try:
            return ipaddress.ip_address(fields[0])
        except ValueError:
            continue
    return None


def remote_priv(host):
    """Return (prefix, error): how to run privileged commands on the host.

    '' when the SSH user is root, 'sudo -n ' with passwordless sudo, None
    when neither is available. error is set only if SSH itself fails.
    """
    result = ssh(host, "id -u")
    if result.returncode != 0:
        return None, (f"cannot connect to {host} over SSH (key-based login "
                      f"is required, no password prompt): "
                      f"{result.stderr.strip()}")
    if result.stdout.strip() == "0":
        return "", None
    if ssh(host, "sudo -n true").returncode == 0:
        return "sudo -n ", None
    return None, None


def ssh_lost(result, host, action):
    """Error text if SSH itself failed (exit code 255), else None."""
    if result.returncode == 255:
        return f"SSH to {host} failed while {action}: {result.stderr.strip()}"
    return None


def remote_dir(host, priv, config, subdir, default_base=None):
    """Return (directory, problem, error) for the recipient's <dir>/<subdir>.

    'dir' is read from the recipient's configuration file over SSH.
    error is set when SSH fails or the configuration cannot be read: the
    caller must stop, since that is not the same as a missing directory.
    Otherwise problem is None when directory is usable, or says why /tmp
    must be used (directory is then the intended location, None if unknown).
    """
    if priv is None:
        return None, ("the SSH user on the recipient is not root and has no "
                      "passwordless sudo"), None

    quoted_config = shlex.quote(str(config))
    script = shlex.quote("/^[[:space:]]*dir[[:space:]]*=/"
                         "{s/^[[:space:]]*dir[[:space:]]*=[[:space:]]*//p;q;}")
    result = ssh(host, f"{priv}sed -n {script} {quoted_config}")

    base = ""
    if result.returncode == 0:
        base = result.stdout.strip().split("#")[0].strip()
    else:
        lost = ssh_lost(result, host, f"reading {config}")
        if lost:
            return None, None, lost
        exists = ssh(host, f"{priv}test -e {quoted_config}")
        lost = ssh_lost(exists, host, f"looking for {config}")
        if lost:
            return None, None, lost
        if exists.returncode == 0:
            return None, None, (f"cannot read {host}:{config}: "
                                f"{result.stderr.strip()}")
        # The configuration file really is absent: same as no 'dir' setting.

    if not re.fullmatch(r"/[\w./-]+", base):
        base = default_base
    if not base:
        return None, f"no 'dir' setting could be read from {host}:{config}", None

    directory = f"{base.rstrip('/')}/{subdir}"
    quoted = shlex.quote(directory)
    check = ssh(host, f"{priv}test -d {quoted} && {priv}test -w {quoted}")
    lost = ssh_lost(check, host, f"checking {directory}")
    if lost:
        return None, None, lost
    if check.returncode != 0:
        return directory, (f"{directory} does not exist or is not writable "
                           f"on {host}"), None
    return directory, None, None


def prepare_transfer(host, filename, config, subdir, force, yes,
                     default_base=None):
    """Check the recipient before any work. Return the target or None."""
    if host not in ALLOWED_HOSTS:
        err(f"invalid host {host!r}; use one of: {', '.join(ALLOWED_HOSTS)}.")
        return None

    if hosts_file_address(host) is None:
        err(f"{host} is not in {HOSTS_FILE}; add a line such as "
            f"'<ip-address> {host}'.")
        return None

    for tool in ("ssh", "scp"):
        if not shutil.which(tool):
            err(f"{tool} is not installed.")
            return None

    priv, error = remote_priv(host)
    if error:
        err(error)
        return None

    intended, problem, error = remote_dir(host, priv, config, subdir,
                                          default_base)
    if error:
        err(error)
        return None
    fallback = problem is not None
    directory = FALLBACK_DIR if fallback else intended
    run = "" if fallback else priv
    path = f"{directory}/{filename}"

    if fallback:
        print(f"Warning: {problem}. The file will be placed in "
              f"{FALLBACK_DIR} and must be moved into place manually.")

    quoted = shlex.quote(path)
    if ssh(host, f"{run}test -e {quoted} || "
                 f"{run}test -L {quoted}").returncode == 0:
        if ssh(host, f"{run}test -f {quoted} && "
                     f"! {run}test -L {quoted}").returncode != 0:
            err(f"{host}:{path} exists and is not a regular file; "
                "refusing to replace it.")
            return None
        if not force:
            err(f"refusing to overwrite {host}:{path}. "
                "Use --force to replace it.")
            return None
        if not confirm_overwrite([f"{host}:{path}"], yes):
            return None

    return {"host": host, "dir": directory, "path": path, "run": run,
            "fallback": fallback,
            "intended": f"{intended}/{filename}" if intended else None}


def install_command(tmp, directory, name, run):
    """Remote command that puts the uploaded file in place."""
    quote = shlex.quote
    final = f"{directory}/{name}"
    if directory == FALLBACK_DIR:
        return f"chmod 0644 {quote(tmp)} && mv -f {quote(tmp)} {quote(final)}"

    part = f"{directory}/.{name}.part"
    inner = (f"install -m 0644 -o root -g root {quote(tmp)} {quote(part)} "
             f"&& mv -f {quote(part)} {quote(final)} "
             f"|| {{ rm -f {quote(part)}; false; }}")
    return f"{run}sh -c {quote(inner)}"


def remote_sha256(host, run, path):
    """SHA-256 of a remote file, or None if it cannot be read."""
    result = ssh(host, f"{run}sha256sum {shlex.quote(path)}")
    fields = result.stdout.split()
    if result.returncode != 0 or not fields:
        return None
    return fields[0]


def send_file(path, target, verb):
    """Send one CSR or certificate (never a private key).

    The file is uploaded to a temporary name as the SSH user, checked,
    then installed with root ownership and renamed into place, so the
    destination never holds a partial file.
    """
    host = target["host"]
    local_note = f"The file was {verb} and is available locally: {path}"

    try:
        data = Path(path).read_bytes()
        in_private_dir = (PKI_DIR / "private") in Path(path).resolve().parents
    except OSError as error:
        err(f"cannot read {path}: {error}")
        return 1
    if Path(path).suffix == ".key" or in_private_dir or b"PRIVATE KEY" in data:
        err(f"refusing to send a private key: {path}")
        return 1
    expected = hashlib.sha256(data).hexdigest()

    made = ssh(host, f"mktemp {FALLBACK_DIR}/.pki-lab-XXXXXX")
    if made.returncode != 0:
        err(f"cannot create a temporary file on {host}: "
            f"{made.stderr.strip()}. {local_note}")
        return 1
    tmp = made.stdout.strip()
    if not tmp.startswith(f"{FALLBACK_DIR}/.pki-lab-"):
        err(f"{host} returned no usable temporary file name "
            f"({tmp!r}). {local_note}")
        return 1

    try:
        copy = subprocess.run(["scp", *SSH_OPTIONS, str(path),
                               f"{host}:{tmp}"])
        if copy.returncode != 0:
            err(f"transfer to {host} failed (exit code {copy.returncode}). "
                f"{local_note}")
            return 1

        if remote_sha256(host, "", tmp) != expected:
            err(f"the file uploaded to {host} is incomplete or corrupted "
                f"(checksum mismatch). {local_note}")
            return 1

        name = target["path"].rpartition("/")[2]
        result = ssh(host, install_command(tmp, target["dir"], name,
                                           target["run"]))
        if result.returncode != 0:
            err(f"installation on {host} failed: {result.stderr.strip()}. "
                f"{local_note}")
            return 1

        if remote_sha256(host, target["run"], target["path"]) != expected:
            err(f"{host}:{target['path']} is missing or does not match the "
                f"local file after installation. {local_note}")
            return 1
    finally:
        ssh(host, f"rm -f {shlex.quote(tmp)}")

    if target["fallback"]:
        place = target["intended"] or (
            "the certificate/CSR directory of the PKI workspace")
        print(f"Copied: {host}:{target['path']}")
        print(f"Warning: NOT installed in the configured directory. Manual "
              f"placement required: move it to {place} on {host}.")
    else:
        print(f"Installed: {host}:{target['path']}")
    return 0


def sign_intermediate_csr(csr, force=False, yes=False, send_to=None):
    if not root_preflight(require_ca=True):
        return 1

    csr_path = Path(csr)
    config_path = CONFIG_DIR / "openssl.cnf"
    certs_dir = PKI_DIR / "certs"
    output_path = certs_dir / "intermediate-ca.crt"

    # Validate the CSR.
    if csr_path.is_symlink():
        err(f"refusing to use symlink: {csr_path}")
        return 1
    if not csr_path.exists():
        err(f"CSR not found: {csr_path}")
        return 1
    if not csr_path.is_file():
        err(f"CSR is not a regular file: {csr_path}")
        return 1

    try:
        verify = verify_csr(csr_path)
        if verify.returncode != 0:
            err(f"invalid CSR or signature: {csr_path}")
            if verify.stderr.strip():
                print(verify.stderr.strip(), file=sys.stderr)
            return 1

        subject = csr_subject(csr_path)
    except subprocess.CalledProcessError as error:
        err(f"unable to read CSR subject: {error.stderr.strip()}")
        return 1
    except OSError as error:
        err(f"unable to run openssl: {error}")
        return 1

    print("CSR signature: OK")
    print(subject)

    # Handle the output path.
    existing = collect_existing((output_path,))
    if existing is None:
        return 1

    if existing:
        if not force:
            err(f"refusing to overwrite existing certificate: "
                f"{output_path}. Use --force to replace it.")
            return 1
        if not confirm_overwrite(existing, yes):
            return 1
        print("Note: --force replaces the file only; existing CA database "
              "entries are kept and nothing is revoked.")

    target = None
    if send_to:
        target = prepare_transfer(
            send_to, output_path.name,
            INTERMEDIATE_CONFIG_DIR / "openssl.cnf", "certs", force, yes)
        if target is None:
            return 1

    temps = []

    def sign():
        temp_cert = make_temp(".intermediate-", certs_dir)
        temps.append(temp_cert)

        command = [
            "openssl", "ca", "-config", str(config_path),
            "-name", "CA_default", "-extensions", "v3_intermediate_ca",
            "-in", str(csr_path), "-out", temp_cert,
            "-notext", "-md", "sha256",
        ]
        if yes:
            command.append("-batch")

        print("Signing CSR with the Root CA (passphrase required)...")
        run_openssl(command, check=True)

        # If signing was declined at the prompt, OpenSSL may still exit 0
        # without writing a certificate.
        check = run_openssl(
            ["openssl", "x509", "-in", temp_cert, "-noout"],
            capture_output=True,
        )
        if check.returncode != 0:
            err("no certificate was issued (signing declined?).")
            return 1

        os.chmod(temp_cert, 0o644)
        os.replace(temp_cert, output_path)

        print("Intermediate CA certificate issued.")
        print(f"Certificate : {output_path}")
        if target:
            return send_file(output_path, target, "issued")
        return 0

    return run_guarded(sign, "OpenSSL signing failed", "signing CSR", temps)


def uninstall_ca(label, targets, yes=False):
    """Remove a CA's config and workspace directories after confirmation."""
    # Validate target paths before deletion.
    for target in targets:
        if target.is_symlink():
            err(f"refusing to remove symlink: {target}")
            return 1

        parent = target.parent

        if not parent.exists() and not parent.is_symlink():
            continue  # nothing to remove; reported as "Not found" below

        if parent.is_symlink() or not parent.is_dir():
            err(f"invalid parent directory: {parent}")
            return 1

    print("The following directories will be permanently removed:")
    for target in targets:
        print(f"  {target}")

    print("\nThis includes private keys, certificates and CA database data.")

    if not yes:
        try:
            answer = input("\nType 'yes' to continue: ")
        except (EOFError, KeyboardInterrupt):
            print("\nUninstall cancelled.")
            return 1

        if answer != "yes":
            print("Uninstall cancelled.")
            return 1
    else:
        print("\n--yes supplied: skipping confirmation.")

    try:
        for target in targets:
            if target.is_symlink():
                raise OSError(f"Target became a symlink: {target}")

            if target.exists():
                if not target.is_dir():
                    raise OSError(f"Target is not a directory: {target}")

                shutil.rmtree(target)
                print(f"Removed: {target}")
            else:
                print(f"Not found: {target}")

        print(f"{label} environment uninstalled.")
        return 0

    except OSError as error:
        err(f"during uninstall: {error}", sep=" ")
        return 1


def uninstall_root(yes=False):
    if not require_root() or not require_root_ca():
        return 1

    return uninstall_ca("Root CA", [CONFIG_DIR, PKI_DIR], yes)

# --------------------------------------------------------------------------
# Intermediate CA
# --------------------------------------------------------------------------

def init_intermediate(force=False, yes=False):
    if not require_root() or not require_intermediate_ca():
        return 1

    required = validate_templates(INTERMEDIATE_CONFIGS, "intermediate")
    if required is None:
        return 1

    # Refuse unsafe workspace paths before changing anything.
    if not workspace_dirs_safe(("private", "certs", "crl", "csr", "newcerts",
                                "database")):
        return 1

    try:
        if not deploy_configs(required, INTERMEDIATE_CONFIG_DIR,
                              "intermediate", force, yes):
            return 1

        # Sensitive directories are created 0700.
        PKI_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
        for name in ("private", "database"):
            (PKI_DIR / name).mkdir(mode=0o700, exist_ok=True)
        for name in ("certs", "crl", "csr", "newcerts"):
            (PKI_DIR / name).mkdir(exist_ok=True)

        # Also fix permissions on directories that already existed.
        for path in PRIVATE_DIRS:
            os.chmod(path, 0o700)

        problem = init_database()
        if problem:
            err(problem)
            return 1

        problem = validate_intermediate_workspace()
        if problem:
            err(f"workspace validation failed: {problem}")
            return 1

        print("Intermediate CA workspace initialized.")
        print("Note: no certificate yet. It is issued later by the Root CA.")
        return 0

    except OSError as error:
        err(f"initializing Intermediate CA: {error}", sep=" ")
        return 1


def generate_intermediate_csr(force=False, yes=False, send_to=None):
    if not require_root() or not require_intermediate_ca():
        return 1

    config_path = INTERMEDIATE_CONFIG_DIR / "openssl.cnf"
    role_path = INTERMEDIATE_CONFIG_DIR / "role.conf"
    key_path = PKI_DIR / "private" / "intermediate-ca.key"
    csr_path = PKI_DIR / "csr" / "intermediate-ca.csr"
    cert_path = PKI_DIR / "certs" / "intermediate-ca.crt"

    for path in (config_path, role_path):
        if path.is_symlink():
            err(f"refusing to use symlink: {path}")
            return 1
        if not path.is_file():
            err(f"missing configuration file: {path}")
            return 1

    problem = role_problem(role_path, "intermediate")
    if problem:
        err(problem)
        return 1

    problem = validate_intermediate_workspace()
    if problem:
        err(f"workspace is not ready: {problem}. "
            "Run 'intermediate init' first.")
        return 1

    existing = existing_pair(
        (key_path, csr_path), force,
        "only one of key/CSR exists. Resolve the incomplete pair manually.",
        "refusing to overwrite existing Intermediate CA key/CSR. "
        "Use --force to replace them.",
    )
    if existing is None:
        return 1

    if existing:
        if not confirm_overwrite(existing, yes):
            return 1
        if cert_path.exists():
            print(f"Warning: {cert_path} was issued for the old key and "
                  "will no longer match the new one.")

    target = None
    if send_to:
        target = prepare_transfer(
            send_to, csr_path.name, CONFIG_DIR / "openssl.cnf", "csr",
            force, yes)
        if target is None:
            return 1

    temps = []

    def build():
        # Temporary files next to their final locations (same filesystem).
        temp_key = make_temp(".ica-key-", key_path.parent)
        temps.append(temp_key)
        temp_csr = make_temp(".ica-csr-", csr_path.parent)
        temps.append(temp_csr)

        print("Generating encrypted Intermediate CA private key...")
        generate_encrypted_key(temp_key)

        # Prompts for the passphrase, then for the subject.
        print("Generating certificate signing request...")
        run_openssl(
            ["openssl", "req", "-new", "-key", temp_key,
             "-config", str(config_path), "-sha256", "-out", temp_csr],
            check=True,
        )

        verify = verify_csr(temp_csr)
        if verify.returncode != 0:
            err("generated CSR failed signature verification.")
            if verify.stderr.strip():
                print(verify.stderr.strip(), file=sys.stderr)
            return 1

        subject_line = csr_subject(temp_csr)

        print("CSR signature: OK")
        print(subject_line)

        # TODO: This parsing assumes a simple subject format. RFC2253
        # escaped characters (e.g. commas) are not handled.
        attributes = [part.strip()
                      for part in subject_line.partition("=")[2].split(",")]
        if not any(a.startswith("CN=") and a[3:].strip() for a in attributes):
            err("the CSR subject has no Common Name (CN).")
            return 1

        os.chmod(temp_csr, 0o644)

        # Install both files only now that everything succeeded.
        # NOTE: Installing the key and CSR is not transactional. If the
        # second replacement fails, the workspace may contain an incomplete
        # pair.
        os.replace(temp_key, key_path)
        os.replace(temp_csr, csr_path)

        print("Intermediate CA key and CSR generated successfully.")
        print(f"Private key : {key_path}")
        print(f"CSR         : {csr_path}")
        if target:
            return send_file(csr_path, target, "generated")
        return 0

    return run_guarded(build, "OpenSSL command failed",
                       "generating Intermediate CA CSR", temps)


def uninstall_intermediate(yes=False):
    if not require_root() or not require_intermediate_ca():
        return 1

    return uninstall_ca("Intermediate CA",
                        [INTERMEDIATE_CONFIG_DIR, PKI_DIR], yes)

def sign_endentity_csr(csr, force=False, yes=False, send_to=None):
    if not require_root() or not require_intermediate_ca():
        return 1

    csr_path = Path(csr)
    config_path = INTERMEDIATE_CONFIG_DIR / "openssl.cnf"
    role_path = INTERMEDIATE_CONFIG_DIR / "role.conf"
    certs_dir = PKI_DIR / "certs"
    ca_key = PKI_DIR / "private" / "intermediate-ca.key"
    ca_cert = certs_dir / "intermediate-ca.crt"
    output_path = certs_dir / "endentity.crt"

    for path in (config_path, role_path, ca_key, ca_cert):
        if path.is_symlink():
            err(f"refusing to use symlink: {path}")
            return 1
        if not path.is_file():
            hint = (" Run 'root sign' and install the certificate first."
                    if path == ca_cert else "")
            err(f"missing file: {path}.{hint}")
            return 1

    problem = (role_problem(role_path, "intermediate")
               or validate_intermediate_workspace())
    if problem:
        err(problem)
        return 1

    # Validate the CSR.
    if csr_path.is_symlink():
        err(f"refusing to use symlink: {csr_path}")
        return 1
    if not csr_path.exists():
        err(f"CSR not found: {csr_path}")
        return 1
    if not csr_path.is_file():
        err(f"CSR is not a regular file: {csr_path}")
        return 1

    try:
        verify = verify_csr(csr_path)
        if verify.returncode != 0:
            err(f"invalid CSR or signature: {csr_path}")
            if verify.stderr.strip():
                print(verify.stderr.strip(), file=sys.stderr)
            return 1

        subject = csr_subject(csr_path)
        requested_ips = csr_san_ips(csr_path)
    except subprocess.CalledProcessError as error:
        err(f"unable to read CSR: {(error.stderr or '').strip()}")
        return 1
    except OSError as error:
        err(f"unable to run openssl: {error}")
        return 1

    print("CSR signature: OK")
    print(subject)

    # TLS-server specific: the certificate is identified by its IP SAN.
    if not requested_ips:
        err("the CSR has no IP SAN; refusing to issue a server certificate.")
        return 1
    print("IP SAN       : " + ", ".join(sorted(map(str, requested_ips))))

    # Handle the output path.
    existing = collect_existing((output_path,))
    if existing is None:
        return 1

    if existing:
        if not force:
            err(f"refusing to overwrite existing certificate: "
                f"{output_path}. Use --force to replace it.")
            return 1
        if not confirm_overwrite(existing, yes):
            return 1
        print("Note: --force replaces the file only; existing CA database "
              "entries are kept and nothing is revoked.")

    target = None
    if send_to:
        target = prepare_transfer(
            send_to, output_path.name, ENDENTITY_CONFIG_DIR / "role.conf",
            "certs", force, yes, default_base=str(PKI_DIR))
        if target is None:
            return 1

    temps = []

    def sign():
        temp_cert = make_temp(".endentity-", certs_dir)
        temps.append(temp_cert)

        command = [
            "openssl", "ca", "-config", str(config_path),
            "-name", "CA_default", "-extensions", ENDENTITY_EXTENSIONS,
            "-in", str(csr_path), "-out", temp_cert,
            "-notext", "-md", "sha256",
        ]
        if yes:
            command.append("-batch")

        print("Signing CSR with the Intermediate CA (passphrase required)...")
        run_openssl(command, check=True)

        # If signing was declined at the prompt, OpenSSL may still exit 0
        # without writing a certificate.
        check = run_openssl(
            ["openssl", "x509", "-in", temp_cert, "-noout"],
            capture_output=True,
        )
        if check.returncode != 0:
            err("no certificate was issued (signing declined?).")
            return 1

        # 'openssl ca' drops CSR extensions unless copy_extensions is set,
        # so confirm the SAN really made it into the certificate.
        missing = requested_ips - cert_san_ips(temp_cert)
        if missing:
            err("the issued certificate lacks the requested IP SAN "
                f"({', '.join(sorted(map(str, missing)))}). Check "
                f"'copy_extensions' or the [{ENDENTITY_EXTENSIONS}] "
                "section in the Intermediate CA openssl.cnf. The CA "
                "database already recorded this issuance.")
            return 1

        os.chmod(temp_cert, 0o644)
        os.replace(temp_cert, output_path)

        print("Endentity certificate issued.")
        print(f"Certificate : {output_path}")
        if target:
            return send_file(output_path, target, "issued")
        return 0

    return run_guarded(sign, "OpenSSL signing failed", "signing CSR", temps)

# --------------------------------------------------------------------------
# Endentity
# --------------------------------------------------------------------------
# The endentity implemented here is the demo TLS server. Other end entities
# (e.g. client certificates) have different requirements (subject, SAN type,
# key usages, extended key usage), so anything TLS-server specific is marked
# below and should be made configurable before adding another kind.

ENDENTITY_KEY = PKI_DIR / "private" / "endentity.key"
ENDENTITY_CSR = PKI_DIR / "certs" / "endentity.csr"
ENDENTITY_CRT = PKI_DIR / "certs" / "endentity.crt"


# NOTE: TLS-server specific: the endentity is identified by an IP SAN only.
# Other end entities may need DNS names, e-mail addresses or no SAN at all.
def read_endentity_ip(path):
    """Return (ip_address, error) from the [endentity] section."""
    config = configparser.ConfigParser()

    try:
        with path.open() as file:
            config.read_file(file)
    except (OSError, configparser.Error) as error:
        return None, f"{path}: {error}"

    if not config.has_section("endentity"):
        return None, f"{path}: missing [endentity] section"

    value = config.get("endentity", "ip", fallback="").strip()
    if not value:
        return None, f"{path}: missing 'ip' in [endentity]"

    try:
        return ipaddress.ip_address(value), None
    except ValueError:
        return None, f"{path}: invalid IP address {value!r} in [endentity]"


def load_endentity_config(path):
    """Return (ip_address, error) after validating role and [endentity]."""
    problem = role_problem(path, "endentity")
    if problem:
        return None, problem
    return read_endentity_ip(path)


def validate_endentity_workspace():
    """Return an error string, or None if the endentity workspace is valid.

    Deliberately independent of the CA workspace checks: the endentity has no
    CA database, serial file or signing configuration.
    """
    private_dirs = [PKI_DIR, PKI_DIR / "private"]
    other_dirs = [PKI_DIR / "certs"]
    files = [CONFIGS["endentity"]]

    problem = first_symlink([*private_dirs, *other_dirs, *files])
    if problem:
        return problem

    for path in [*private_dirs, *other_dirs]:
        if not path.exists():
            return f"missing directory: {path}. Run 'endentity init' first."
        if not path.is_dir():
            return f"not a directory: {path}"

    for path in files:
        if not path.exists():
            return f"missing file: {path}. Run 'endentity init' first."
        if not path.is_file():
            return f"not a regular file: {path}"

    for path in private_dirs:
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode != 0o700:
            return f"insecure permissions {oct(mode)} on {path} (want 0o700)"

    return None

def parse_san_ips(text):
    """Return the set of IP SAN entries found in 'openssl ... -text' output."""
    ips = set()
    for line in text.splitlines():
        for part in line.split(","):
            part = part.strip()
            if part.startswith("IP Address:"):
                try:
                    ips.add(ipaddress.ip_address(
                        part[len("IP Address:"):].strip()))
                except ValueError:
                    pass
    return ips


def csr_san_ips(csr):
    """Return the set of IP SAN entries found in a CSR."""
    return parse_san_ips(run_openssl(
        ["openssl", "req", "-in", str(csr), "-noout", "-text"],
        capture_output=True, text=True, check=True,
    ).stdout)


def cert_san_ips(cert):
    """Return the set of IP SAN entries found in a certificate."""
    return parse_san_ips(run_openssl(
        ["openssl", "x509", "-in", str(cert), "-noout", "-text"],
        capture_output=True, text=True, check=True,
    ).stdout)


def init_endentity(force=False, yes=False):
    if not require_root():
        return 1

    required = validate_templates(ENDENTITY_CONFIGS, "endentity",
                                  names=("role.conf",))
    if required is None:
        return 1

    _, problem = load_endentity_config(ENDENTITY_CONFIGS / "role.conf")
    if problem:
        err(problem)
        return 1

    # Refuse unsafe workspace paths before changing anything.
    if not workspace_dirs_safe(("private", "certs")):
        return 1

    try:
        if not deploy_configs(required, ENDENTITY_CONFIG_DIR, "endentity",
                              force, yes):
            return 1

        ip, problem = read_endentity_ip(CONFIGS["endentity"])
        if problem:
            err(f"deployed configuration: {problem}")
            return 1

        # Only what an end entity needs: no CA database, no CA directories.
        # NOTE: Layout is for the demo TLS server (one key, one certificate).
        PKI_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
        (PKI_DIR / "private").mkdir(mode=0o700, exist_ok=True)
        (PKI_DIR / "certs").mkdir(exist_ok=True)

        # Also fix permissions on directories that already existed.
        for path in (PKI_DIR, PKI_DIR / "private"):
            os.chmod(path, 0o700)

        problem = validate_endentity_workspace()
        if problem:
            err(f"workspace validation failed: {problem}")
            return 1

        print("Endentity workspace initialized.")
        print(f"Endentity IP: {ip}")
        if ip == EXAMPLE_ENDENTITY_IP:
            print(f"Warning: the endentity IP is still the example value "
                  f"({EXAMPLE_ENDENTITY_IP}). Edit {CONFIGS['endentity']} "
                  "before running 'endentity gencsr'.")
        print("Note: no key or certificate yet. Run 'endentity gencsr'; "
              "the Intermediate CA signs the CSR.")
        return 0

    except OSError as error:
        err(f"initializing endentity: {error}", sep=" ")
        return 1


def generate_endentity_csr(force=False, yes=False, send_to=None):
    if not require_root():
        return 1

    config_path = CONFIGS["endentity"]

    if config_path.is_symlink():
        err(f"refusing to use symlink: {config_path}")
        return 1
    if not config_path.is_file():
        err(f"missing configuration file: {config_path}")
        return 1

    ip, problem = load_endentity_config(config_path)
    if problem:
        err(problem)
        return 1

    problem = validate_endentity_workspace()
    if problem:
        err(f"workspace is not ready: {problem}. "
            "Run 'endentity init' first.")
        return 1

    existing = existing_pair(
        (ENDENTITY_KEY, ENDENTITY_CSR), force,
        "only one of key/CSR exists. Resolve the incomplete pair manually.",
        "refusing to overwrite existing endentity key/CSR. "
        "Use --force to replace them.",
    )
    if existing is None:
        return 1

    if existing:
        if not confirm_overwrite(existing, yes):
            return 1
        if ENDENTITY_CRT.exists():
            print(f"Warning: {ENDENTITY_CRT} was issued for the old key and "
                  "will no longer match the new one.")

    if ip == EXAMPLE_ENDENTITY_IP:
        print(f"Warning: the endentity IP is still the example value "
              f"({EXAMPLE_ENDENTITY_IP}).")

    target = None
    if send_to:
        target = prepare_transfer(
            send_to, ENDENTITY_CSR.name,
            INTERMEDIATE_CONFIG_DIR / "openssl.cnf", "csr", force, yes)
        if target is None:
            return 1

    temps = []

    def build():
        # Temporary files next to their final locations (same filesystem).
        temp_key = make_temp(".endentity-key-", ENDENTITY_KEY.parent)
        temps.append(temp_key)
        temp_csr = make_temp(".endentity-csr-", ENDENTITY_CSR.parent)
        temps.append(temp_csr)

        # The key is generated here and never leaves this machine.
        print("Generating encrypted endentity private key...")
        generate_encrypted_key(temp_key)

        # Prompts for the passphrase. IP SAN only; no DNS SAN.
        # NOTE: TLS-server specific; other end entities need other SANs and
        # may also need keyUsage/extendedKeyUsage in the request.
        print("Generating certificate signing request...")
        run_openssl(
            ["openssl", "req", "-new", "-key", temp_key,
             "-subj", ENDENTITY_SUBJECT,
             "-addext", f"subjectAltName=IP:{ip}",
             "-sha256", "-out", temp_csr],
            check=True,
        )

        verify = verify_csr(temp_csr)
        if verify.returncode != 0:
            err("generated CSR failed signature verification.")
            if verify.stderr.strip():
                print(verify.stderr.strip(), file=sys.stderr)
            return 1

        subject_line = csr_subject(temp_csr)

        print("CSR signature: OK")
        print(subject_line)

        if ip not in csr_san_ips(temp_csr):
            err(f"the CSR does not contain the IP SAN {ip}.")
            return 1

        print(f"IP SAN       : {ip}")

        os.chmod(temp_csr, 0o644)

        # Install both files only now that everything succeeded.
        # NOTE: Installing the key and CSR is not transactional. If the
        # second replacement fails, the workspace may contain an incomplete
        # pair.
        os.replace(temp_key, ENDENTITY_KEY)
        os.replace(temp_csr, ENDENTITY_CSR)

        print("Endentity key and CSR generated successfully.")
        print(f"Private key : {ENDENTITY_KEY}")
        print(f"CSR         : {ENDENTITY_CSR}")
        if target:
            return send_file(ENDENTITY_CSR, target, "generated")
        return 0

    return run_guarded(build, "OpenSSL command failed",
                       "generating endentity CSR", temps)


def uninstall_endentity(yes=False):
    if not require_root():
        return 1

    # Only these designated paths are ever touched.
    # NOTE: These are the demo TLS server's files; another end entity would
    # have its own key/CSR/certificate names.
    files = [ENDENTITY_KEY, ENDENTITY_CSR, ENDENTITY_CRT, CONFIGS["endentity"]]
    dirs = [PKI_DIR / "private", PKI_DIR / "certs", PKI_DIR,
            ENDENTITY_CONFIG_DIR]

    for path in files + dirs:
        if path.is_symlink():
            err(f"refusing to remove symlink: {path}")
            return 1

    for path in files:
        if path.exists() and not path.is_file():
            err(f"not a regular file: {path}")
            return 1

    for path in dirs:
        if path.exists() and not path.is_dir():
            err(f"not a directory: {path}")
            return 1

    for parent in {PKI_DIR.parent, ENDENTITY_CONFIG_DIR.parent}:
        if parent.exists() and (parent.is_symlink() or not parent.is_dir()):
            err(f"invalid parent directory: {parent}")
            return 1

    print("The following files will be permanently removed:")
    for path in files:
        print(f"  {path}")

    print("\nThese directories are removed only if they are empty:")
    for path in dirs:
        print(f"  {path}")

    print("\nThis includes the endentity private key.")

    if not yes:
        try:
            answer = input("\nType 'yes' to continue: ")
        except (EOFError, KeyboardInterrupt):
            print("\nUninstall cancelled.")
            return 1

        if answer != "yes":
            print("Uninstall cancelled.")
            return 1
    else:
        print("\n--yes supplied: skipping confirmation.")

    try:
        for path in files:
            if path.is_symlink():
                raise OSError(f"Target became a symlink: {path}")
            if path.exists():
                path.unlink()
                print(f"Removed: {path}")
            else:
                print(f"Not found: {path}")

        # Children come before parents in dirs, so rmdir order is safe.
        for path in dirs:
            if path.is_symlink():
                raise OSError(f"Target became a symlink: {path}")
            if not path.exists():
                print(f"Not found: {path}")
                continue
            try:
                path.rmdir()
                print(f"Removed: {path}")
            except OSError as error:
                if error.errno not in (errno.ENOTEMPTY, errno.EEXIST):
                    raise
                print(f"Kept (not empty): {path}")

        print("Endentity environment uninstalled.")
        return 0

    except OSError as error:
        err(f"during uninstall: {error}", sep=" ")
        return 1


# --------------------------------------------------------------------------
# Verification
# --------------------------------------------------------------------------
# Read-only checks: nothing here modifies certificates, keys or CA databases.
# Missing optional material is a WARN; failed cryptographic or certificate
# profile checks are a FAIL. Service-level checks (Nginx, remote HTTPS
# clients) are deliberately out of scope.

# Where the Root and Intermediate certificates are looked for when a chain
# has to be verified.
VERIFY_CERT_DIRS = (PKI_DIR / "certs", Path("/etc/nginx/ssl"))
ROOT_CERT_NAMES = ("ca.crt", "root-ca.crt")
INTERMEDIATE_CERT_NAMES = ("intermediate-ca.crt",)
TRUST_HINT = "looked in /root/pki/certs and /etc/nginx/ssl"


class VerifyReport:
    """Colorized verification output and summary."""

    COLORS = {
        "PASS": "\033[32m",
        "FAIL": "\033[31m",
        "WARN": "\033[33m",
        "INFO": "\033[36m",
        "RESET": "\033[0m",
    }

    def __init__(self):
        self.counts = {"PASS": 0, "FAIL": 0, "WARN": 0, "INFO": 0}
        self.color = sys.stdout.isatty() and not os.environ.get("NO_COLOR")

    def emit(self, status, message):
        self.counts[status] += 1
        label = f"[{status}]"
        if self.color:
            label = f"{self.COLORS[status]}{label}{self.COLORS['RESET']}"
        print(f"{label} {message}")

    def pass_(self, message):
        self.emit("PASS", message)

    def fail(self, message):
        self.emit("FAIL", message)

    def warn(self, message):
        self.emit("WARN", message)

    def info(self, message):
        self.emit("INFO", message)

    def section(self, title):
        print(f"\n{title}")
        print("-" * len(title))

    def summary(self):
        counts = self.counts
        print(f"\nSummary: {counts['PASS']} passed, {counts['WARN']} "
              f"warning(s), {counts['FAIL']} failed")
        return 1 if counts["FAIL"] else 0


def openssl_output(command):
    """Run a read-only openssl command. Return (stdout, error)."""
    try:
        result = run_openssl(command, capture_output=True, text=True)
    except OSError as error:
        return None, str(error)

    if result.returncode != 0:
        lines = [line.strip() for line in
                 (result.stderr + "\n" + result.stdout).splitlines()
                 if line.strip()]
        # Prefer OpenSSL's explicit "error ..." line over context lines.
        detail = next((line for line in lines if "error" in line.lower()),
                      lines[0] if lines else f"exit code {result.returncode}")
        return None, detail

    return result.stdout, None


def find_cert(names):
    """Return the first regular, non-symlink certificate found, or None."""
    for directory in VERIFY_CERT_DIRS:
        for name in names:
            path = directory / name
            if path.is_file() and not path.is_symlink():
                return path
    return None


def certificate_is_current(cert):
    """Check that a certificate has not expired."""
    _, error = openssl_output([
        "openssl", "x509", "-in", str(cert),
        "-noout", "-checkend", "0",
    ])
    return error is None


def check_certificate_validity(report, label, cert):
    if certificate_is_current(cert):
        report.pass_(f"{label}: certificate has not expired")
        return True

    report.fail(f"{label}: certificate has expired")
    return False


def check_certificate_file(report, label, cert):
    """Return the certificate's text form, or None after reporting a FAIL."""
    if cert.is_symlink():
        report.fail(f"{label}: refusing to use symlink: {cert}")
        return None

    text, error = openssl_output(
        ["openssl", "x509", "-in", str(cert), "-noout", "-text"])
    if error:
        report.fail(f"{label}: not a readable X.509 certificate ({error})")
        return None

    report.pass_(f"{label}: valid X.509 certificate ({cert})")
    return text


def check_ca_profile(report, label, text):
    if "CA:TRUE" in text:
        report.pass_(f"{label}: basicConstraints CA:TRUE")
    else:
        report.fail(f"{label}: basicConstraints is not CA:TRUE")

    for usage in ("Certificate Sign", "CRL Sign"):
        if usage in text:
            report.pass_(f"{label}: keyUsage includes {usage}")
        else:
            report.fail(f"{label}: keyUsage is missing {usage}")


# TLS-server specific: the extended key usage is serverAuth.
def check_leaf_profile(report, label, text):
    if "CA:TRUE" in text:
        report.fail(f"{label}: must not be a CA (basicConstraints CA:TRUE)")
    else:
        report.pass_(f"{label}: not a CA")

    if "TLS Web Server Authentication" in text:
        report.pass_(f"{label}: extendedKeyUsage includes serverAuth")
    else:
        report.fail(f"{label}: extendedKeyUsage is missing serverAuth")


def check_chain(report, label, cert, root, intermediate=None):
    """Verify cert against the Root (and optional Intermediate) certificate.

    openssl verify also checks the notBefore/notAfter validity period of
    every certificate in the chain.
    """
    command = ["openssl", "verify", "-CAfile", str(root)]
    if intermediate is not None:
        command += ["-untrusted", str(intermediate)]
    command.append(str(cert))

    _, error = openssl_output(command)
    if error:
        report.fail(f"{label}: chain verification failed ({error})")
        return False

    report.pass_(f"{label}: chain verifies against {root.name}")
    return True


def read_index(path):
    """Return ([(status, serial_int)], error) from an OpenSSL index.txt."""
    records = []
    try:
        for line in path.read_text().splitlines():
            if not line.strip():
                continue
            fields = line.split("\t")
            if len(fields) < 4:
                return None, f"malformed line in {path}"
            records.append((fields[0], int(fields[3], 16)))
    except (OSError, ValueError) as error:
        return None, f"{path}: {error}"
    return records, None


def check_issuance_record(report, label, cert, database):
    """Check the CA database: issued serial, its status and the counter."""
    out, error = openssl_output(
        ["openssl", "x509", "-in", str(cert), "-noout", "-serial"])
    try:
        if error:
            raise ValueError(error)
        serial = int(out.strip().partition("=")[2], 16)
    except ValueError as problem:
        report.fail(f"{label}: cannot read serial number ({problem})")
        return

    records, error = read_index(database / "index.txt")
    if error:
        report.fail(f"{label}: CA database unreadable ({error})")
        return

    statuses = [status for status, number in records if number == serial]
    if not statuses:
        report.fail(f"{label}: serial {serial:X} has no record in the CA "
                    "database")
    elif statuses[0] == "V":
        report.pass_(f"{label}: serial {serial:X} is recorded as valid")
    else:
        report.fail(f"{label}: serial {serial:X} has status "
                    f"{statuses[0]!r} in the CA database (expected 'V')")

    try:
        next_serial = int((database / "serial").read_text().strip(), 16)
    except (OSError, ValueError) as problem:
        report.fail(f"{label}: CA serial counter unreadable ({problem})")
        return

    if next_serial > serial:
        report.pass_(f"{label}: next serial counter ({next_serial:X}) is "
                     "ahead of the issued serial")
    else:
        report.fail(f"{label}: next serial counter ({next_serial:X}) is not "
                    f"ahead of the issued serial ({serial:X})")


def check_key_file(report, label, path, required):
    """Check presence, permissions and encryption of a private key file."""
    if path.is_symlink():
        report.fail(f"{label}: refusing to use symlink: {path}")
        return

    if not path.is_file():
        message = f"{label}: not present ({path})"
        report.fail(message) if required else report.warn(message)
        return

    try:
        mode = stat.S_IMODE(path.stat().st_mode)
        lines = path.read_text(errors="replace").splitlines()
    except OSError as error:
        report.fail(f"{label}: unreadable ({error})")
        return

    if mode & 0o077:
        report.fail(f"{label}: insecure permissions {oct(mode)} (want 0o600)")
    else:
        report.pass_(f"{label}: permissions {oct(mode)}")

    if lines and "ENCRYPTED" in lines[0]:
        report.pass_(f"{label}: passphrase-protected")
    else:
        report.warn(f"{label}: does not look passphrase-protected")


def check_csr(report, label, csr):
    if csr.is_symlink():
        report.fail(f"{label}: refusing to use symlink: {csr}")
        return
    if verify_csr(csr).returncode == 0:
        report.pass_(f"{label}: CSR signature is valid")
    else:
        report.fail(f"{label}: CSR signature is invalid")


def check_csr_matches_cert(report, label, csr, cert):
    """The CSR and the certificate must carry the same public key."""
    csr_key, error = openssl_output(
        ["openssl", "req", "-in", str(csr), "-noout", "-pubkey"])
    cert_key, error2 = openssl_output(
        ["openssl", "x509", "-in", str(cert), "-noout", "-pubkey"])

    if error or error2:
        report.fail(f"{label}: cannot compare public keys "
                    f"({error or error2})")
    elif csr_key == cert_key:
        report.pass_(f"{label}: certificate matches the CSR public key")
    else:
        report.fail(f"{label}: certificate does not match the CSR public key")


# TLS-server specific: an end-entity server certificate is identified by IP.
def check_leaf_certificate(report, label, cert, root, intermediate,
                           expected_ip=None):
    text = check_certificate_file(report, label, cert)
    if text is None:
        return

    check_certificate_validity(report, label, cert)
    check_leaf_profile(report, label, text)

    sans = parse_san_ips(text)
    if expected_ip is not None:
        if expected_ip in sans:
            report.pass_(f"{label}: IP SAN {expected_ip} present")
        else:
            report.fail(f"{label}: IP SAN {expected_ip} missing")
    elif sans:
        report.pass_(f"{label}: IP SAN "
                     + ", ".join(sorted(map(str, sans))))
    else:
        report.fail(f"{label}: no IP SAN present")

    if root is None:
        report.warn(f"{label}: Root CA certificate not found "
                    f"({TRUST_HINT}); chain not verified")
    elif intermediate is None:
        report.warn(f"{label}: Intermediate CA certificate not found "
                    f"({TRUST_HINT}); chain not verified")
    else:
        check_chain(report, label, cert, root, intermediate)


def verify_root(report):
    report.section("Root CA")

    problem = (validate_root_workspace()
               or role_problem(CONFIG_DIR / "role.conf", "root"))
    if problem:
        report.fail(f"workspace: {problem}")
        return
    report.pass_("workspace layout, permissions and role configuration")

    cert = PKI_DIR / "certs" / "ca.crt"
    key = PKI_DIR / "private" / "ca.key"
    issued = PKI_DIR / "certs" / "intermediate-ca.crt"

    check_key_file(report, "Root CA key", key, required=cert.is_file())

    if not cert.is_file():
        report.warn(f"Root CA certificate not generated yet ({cert}); "
                    "run 'root gencert'")
        return

    text = check_certificate_file(report, "Root CA", cert)
    if text:
        check_certificate_validity(report, "Root CA", cert)
        check_ca_profile(report, "Root CA", text)
        check_chain(report, "Root CA (self-signed)", cert, cert)
    report.info("Root CA key/certificate match not checked "
                "(key is passphrase-protected)")

    if not issued.is_file():
        report.warn("Intermediate CA certificate not issued yet; "
                    "run 'root sign'")
        return

    text = check_certificate_file(report, "Intermediate CA", issued)
    if text:
        check_certificate_validity(report, "Intermediate CA", issued)
        check_ca_profile(report, "Intermediate CA", text)
        check_chain(report, "Intermediate CA", issued, cert)
        check_issuance_record(report, "Intermediate CA", issued,
                              PKI_DIR / "database")


def verify_intermediate(report):
    report.section("Intermediate CA")

    problem = (validate_intermediate_workspace()
               or role_problem(INTERMEDIATE_CONFIG_DIR / "role.conf",
                               "intermediate"))
    if problem:
        report.fail(f"workspace: {problem}")
        return
    report.pass_("workspace layout, permissions and role configuration")

    key = PKI_DIR / "private" / "intermediate-ca.key"
    csr = PKI_DIR / "csr" / "intermediate-ca.csr"
    cert = PKI_DIR / "certs" / "intermediate-ca.crt"
    leaf = PKI_DIR / "certs" / "endentity.crt"
    root = find_cert(ROOT_CERT_NAMES)

    check_key_file(report, "Intermediate CA key", key,
                   required=cert.is_file())

    if csr.is_file():
        check_csr(report, "Intermediate CA", csr)
    else:
        report.info("no Intermediate CA CSR on file")

    if not cert.is_file():
        report.warn(f"Intermediate CA certificate not installed ({cert}); "
                    "run 'root sign' on the Root CA and copy it here")
    else:
        text = check_certificate_file(report, "Intermediate CA", cert)
        if text:
            check_certificate_validity(report, "Intermediate CA", cert)
            check_ca_profile(report, "Intermediate CA", text)
            if root is None:
                report.warn("Intermediate CA: Root CA certificate not found "
                            f"({TRUST_HINT}); chain not verified")
            else:
                check_chain(report, "Intermediate CA", cert, root)
            if csr.is_file():
                check_csr_matches_cert(report, "Intermediate CA", csr, cert)

    if not leaf.is_file():
        report.warn(f"no endentity certificate issued yet ({leaf})")
        return

    check_leaf_certificate(report, "Endentity certificate", leaf, root,
                           cert if cert.is_file() else None)
    check_issuance_record(report, "Endentity certificate", leaf,
                          PKI_DIR / "database")


def verify_endentity(report):
    report.section("Endentity")

    ip, problem = (None, validate_endentity_workspace())
    if not problem:
        ip, problem = load_endentity_config(CONFIGS["endentity"])
    if problem:
        report.fail(f"workspace: {problem}")
        return
    report.pass_("workspace layout, permissions and role configuration")

    if ip == EXAMPLE_ENDENTITY_IP:
        report.warn(f"configured IP is still the example value ({ip})")

    root = find_cert(ROOT_CERT_NAMES)
    intermediate = find_cert(INTERMEDIATE_CERT_NAMES)

    check_key_file(report, "Endentity key", ENDENTITY_KEY,
                   required=ENDENTITY_CRT.is_file())

    if ENDENTITY_CSR.is_file():
        check_csr(report, "Endentity", ENDENTITY_CSR)
    else:
        report.info("no endentity CSR on file")

    if not ENDENTITY_CRT.is_file():
        report.warn(f"endentity certificate not installed ({ENDENTITY_CRT})")
        return

    check_leaf_certificate(report, "Endentity certificate", ENDENTITY_CRT,
                           root, intermediate, expected_ip=ip)
    if ENDENTITY_CSR.is_file():
        check_csr_matches_cert(report, "Endentity certificate",
                               ENDENTITY_CSR, ENDENTITY_CRT)


def verify_environment():
    if not require_root():
        return 1

    role, source, error = detect_role()
    report = VerifyReport()

    print("PKI Verification")
    print("================")
    print(f"Hostname : {socket.gethostname()}")
    print(f"Role     : {role or 'unknown'} ({source or 'n/a'})")

    verifiers = {
        "root": verify_root,
        "intermediate": verify_intermediate,
        "endentity": verify_endentity,
    }

    if error:
        report.fail(error)
    elif role not in verifiers:
        report.fail("no PKI role detected on this host; "
                    "run '<role> init' first")
    else:
        try:
            verifiers[role](report)
        except OSError as problem:
            report.fail(f"I/O error during verification: {problem}")
        except KeyboardInterrupt:
            print("\nVerification interrupted.", file=sys.stderr)
            return 1

    return report.summary()


# --------------------------------------------------------------------------
# Show
# --------------------------------------------------------------------------
# Read-only summary of the environment, configuration, files and certificate
# metadata. Private-key files are only stat()ed: their contents are never read.
# Integrity, profile, chain and database validation belong to 'verify'.

CERT_DETAIL_WIDTH = len("Extended Key Usage")


def show_openssl(command):
    """Run a read-only openssl command. Return (stdout, error)."""
    try:
        result = subprocess.run(command, capture_output=True, text=True)
    except OSError as error:
        return None, str(error)

    if result.returncode != 0:
        lines = [line.strip() for line in result.stderr.splitlines()
                 if line.strip()]
        return None, lines[0] if lines else f"exit code {result.returncode}"

    return result.stdout, None


def show_layout(role):
    """Return (sections, certificates) for a role.

    sections: ordered [(title, missing_label, [paths])]
    certificates: ordered [(label, path)] shown under 'Certificate details'
    """
    if role == "root":
        certs = PKI_DIR / "certs"
        return (
            [("Configuration", "Not found",
              [CONFIG_DIR / "role.conf", CONFIG_DIR / "openssl.cnf"]),
             ("Private keys", "Not generated",
              [PKI_DIR / "private" / "ca.key"]),
             ("Certificates", "Not generated",
              [certs / "ca.crt", certs / "intermediate-ca.crt"]),
             ("CA database", "Not found",
              [PKI_DIR / "database" / "index.txt",
               PKI_DIR / "database" / "serial"])],
            [("Root CA certificate", certs / "ca.crt"),
             ("Intermediate CA certificate", certs / "intermediate-ca.crt")],
        )

    if role == "intermediate":
        certs = PKI_DIR / "certs"
        return (
            [("Configuration", "Not found",
              [INTERMEDIATE_CONFIG_DIR / "role.conf",
               INTERMEDIATE_CONFIG_DIR / "openssl.cnf"]),
             ("Private keys", "Not generated",
              [PKI_DIR / "private" / "intermediate-ca.key"]),
             ("CSRs", "Not generated",
              [PKI_DIR / "csr" / "intermediate-ca.csr"]),
             ("Certificates", "Not generated",
              [certs / "intermediate-ca.crt", certs / "endentity.crt"]),
             ("CA database", "Not found",
              [PKI_DIR / "database" / "index.txt",
               PKI_DIR / "database" / "serial"])],
            [("Intermediate CA certificate", certs / "intermediate-ca.crt"),
             ("Endentity certificate (issued)", certs / "endentity.crt")],
        )

    # endentity (the demo TLS server)
    return (
        [("Configuration", "Not found", [CONFIGS["endentity"]]),
         ("Private keys", "Not generated", [ENDENTITY_KEY]),
         ("CSRs", "Not generated", [ENDENTITY_CSR]),
         ("Certificates", "Not generated", [ENDENTITY_CRT])],
        [("Endentity certificate", ENDENTITY_CRT)],
    )


def describe_file(path, missing):
    """Print a path with its permissions and size (never its contents)."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        print(f"  {path}  [{missing}]")
        return
    except OSError as error:
        print(f"  {path}  [Unreadable: {error}]")
        return

    if stat.S_ISLNK(info.st_mode):
        print(f"  {path}  [Symlink, not followed]")
    elif not stat.S_ISREG(info.st_mode):
        print(f"  {path}  [Not a regular file]")
    else:
        print(f"  {path}")
        print(f"  Permissions: {stat.S_IMODE(info.st_mode):04o}  "
              f"Size: {info.st_size} bytes")


def describe_database_extra(path):
    """Extra metadata for CA database files (no secrets involved)."""
    try:
        if path.is_symlink() or not path.is_file():
            return
        if path.name == "index.txt":
            records = sum(1 for line in path.read_text().splitlines()
                          if line.strip())
            print(f"  Records: {records}")
        elif path.name == "serial":
            print(f"  Next serial: {path.read_text().strip() or '(empty)'}")
    except OSError as error:
        print(f"  Unreadable: {error}")


def certificate_extension(text, name):
    """Return the value of an X509v3 extension from 'x509 -text' output."""
    lines = text.splitlines()
    for number, line in enumerate(lines):
        stripped = line.strip()
        if not stripped.startswith(f"X509v3 {name}:"):
            continue

        indent = len(line) - len(line.lstrip())
        values = []
        for follow in lines[number + 1:]:
            if not follow.strip() or \
                    len(follow) - len(follow.lstrip()) <= indent:
                break
            values.append(follow.strip())

        value = ", ".join(values) if values else "(empty)"
        return value + (" (critical)" if "critical" in stripped else "")
    return "None"


def show_certificate(label, path):
    print(f"{label} ({path})")

    try:
        if path.is_symlink():
            print("  Symlink, not followed\n")
            return
        if not path.exists():
            print("  Not generated\n")
            return
        if not path.is_file():
            print("  Not a regular file\n")
            return
    except OSError as error:
        print(f"  Cannot inspect: {error}\n")
        return

    meta, error = show_openssl([
        "openssl", "x509", "-in", str(path), "-noout", "-subject", "-issuer",
        "-serial", "-startdate", "-enddate", "-nameopt", "RFC2253",
    ])
    text = None
    if not error:
        text, error = show_openssl(
            ["openssl", "x509", "-in", str(path), "-noout", "-text"])
    if error:
        print(f"  Unreadable certificate: {error}\n")
        return

    fields = {}
    for line in meta.splitlines():
        key, _, value = line.partition("=")
        fields[key.strip()] = value.strip()

    rows = [
        ("Subject", fields.get("subject", "?")),
        ("Issuer", fields.get("issuer", "?")),
        ("Serial", fields.get("serial", "?")),
        ("Valid from", fields.get("notBefore", "?")),
        ("Valid until", fields.get("notAfter", "?")),
        ("Basic Constraints", certificate_extension(text, "Basic Constraints")),
        ("Key Usage", certificate_extension(text, "Key Usage")),
        ("Extended Key Usage",
         certificate_extension(text, "Extended Key Usage")),
        ("Subject Alt Names",
         certificate_extension(text, "Subject Alternative Name")),
    ]
    for name, value in rows:
        print(f"  {name:<{CERT_DETAIL_WIDTH}} : {value}")
    print()


def print_workspace(state):
    print("Workspace")
    print("---------")
    print(f"Source   : {state['source'] or 'None'}")
    if state["ip"]:
        print(f"IP       : {state['ip']}")

    if state["error"]:
        print("Status   : ERROR")
        print(f"Reason   : {state['error']}")
        print()
        return

    print("Status   : OK")
    if state["role"] == "unknown":
        print("Note     : no role configuration found on this host; "
              "run '<role> init' to set one up")
    if state["ip"] == EXAMPLE_ENDENTITY_IP:
        print(f"Warning  : endentity IP is still the example value "
              f"({EXAMPLE_ENDENTITY_IP}); set the real LAN IP in "
              f"{CONFIGS['endentity']}")
    print()


def show_environment():
    if not require_root():
        return 1

    state = environment_state()
    role = state["role"]

    config = CONFIGS.get(role)
    config_text = str(config) if config and config.is_file() else "None"

    print("PKI Environment")
    print("===============")
    print()
    print(f"Hostname : {state['hostname']}")
    print(f"Role     : {role or 'unknown'}")
    print(f"Config   : {config_text}")
    print()

    print_workspace(state)

    if state["error"]:
        return 1
    if role not in ("root", "intermediate", "endentity"):
        return 0

    sections, certificates = show_layout(role)

    print("Files")
    print("-----")
    for title, missing, paths in sections:
        print(f"{title}:")
        for path in paths:
            describe_file(path, missing)
            if title == "CA database":
                describe_database_extra(path)
        print()

    print("Certificate details")
    print("-------------------")
    for label, path in certificates:
        show_certificate(label, path)

    return 0


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def add_common_options(parser, defaults=False):
    """Add options accepted before or after a command."""
    default = False if defaults else argparse.SUPPRESS
    parser.add_argument("-f", "--force", action="store_true", default=default,
                        help="allow replacing existing regular output/config "
                             "files")
    parser.add_argument("--yes", action="store_true", default=default,
                        help="skip interactive confirmation prompts")


def build_parser():
    parser = argparse.ArgumentParser(description="PKI Lab management CLI")
    add_common_options(parser, defaults=True)

    roles = parser.add_subparsers(dest="role", required=True)

    groups = (
        ("root", "Root CA operations", (
            ("init", "Initialize Root CA"),
            ("uninstall", "Remove Root CA environment"),
            ("gencert", "Generate Root CA certificate"),
            ("sign", "Sign Intermediate CA CSR"),
        )),
        ("intermediate", "Intermediate CA operations", (
            ("init", "Initialize Intermediate CA"),
            ("uninstall", "Remove Intermediate CA environment"),
            ("gencsr", "Generate Intermediate CA CSR"),
            ("sign", "Sign an endentity CSR"),
        )),
        # Endentity commands currently manage the demo TLS server only.
        ("endentity", "Endentity operations", (
            ("init", "Initialize the endentity"),
            ("gencsr", "Generate the endentity key and CSR"),
            ("uninstall", "Remove the endentity environment"),
        )),
    )


    for role, role_help, actions in groups:
        role_parser = roles.add_parser(role, help=role_help)
        add_common_options(role_parser)
        commands = role_parser.add_subparsers(dest="action", required=True)

        for name, help_text in actions:
            command = commands.add_parser(name, help=help_text)
            if (role, name) in (("root", "sign"), ("intermediate", "sign")):
                command.add_argument(
                    "csr", metavar="CSR",
                    help="path to the certificate request to sign",
                )
            if name in ("gencsr", "sign"):
                command.add_argument(
                    "-s", "--send-to", metavar="HOST",
                    choices=ALLOWED_HOSTS,
                    help="send the result to HOST over SSH/SCP "
                         f"({', '.join(ALLOWED_HOSTS)}); "
                         "HOST must be listed in /etc/hosts",
                )
            add_common_options(command)

    show = roles.add_parser(
        "show",
        help="Show environment, configuration, files and certificate details",
    )
    add_common_options(show)

    verify = roles.add_parser(
        "verify",
        help="Verify the local PKI certificates and CA database",
    )
    add_common_options(verify)

    return parser


# --------------------------------------------------------------------------
# Operation output (traces and next-step hints)
# --------------------------------------------------------------------------
# Printed by main() after a command succeeds. Handlers stay unaware of it.

NEXT_STEPS = {
    "root init":
        "Generate the Root CA key and certificate:\n"
        "  sudo ./pki.py root gencert",
    "root gencert":
        "Initialize the Intermediate CA, on the Intermediate CA host:\n"
        "  sudo ./pki.py intermediate init",
    "intermediate init":
        "Generate the Intermediate CA key and CSR:\n"
        "  sudo ./pki.py intermediate gencsr",
    "intermediate gencsr":
        f"Copy {PKI_DIR / 'csr' / 'intermediate-ca.csr'} to the Root CA host "
        "yourself; nothing is transferred automatically.\n"
        "Then, on the Root CA host:\n"
        "  sudo ./pki.py root sign <CSR>",
    "root sign":
        f"Copy {PKI_DIR / 'certs' / 'intermediate-ca.crt'} and the Root CA "
        f"certificate ({PKI_DIR / 'certs' / 'ca.crt'}) to the Intermediate "
        f"CA host yourself, into {PKI_DIR / 'certs'}/.\n"
        "Nothing is transferred or installed automatically. Then, on the "
        "Intermediate CA host, check the chain:\n"
        "  sudo ./pki.py verify",
    "intermediate sign":
        f"Copy {PKI_DIR / 'certs' / 'endentity.crt'} to the Endentity host "
        "yourself, with the Root and Intermediate CA certificates; "
        "nothing is transferred automatically.\n"
        "Then, on the Endentity host:\n"
        "  sudo ./pki.py verify",
    "endentity init":
        "Generate the server key and CSR:\n"
        "  sudo ./pki.py endentity gencsr",
    "endentity gencsr":
        f"Copy {ENDENTITY_CSR} to the Intermediate CA host yourself; "
        "nothing is transferred automatically.\n"
        "Then, on the Intermediate CA host:\n"
        "  sudo ./pki.py intermediate sign <CSR>",
    "intermediate gencsr sent":
        "The CSR was sent over SSH to the Root CA host (path shown above); "
        "nothing is signed yet.\n"
        "Then, on the Root CA host:\n"
        "  sudo ./pki.py root sign <CSR>",
    "root sign sent":
        f"The certificate was sent over SSH; the Root CA certificate "
        f"({PKI_DIR / 'certs' / 'ca.crt'}) was not. Copy it to the "
        f"Intermediate CA host yourself, into {PKI_DIR / 'certs'}/.\n"
        "Then, on the Intermediate CA host, check the chain:\n"
        "  sudo ./pki.py verify",
    "endentity gencsr sent":
        "The CSR was sent over SSH to the Intermediate CA host (path shown "
        "above); nothing is signed yet.\n"
        "Then, on the Intermediate CA host:\n"
        "  sudo ./pki.py intermediate sign <CSR>",
    "intermediate sign sent":
        f"The certificate was sent over SSH; the Root CA certificate and "
        f"{PKI_DIR / 'certs' / 'intermediate-ca.crt'} were not. Copy "
        f"them to the Endentity host yourself, into {PKI_DIR / 'certs'}/.\n"
        "Then, on the Endentity host:\n"
        "  sudo ./pki.py verify",
}

# operation -> (title, functions, ((openssl subcommand and flags, purpose)...))
TRACES = {
    "root gencert": (
        "Root CA key and certificate generation",
        (generate_root_cert, generate_encrypted_key),
        ((("genpkey",),
          "creates the Root CA RSA-4096 private key, encrypted with the "
          "passphrase you typed."),
         (("req", "-x509"),
          "builds the Root CA certificate and signs it with its own key "
          "(self-signed), using the v3_ca extensions of the configuration.")),
    ),
    "intermediate gencsr": (
        "Intermediate CA CSR generation",
        (generate_intermediate_csr, generate_encrypted_key),
        ((("genpkey",),
          "creates the Intermediate CA RSA-4096 private key, encrypted "
          "with the passphrase you typed."),
         (("req", "-new"),
          "creates a certificate signing request: the public key and "
          "subject, signed with the private key to prove possession.")),
    ),
    "root sign": (
        "Intermediate CA certificate signing (by the Root CA)",
        (sign_intermediate_csr, verify_csr),
        ((("req", "-verify"),
          "checks that the CSR signature is valid before anything is "
          "signed."),
         (("ca", "-extensions"),
          "issues the certificate signed by the Root CA key, applies the "
          "v3_intermediate_ca extensions (CA:TRUE) and records it in the "
          "CA database.")),
    ),
    "endentity gencsr": (
        "Endentity key and CSR generation",
        (generate_endentity_csr, generate_encrypted_key),
        ((("genpkey",),
          "creates the server RSA-4096 private key, encrypted with the "
          "passphrase you typed."),
         (("req", "-new"),
          "creates the server CSR with its IP SAN; the key never leaves "
          "this host.")),
    ),
    "intermediate sign": (
        "Endentity certificate signing (by the Intermediate CA)",
        (sign_endentity_csr, verify_csr),
        ((("req", "-verify"),
          "checks that the CSR signature is valid before anything is "
          "signed."),
         (("ca", "-extensions"),
          "issues the certificate signed by the Intermediate CA key, "
          "applies the server_cert extensions and records it in the CA "
          "database.")),
    ),
    "verify": (
        "PKI verification (read-only)",
        (verify_environment, check_chain, check_csr, check_certificate_file),
        ((("verify",),
          "builds the chain from a certificate up to the Root CA and "
          "checks signatures and validity dates."),
         (("req", "-verify"),
          "checks the self-signature of a CSR."),
         (("x509",),
          "reads certificate fields without modifying anything.")),
    ),
}

for _operation in ("intermediate gencsr", "root sign", "endentity gencsr",
                   "intermediate sign"):
    TRACES[_operation + " sent"] = TRACES[_operation]


def source_range(function):
    try:
        lines, start = inspect.getsourcelines(function)
        name = Path(inspect.getsourcefile(function)).name
    except (OSError, TypeError):
        return "source not available"
    return f"{name}, lines {start}-{start + len(lines) - 1}"


def format_command(command, indent="  ", width=78):
    tokens = [part if REDACTED in part else shlex.quote(part)
              for part in redact_command(command)]
    lines, line = [], ""
    for token in tokens:
        if line and len(indent) + len(line) + len(token) + 3 > width:
            lines.append(line + " \\")
            line = "  " + token
        else:
            line = f"{line} {token}" if line else token
    lines.append(line)
    return "\n".join(indent + text for text in lines)


def wrap(text, indent="  "):
    return textwrap.fill(text, width=78, initial_indent=indent,
                         subsequent_indent=indent + "  ")


def recorded_command(matcher):
    """First successfully executed openssl command matching the matcher."""
    subcommand, *flags = matcher
    for command, returncode in EXECUTED_OPENSSL:
        if (returncode == 0 and len(command) > 1 and command[1] == subcommand
                and all(flag in command for flag in flags)):
            return command
    return None


def print_trace(operation, details):
    title, functions, steps = TRACES[operation]
    print(f"Operation: {title}")
    for label, value in (details or {}).items():
        print(f"  {label}: {value}")

    print("\nPython implementation:")
    for function in functions:
        print(f"  Function: {function.__name__}()")
        print(f"  Source  : {source_range(function)}")

    print("\nOpenSSL:")
    shown = []
    for matcher, purpose in steps:
        command = recorded_command(matcher)
        if command:
            shown.append((command, matcher, purpose))
            print(format_command(command))
    if not shown:
        print("  (no OpenSSL command was recorded)")
    elif any(Path(part).name.startswith(".") for command, _, _ in shown
             for part in command if "/" in part):
        print(wrap("Files starting with '.' are temporary; they are renamed "
                   "into place once OpenSSL has succeeded."))

    if shown:
        print("\nPurpose:")
        for command, matcher, purpose in shown:
            print(wrap(f"{' '.join(matcher)}: {purpose}"))


def show_operation_result(operation, success, details=None):
    """Print the trace and next-step hint after a successful operation.

    Failures print nothing here: the handler already reported the error.
    """
    if not success:
        return

    trace = operation in TRACES
    hint = NEXT_STEPS.get(operation)
    if not trace and not hint:
        return

    print("\n" + "-" * 60)
    if trace:
        print_trace(operation, details)
    if hint:
        print(("\n" if trace else "") + "Next step:")
        for line in hint.splitlines():
            if line.startswith("  "):
                print("  " + line)
            else:
                print(textwrap.fill(line, width=78, initial_indent="  ",
                                    subsequent_indent="  "))


# (role, action) -> handler taking the parsed args.
COMMANDS = {
    ("root", "init"): lambda a: init_root(a.force, a.yes),
    ("root", "uninstall"): lambda a: uninstall_root(a.yes),
    ("root", "gencert"): lambda a: generate_root_cert(a.force, a.yes),
    ("root", "sign"): lambda a: sign_intermediate_csr(
        a.csr, a.force, a.yes, a.send_to),
    ("intermediate", "init"): lambda a: init_intermediate(a.force, a.yes),
    ("intermediate", "gencsr"): lambda a: generate_intermediate_csr(
        a.force, a.yes, a.send_to),
    ("intermediate", "sign"): lambda a: sign_endentity_csr(
        a.csr, a.force, a.yes, a.send_to),
    ("intermediate", "uninstall"): lambda a: uninstall_intermediate(a.yes),
    ("endentity", "init"): lambda a: init_endentity(a.force, a.yes),
    ("endentity", "gencsr"): lambda a: generate_endentity_csr(
        a.force, a.yes, a.send_to),
    ("endentity", "uninstall"): lambda a: uninstall_endentity(a.yes),
}


def main():
    args = build_parser().parse_args()
    EXECUTED_OPENSSL.clear()

    if args.role == "show":
        return show_environment()

    if args.role == "verify":
        code = verify_environment()
        show_operation_result("verify", code == 0)
        return code

    handler = COMMANDS.get((args.role, args.action))
    if handler:
        code = handler(args)
        details = {"CSR": args.csr} if hasattr(args, "csr") else None
        operation = f"{args.role} {args.action}"
        if getattr(args, "send_to", None):
            operation += " sent"
        show_operation_result(operation, code == 0, details)
        return code

    err(f"{args.role} {args.action} is not implemented yet.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

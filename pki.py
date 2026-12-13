#!/usr/bin/env python3

import argparse
import configparser
import os
import shutil
import socket
import sys
from pathlib import Path
import subprocess
import tempfile
import stat


SCRIPT_DIR = Path(__file__).resolve().parent

PKI_DIR = Path("/root/pki")
CONFIG_DIR = Path("/etc/pki-lab/root-ca")
ROOT_CONFIGS = SCRIPT_DIR / "configs" / "root-ca"

INTERMEDIATE_CONFIG_DIR = Path("/etc/pki-lab/intermediate-ca")
INTERMEDIATE_CONFIGS = SCRIPT_DIR / "configs" / "intermediate-ca"

CONFIGS = {
    "root": Path("/etc/pki-lab/root-ca/role.conf"),
    "intermediate": Path("/etc/pki-lab/intermediate-ca/role.conf"),
}

def generate_root_cert(force=False, yes=False):
    if not require_root() or not require_root_ca():
        return 1

    key_path = PKI_DIR / "private" / "ca.key"
    cert_path = PKI_DIR / "certs" / "ca.crt"
    config_path = CONFIG_DIR / "openssl.cnf"

    # Validate the initialized workspace.
    problem = validate_root_workspace()
    if problem:
        print(f"Error: {problem}", file=sys.stderr)
        return 1

    role, err = read_role_config(CONFIG_DIR / "role.conf")
    if err or role != "root":
        print(f"Error: {err or f'expected role root, found {role!r}'}",
              file=sys.stderr)
        return 1

    # Existing outputs are replaced only when explicitly requested.
    existing = []
    for path in (key_path, cert_path):
        if path.is_symlink():
            print(f"Error: refusing to overwrite symlink: {path}",
                  file=sys.stderr)
            return 1
        if path.exists():
            if not path.is_file():
                print(f"Error: output is not a regular file: {path}",
                      file=sys.stderr)
                return 1
            existing.append(path)

    # A partial key/certificate pair must be repaired manually; do not
    # silently create a mismatched CA state.
    if existing and len(existing) != 2:
        print(
            "Error: only one Root CA output exists. "
            "Resolve the incomplete key/certificate pair manually.",
            file=sys.stderr,
        )
        return 1

    if existing and not force:
        print(
            "Error: refusing to overwrite existing Root CA key/certificate. "
            "Use --force to replace them.",
            file=sys.stderr,
        )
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

    temp_key = None
    temp_cert = None

    try:
        # Create temporary output files.
        fd, temp_key = tempfile.mkstemp(
            prefix=".ca-key-",
            dir=key_path.parent,
        )
        os.close(fd)

        fd, temp_cert = tempfile.mkstemp(
            prefix=".ca-cert-",
            dir=cert_path.parent,
        )
        os.close(fd)

        # Generate an encrypted RSA-4096 private key.
        print("Generating encrypted Root CA private key...")
        subprocess.run(
            [
                "openssl", "genpkey",
                "-algorithm", "RSA",
                "-aes-256-cbc",
                "-pkeyopt", "rsa_keygen_bits:4096",
                "-out", temp_key,
            ],
            check=True,
        )

        os.chmod(temp_key, 0o600)

        # Generate the self-signed Root CA certificate.
        print("Generating self-signed Root CA certificate...")
        subprocess.run(
            [
                "openssl", "req",
                "-config", str(config_path),
                "-key", temp_key,
                "-new",
                "-x509",
                "-days", "3650",
                "-sha256",
                "-extensions", "v3_ca",
                "-out", temp_cert,
            ],
            check=True,
        )

        os.chmod(temp_cert, 0o644)

        # Move generated files into their final locations.
        os.replace(temp_key, key_path)
        temp_key = None

        os.replace(temp_cert, cert_path)
        temp_cert = None

        print("Root CA certificate generated successfully.")
        print(f"Private key : {key_path}")
        print(f"Certificate : {cert_path}")

        return 0

    except subprocess.CalledProcessError as error:
        print(
            f"Error: OpenSSL command failed (exit code {error.returncode}).",
            file=sys.stderr,
        )
        return 1

    except (OSError, KeyboardInterrupt) as error:
        if isinstance(error, KeyboardInterrupt):
            print("\nOperation interrupted.", file=sys.stderr)
        else:
            print(f"Error generating Root CA certificate: {error}",
                  file=sys.stderr)
        return 1

    finally:
        # Remove temporary files after success or failure.
        for path in (temp_key, temp_cert):
            if path:
                try:
                    os.unlink(path)
                except FileNotFoundError:
                    pass

def sign_intermediate_csr(csr, force=False, yes=False):
    if not require_root() or not require_root_ca():
        return 1

    csr_path = Path(csr)
    config_path = CONFIG_DIR / "openssl.cnf"
    role_path = CONFIG_DIR / "role.conf"
    certs_dir = PKI_DIR / "certs"
    output_path = certs_dir / "intermediate-ca.crt"

    # A. Validate the environment.
    problem = validate_root_workspace(require_ca=True)
    if problem:
        print(f"Error: {problem}", file=sys.stderr)
        return 1

    role, err = read_role_config(role_path)
    if err or role != "root":
        print(f"Error: {err or f'expected role root, found {role!r}'}",
              file=sys.stderr)
        return 1

    # B. Validate the CSR.
    if csr_path.is_symlink():
        print(f"Error: refusing to use symlink: {csr_path}", file=sys.stderr)
        return 1
    if not csr_path.exists():
        print(f"Error: CSR not found: {csr_path}", file=sys.stderr)
        return 1
    if not csr_path.is_file():
        print(f"Error: CSR is not a regular file: {csr_path}",
              file=sys.stderr)
        return 1

    try:
        verify = subprocess.run(
            ["openssl", "req", "-verify", "-noout", "-in", str(csr_path)],
            capture_output=True, text=True,
        )
        if verify.returncode != 0:
            print(f"Error: invalid CSR or signature: {csr_path}",
                  file=sys.stderr)
            if verify.stderr.strip():
                print(verify.stderr.strip(), file=sys.stderr)
            return 1

        subject = subprocess.run(
            ["openssl", "req", "-in", str(csr_path), "-noout",
             "-subject", "-nameopt", "RFC2253"],
            capture_output=True, text=True, check=True,
        )
    except subprocess.CalledProcessError as error:
        print(f"Error: unable to read CSR subject: {error.stderr.strip()}",
              file=sys.stderr)
        return 1
    except OSError as error:
        print(f"Error: unable to run openssl: {error}", file=sys.stderr)
        return 1

    print("CSR signature: OK")
    print(subject.stdout.strip())

    # C. Handle the output path.
    if output_path.is_symlink():
        print(f"Error: refusing to overwrite symlink: {output_path}",
              file=sys.stderr)
        return 1

    if output_path.exists():
        if not output_path.is_file():
            print(f"Error: output is not a regular file: {output_path}",
                  file=sys.stderr)
            return 1
        if not force:
            print(f"Error: refusing to overwrite existing certificate: "
                  f"{output_path}. Use --force to replace it.",
                  file=sys.stderr)
            return 1
        if not confirm_overwrite([output_path], yes):
            return 1
        print("Note: --force replaces the file only; existing CA database "
              "entries are kept and nothing is revoked.")

    # D/E. Sign into a temporary file, then move it into place.
    temp_cert = None

    try:
        fd, temp_cert = tempfile.mkstemp(prefix=".intermediate-",
                                         dir=certs_dir)
        os.close(fd)

        command = [
            "openssl", "ca",
            "-config", str(config_path),
            "-name", "CA_default",
            "-extensions", "v3_intermediate_ca",
            "-in", str(csr_path),
            "-out", temp_cert,
            "-notext",
            "-md", "sha256",
        ]
        if yes:
            command.append("-batch")

        print("Signing CSR with the Root CA (passphrase required)...")
        subprocess.run(command, check=True)

        # If signing was declined at the prompt, OpenSSL may still exit 0
        # without writing a certificate.
        check = subprocess.run(
            ["openssl", "x509", "-in", temp_cert, "-noout"],
            capture_output=True,
        )
        if check.returncode != 0:
            print("Error: no certificate was issued (signing declined?).",
                  file=sys.stderr)
            return 1

        os.chmod(temp_cert, 0o644)
        os.replace(temp_cert, output_path)
        temp_cert = None

        print("Intermediate CA certificate issued.")
        print(f"Certificate : {output_path}")
        return 0

    except subprocess.CalledProcessError as error:
        print(f"Error: OpenSSL signing failed (exit code {error.returncode}).",
              file=sys.stderr)
        return 1

    except KeyboardInterrupt:
        print("\nOperation interrupted.", file=sys.stderr)
        return 1

    except OSError as error:
        print(f"Error signing CSR: {error}", file=sys.stderr)
        return 1

    finally:
        if temp_cert:
            try:
                os.unlink(temp_cert)
            except FileNotFoundError:
                pass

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


def detect_role():
    hostname_roles = {
        "root-ca": "root",
        "intermediate-ca": "intermediate",
    }

    hostname = socket.gethostname()
    detected = hostname_roles.get(hostname)

    if detected:
        return detected, "hostname", None

    config_roles = []

    for role, path in CONFIGS.items():
        if not path.is_file():
            continue

        configured_role, err = read_role_config(path)

        if err or configured_role != role:
            return None, None, err or f"Invalid role configuration: {path}"

        config_roles.append(role)

    if len(config_roles) == 1:
        return config_roles[0], "config", None

    if len(config_roles) > 1:
        return None, None, "Multiple CA configurations found"

    return None, None, "Unable to determine CA role"

def check_environment():
    hostname = socket.gethostname()
    role, source, error = detect_role()

    # A hostname match alone is not proof of a healthy setup.
    if not error and source == "hostname":
        config_path = CONFIGS[role]
        if not config_path.is_file():
            error = f"not initialized: missing {config_path} (run '{role} init')"
        else:
            configured, err = read_role_config(config_path)
            if err:
                error = err
            elif configured != role:
                error = f"{config_path} declares {configured!r}, expected {role!r}"

    print("PKI Environment")
    print("----------------")
    print(f"Hostname : {hostname}")
    print(f"Role     : {role or 'Unknown'}")
    print(f"Source   : {source or 'None'}")

    if error:
        print("Status   : ERROR")
        print(f"Reason   : {error}")
        return 1

    print("Status   : OK")
    return 0


def require_root():
    if os.geteuid() != 0:
        print("Error: this operation requires root privileges.",
              file=sys.stderr)
        return False

    return True


def require_root_ca():
    if socket.gethostname() != "root-ca":
        print("Error: this operation must run on the root-ca VM.",
              file=sys.stderr)
        return False

    return True

def require_intermediate_ca():
    if socket.gethostname() != "intermediate-ca":
        print("Error: this operation must run on the intermediate-ca VM.",
              file=sys.stderr)
        return False

    return True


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


def init_root(force=False, yes=False):
    if not require_root() or not require_root_ca():
        return 1

    required_configs = [
        ROOT_CONFIGS / "openssl.cnf",
        ROOT_CONFIGS / "role.conf",
    ]

    # Validate source templates.
    for path in required_configs:
        if not path.is_file():
            print(f"Error: missing configuration template: {path}",
                  file=sys.stderr)
            return 1

    role, err = read_role_config(ROOT_CONFIGS / "role.conf")

    if err:
        print(f"Error: {err}", file=sys.stderr)
        return 1

    if role != "root":
        print(f"Error: expected role 'root', found {role!r}",
              file=sys.stderr)
        return 1

    try:
        # Deploy configuration templates; existing files are kept unless
        # --force is given.
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)

        overwrite = []
        for source in required_configs:
            destination = CONFIG_DIR / source.name

            if destination.is_symlink():
                print(f"Error: refusing to replace symlink: {destination}",
                      file=sys.stderr)
                return 1

            if destination.exists():
                if not destination.is_file():
                    print(f"Error: config destination is not a regular file: "
                          f"{destination}", file=sys.stderr)
                    return 1
                if force:
                    overwrite.append(destination)
                else:
                    print(f"Keeping existing configuration: {destination}")

        if overwrite and not confirm_overwrite(overwrite, yes):
            return 1

        for source in required_configs:
            destination = CONFIG_DIR / source.name

            if destination.exists() and not force:
                continue

            shutil.copy2(source, destination)
            action = "Updated" if destination in overwrite else "Installed"
            print(f"{action} configuration: {destination}")

        # Validate deployed role configuration.
        deployed_role, err = read_role_config(CONFIG_DIR / "role.conf")

        if err:
            print(f"Error: deployed configuration: {err}",
                  file=sys.stderr)
            return 1

        if deployed_role != "root":
            print(
                f"Error: expected deployed role 'root', "
                f"found {deployed_role!r}",
                file=sys.stderr
            )
            return 1

        # Create Root CA workspace.
        directories = [
            PKI_DIR,
            PKI_DIR / "private",
            PKI_DIR / "certs",
            PKI_DIR / "crl",
            PKI_DIR / "newcerts",
            PKI_DIR / "database",
        ]

        for directory in directories:
            directory.mkdir(parents=True, exist_ok=True)

        # Set restrictive permissions.
        os.chmod(PKI_DIR, 0o700)
        os.chmod(PKI_DIR / "private", 0o700)
        os.chmod(PKI_DIR / "database", 0o700)

        # Initialize database files without overwriting existing data.
        index = PKI_DIR / "database" / "index.txt"
        serial = PKI_DIR / "database" / "serial"

        index.touch(exist_ok=True)

        if not serial.exists():
            serial.write_text("1000\n")

        problem = validate_root_workspace()
        if problem:
            print(f"Error: workspace validation failed: {problem}",
                  file=sys.stderr)
            return 1

        print("Root CA workspace initialized.")
        return 0

    except OSError as error:
        print(f"Error initializing Root CA: {error}", file=sys.stderr)
        return 1

def validate_root_workspace(require_ca=False):
    """Return an error string, or None if the Root CA workspace is valid."""
    private_dirs = [PKI_DIR, PKI_DIR / "private", PKI_DIR / "database"]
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

    for path in private_dirs + other_dirs + files:
        if path.is_symlink():
            return f"symlink not allowed: {path}"

    for path in private_dirs + other_dirs:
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

    for path in private_dirs:
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode != 0o700:
            return f"insecure permissions {oct(mode)} on {path} (want 0o700)"

    if not (PKI_DIR / "database" / "serial").read_text().strip():
        return "serial file is empty"

    return None

def validate_intermediate_workspace():
    """Return an error string, or None if the workspace is valid."""
    private_dirs = [
        PKI_DIR,
        PKI_DIR / "private",
        PKI_DIR / "database",
    ]
    other_dirs = [
        PKI_DIR / "certs",
        PKI_DIR / "crl",
        PKI_DIR / "csr",
        PKI_DIR / "newcerts",
    ]
    files = [
        PKI_DIR / "database" / "index.txt",
        PKI_DIR / "database" / "serial",
    ]

    for path in private_dirs + other_dirs + files:
        if path.is_symlink():
            return f"symlink not allowed: {path}"

    for path in private_dirs + other_dirs:
        if not path.is_dir():
            return f"missing directory: {path}"

    for path in files:
        if not path.is_file():
            return f"missing file: {path}"

    for path in private_dirs:
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode != 0o700:
            return f"insecure permissions {oct(mode)} on {path} (want 0o700)"

    if not (PKI_DIR / "database" / "serial").read_text().strip():
        return "serial file is empty"

    return None


def init_intermediate(force=False, yes=False):
    if not require_root() or not require_intermediate_ca():
        return 1

    required_configs = [
        INTERMEDIATE_CONFIGS / "openssl.cnf",
        INTERMEDIATE_CONFIGS / "role.conf",
    ]

    # Validate source templates.
    for path in required_configs:
        if not path.is_file():
            print(f"Error: missing configuration template: {path}",
                  file=sys.stderr)
            return 1

    role, err = read_role_config(INTERMEDIATE_CONFIGS / "role.conf")

    if err:
        print(f"Error: {err}", file=sys.stderr)
        return 1

    if role != "intermediate":
        print(f"Error: expected role 'intermediate', found {role!r}",
              file=sys.stderr)
        return 1

    # Refuse unsafe workspace paths before changing anything.
    workspace = [
        PKI_DIR,
        PKI_DIR / "private",
        PKI_DIR / "certs",
        PKI_DIR / "crl",
        PKI_DIR / "csr",
        PKI_DIR / "newcerts",
        PKI_DIR / "database",
    ]

    for path in workspace:
        if path.is_symlink():
            print(f"Error: refusing to use symlink: {path}", file=sys.stderr)
            return 1
        if path.exists() and not path.is_dir():
            print(f"Error: not a directory: {path}", file=sys.stderr)
            return 1

    try:
        # Deploy configuration templates; existing files are kept unless
        # --force is given.
        INTERMEDIATE_CONFIG_DIR.mkdir(parents=True, exist_ok=True)

        overwrite = []
        for source in required_configs:
            destination = INTERMEDIATE_CONFIG_DIR / source.name

            if destination.is_symlink():
                print(f"Error: refusing to replace symlink: {destination}",
                      file=sys.stderr)
                return 1

            if destination.exists():
                if not destination.is_file():
                    print(f"Error: config destination is not a regular "
                          f"file: {destination}", file=sys.stderr)
                    return 1
                if force:
                    overwrite.append(destination)
                else:
                    print(f"Keeping existing configuration: {destination}")

        if overwrite and not confirm_overwrite(overwrite, yes):
            return 1

        for source in required_configs:
            destination = INTERMEDIATE_CONFIG_DIR / source.name

            if destination.exists() and not force:
                continue

            shutil.copy2(source, destination)
            action = "Updated" if destination in overwrite else "Installed"
            print(f"{action} configuration: {destination}")

        # Validate the deployed role configuration.
        deployed_role, err = read_role_config(
            INTERMEDIATE_CONFIG_DIR / "role.conf"
        )

        if err:
            print(f"Error: deployed configuration: {err}", file=sys.stderr)
            return 1

        if deployed_role != "intermediate":
            print(f"Error: expected deployed role 'intermediate', "
                  f"found {deployed_role!r}", file=sys.stderr)
            return 1

        # Create the workspace; sensitive directories are created 0700.
        PKI_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
        for name in ("private", "database"):
            (PKI_DIR / name).mkdir(mode=0o700, exist_ok=True)
        for name in ("certs", "crl", "csr", "newcerts"):
            (PKI_DIR / name).mkdir(exist_ok=True)

        # Also fix permissions on directories that already existed.
        for path in (PKI_DIR, PKI_DIR / "private", PKI_DIR / "database"):
            os.chmod(path, 0o700)

        # Initialize the database without overwriting existing data.
        index = PKI_DIR / "database" / "index.txt"
        serial = PKI_DIR / "database" / "serial"

        index.touch(exist_ok=True)

        if not serial.exists():
            serial.write_text("1000\n")

        # Validate the resulting structure.
        problem = validate_intermediate_workspace()
        if problem:
            print(f"Error: workspace validation failed: {problem}",
                  file=sys.stderr)
            return 1

        print("Intermediate CA workspace initialized.")
        print("Note: no certificate yet. It is issued later by the Root CA.")
        return 0

    except OSError as error:
        print(f"Error initializing Intermediate CA: {error}",
              file=sys.stderr)
        return 1

def generate_intermediate_csr(force=False, yes=False):
    if not require_root() or not require_intermediate_ca():
        return 1

    config_path = INTERMEDIATE_CONFIG_DIR / "openssl.cnf"
    role_path = INTERMEDIATE_CONFIG_DIR / "role.conf"
    key_path = PKI_DIR / "private" / "intermediate-ca.key"
    csr_path = PKI_DIR / "csr" / "intermediate-ca.csr"
    cert_path = PKI_DIR / "certs" / "intermediate-ca.crt"

    # Validate configuration.
    for path in (config_path, role_path):
        if path.is_symlink():
            print(f"Error: refusing to use symlink: {path}", file=sys.stderr)
            return 1
        if not path.is_file():
            print(f"Error: missing configuration file: {path}",
                  file=sys.stderr)
            return 1

    role, err = read_role_config(role_path)
    if err or role != "intermediate":
        print(f"Error: {err or f'expected role intermediate, found {role!r}'}",
              file=sys.stderr)
        return 1

    # Validate the workspace.
    problem = validate_intermediate_workspace()
    if problem:
        print(f"Error: workspace is not ready: {problem}. "
              "Run 'intermediate init' first.", file=sys.stderr)
        return 1

    # Existing outputs are replaced only when explicitly requested.
    existing = []
    for path in (key_path, csr_path):
        if path.is_symlink():
            print(f"Error: refusing to overwrite symlink: {path}",
                  file=sys.stderr)
            return 1
        if path.exists():
            if not path.is_file():
                print(f"Error: output is not a regular file: {path}",
                      file=sys.stderr)
                return 1
            existing.append(path)

    if existing and len(existing) != 2:
        print("Error: only one of key/CSR exists. "
              "Resolve the incomplete pair manually.", file=sys.stderr)
        return 1

    if existing and not force:
        print("Error: refusing to overwrite existing Intermediate CA "
              "key/CSR. Use --force to replace them.", file=sys.stderr)
        return 1

    if existing:
        if not confirm_overwrite(existing, yes):
            return 1
        if cert_path.exists():
            print(f"Warning: {cert_path} was issued for the old key and "
                  "will no longer match the new one.")

    temp_key = None
    temp_csr = None

    try:
        # Temporary files next to their final locations (same filesystem).
        fd, temp_key = tempfile.mkstemp(prefix=".ica-key-",
                                        dir=key_path.parent)
        os.close(fd)

        fd, temp_csr = tempfile.mkstemp(prefix=".ica-csr-",
                                        dir=csr_path.parent)
        os.close(fd)

        # Encrypted RSA-4096 private key (prompts for a passphrase).
        print("Generating encrypted Intermediate CA private key...")
        subprocess.run(
            [
                "openssl", "genpkey",
                "-algorithm", "RSA",
                "-aes-256-cbc",
                "-pkeyopt", "rsa_keygen_bits:4096",
                "-out", temp_key,
            ],
            check=True,
        )
        os.chmod(temp_key, 0o600)

        # CSR (prompts for the passphrase, then for the subject).
        print("Generating certificate signing request...")
        subprocess.run(
            [
                "openssl", "req",
                "-new",
                "-key", temp_key,
                "-config", str(config_path),
                "-sha256",
                "-out", temp_csr,
            ],
            check=True,
        )

        # Verify the CSR before installing anything.
        verify = subprocess.run(
            ["openssl", "req", "-verify", "-noout", "-in", temp_csr],
            capture_output=True, text=True,
        )
        if verify.returncode != 0:
            print("Error: generated CSR failed signature verification.",
                  file=sys.stderr)
            if verify.stderr.strip():
                print(verify.stderr.strip(), file=sys.stderr)
            return 1

        subject = subprocess.run(
            ["openssl", "req", "-in", temp_csr, "-noout",
             "-subject", "-nameopt", "RFC2253"],
            capture_output=True, text=True, check=True,
        )
        subject_line = subject.stdout.strip()

        print("CSR signature: OK")
        print(subject_line)

        attributes = [part.strip()
                      for part in subject_line.partition("=")[2].split(",")]
        if not any(a.startswith("CN=") and a[3:].strip() for a in attributes):
            print("Error: the CSR subject has no Common Name (CN).",
                  file=sys.stderr)
            return 1

        os.chmod(temp_csr, 0o644)

        # Install both files only now that everything succeeded.
        os.replace(temp_key, key_path)
        temp_key = None

        os.replace(temp_csr, csr_path)
        temp_csr = None

        print("Intermediate CA key and CSR generated successfully.")
        print(f"Private key : {key_path}")
        print(f"CSR         : {csr_path}")
        return 0

    except subprocess.CalledProcessError as error:
        print(f"Error: OpenSSL command failed (exit code {error.returncode}).",
              file=sys.stderr)
        return 1

    except KeyboardInterrupt:
        print("\nOperation interrupted.", file=sys.stderr)
        return 1

    except OSError as error:
        print(f"Error generating Intermediate CA CSR: {error}",
              file=sys.stderr)
        return 1

    finally:
        # Remove temporary files after success or failure.
        for path in (temp_key, temp_csr):
            if path:
                try:
                    os.unlink(path)
                except FileNotFoundError:
                    pass

def uninstall_root(yes=False):
    if not require_root() or not require_root_ca():
        return 1

    targets = [CONFIG_DIR, PKI_DIR]

    # Validate target paths before deletion.
    for target in targets:
        if target.is_symlink():
            print(f"Error: refusing to remove symlink: {target}",
                  file=sys.stderr)
            return 1

        parent = target.parent

        if not parent.exists() and not parent.is_symlink():
            continue  # nothing to remove; reported as "Not found" below

        if parent.is_symlink() or not parent.is_dir():
            print(f"Error: invalid parent directory: {parent}",
                  file=sys.stderr)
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

        print("Root CA environment uninstalled.")
        return 0

    except OSError as error:
        print(f"Error during uninstall: {error}", file=sys.stderr)
        return 1


def add_common_options(parser, defaults=False):
    """Add options accepted before or after a command."""
    default = False if defaults else argparse.SUPPRESS
    parser.add_argument(
        "-f", "--force",
        action="store_true",
        default=default,
        help="allow replacing existing regular output/config files",
    )
    parser.add_argument(
        "--yes",
        action="store_true",
        default=default,
        help="skip interactive confirmation prompts",
    )


def main():
    parser = argparse.ArgumentParser(
        description="PKI Lab management CLI"
    )
    add_common_options(parser, defaults=True)

    roles = parser.add_subparsers(dest="role", required=True)

    # Root CA
    root = roles.add_parser("root", help="Root CA operations")
    add_common_options(root)
    root_cmds = root.add_subparsers(dest="action", required=True)

    for name, help_text in (
        ("init", "Initialize Root CA"),
        ("uninstall", "Remove Root CA environment"),
        ("gencert", "Generate Root CA certificate"),
        ("sign", "Sign Intermediate CA CSR"),
    ):
        command = root_cmds.add_parser(name, help=help_text)
        if name == "sign":
            command.add_argument(
                "csr",
                metavar="CSR",
                help="path to the Intermediate CA certificate request",
            )
        add_common_options(command)

    # Intermediate CA
    intermediate = roles.add_parser(
        "intermediate",
        help="Intermediate CA operations"
    )
    add_common_options(intermediate)
    intermediate_cmds = intermediate.add_subparsers(
        dest="action",
        required=True
    )

    for name, help_text in (
        ("init", "Initialize Intermediate CA"),
        ("uninstall", "Remove Intermediate CA (not implemented yet)"),
        ("gencsr", "Generate Intermediate CA CSR"),
    ):
        command = intermediate_cmds.add_parser(name, help=help_text)
        add_common_options(command)

    # General environment check
    check = roles.add_parser("check", help="Check current CA environment")
    add_common_options(check)

    args = parser.parse_args()

    if args.role == "check":
        return check_environment()

    if args.role == "root":
        if args.action == "init":
            return init_root(force=args.force, yes=args.yes)
        if args.action == "uninstall":
            return uninstall_root(yes=args.yes)
        if args.action == "gencert":
            return generate_root_cert(force=args.force, yes=args.yes)
        if args.action == "sign":
            return sign_intermediate_csr(args.csr,
                                         force=args.force,
                                         yes=args.yes)

    if args.role == "intermediate":
        if args.action == "init":
            return init_intermediate(force=args.force, yes=args.yes)
        if args.action == "gencsr":
            return generate_intermediate_csr(force=args.force, yes=args.yes)

    print(f"Error: {args.role} {args.action} is not implemented yet.",
          file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

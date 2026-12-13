#!/usr/bin/env python3

import argparse
import configparser
import os
import shutil
import socket
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent

PKI_DIR = Path("/root/pki")
CONFIG_DIR = Path("/etc/pki-lab/root-ca")
ROOT_CONFIGS = SCRIPT_DIR / "configs" / "root-ca"

CONFIGS = {
    "root": Path("/etc/pki-lab/root-ca/role.conf"),
    "intermediate": Path("/etc/pki-lab/intermediate-ca/role.conf"),
}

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


def init_root():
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
        # Deploy configuration templates without overwriting existing files.
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)

        for source in required_configs:
            destination = CONFIG_DIR / source.name

            if destination.exists():
                print(f"Keeping existing configuration: {destination}")
                continue

            shutil.copy2(source, destination)
            print(f"Installed configuration: {destination}")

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

        print("Root CA workspace initialized.")
        return 0

    except OSError as error:
        print(f"Error initializing Root CA: {error}", file=sys.stderr)
        return 1

def uninstall_root():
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

        if parent.is_symlink() or not parent.is_dir():
            print(f"Error: invalid parent directory: {parent}",
                  file=sys.stderr)
            return 1

    print("The following directories will be permanently removed:")
    for target in targets:
        print(f"  {target}")

    print("\nThis includes private keys, certificates and CA database data.")

    try:
        answer = input("\nType 'root' to confirm: ")
    except (EOFError, KeyboardInterrupt):
        print("\nUninstall cancelled.")
        return 1

    if answer != "root":
        print("Uninstall cancelled.")
        return 1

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


def main():
    parser = argparse.ArgumentParser(
        description="PKI Lab management CLI"
    )

    roles = parser.add_subparsers(dest="role", required=True)

    # Root CA
    root = roles.add_parser("root", help="Root CA operations")
    root_cmds = root.add_subparsers(dest="action", required=True)

    root_cmds.add_parser("init", help="Initialize Root CA")
    root_cmds.add_parser("uninstall", help="Remove Root CA environment")
    root_cmds.add_parser("gencert", help="Generate Root CA certificate")
    root_cmds.add_parser("sign", help="Sign Intermediate CA CSR")

    # Intermediate CA
    intermediate = roles.add_parser(
        "intermediate",
        help="Intermediate CA operations"
    )
    intermediate_cmds = intermediate.add_subparsers(
        dest="action",
        required=True
    )

    intermediate_cmds.add_parser("init", help="Initialize Intermediate CA")
    intermediate_cmds.add_parser("uninstall", help="Remove Intermediate CA")
    intermediate_cmds.add_parser("gencsr", help="Generate Intermediate CA CSR")

    # General environment check
    roles.add_parser("check", help="Check current CA environment")

    args = parser.parse_args()

    if args.role == "check":
        return check_environment()

    if args.role == "root":
        if args.action == "init":
            return init_root()
        if args.action == "uninstall":
            return uninstall_root()

    print(f"Error: {args.role} {args.action} is not implemented yet.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

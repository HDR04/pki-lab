#!/usr/bin/env python3

import argparse
import socket
from pathlib import Path

PKI_DIR = Path("/root/pki")

CONFIGS = {
    "root": Path("/etc/pki-lab/root-ca/openssl.cnf"),
    "intermediate": Path("/etc/pki-lab/intermediate-ca/openssl.cnf"),
}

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
        if path.is_file():
            config_roles.append(role)

    if len(config_roles) == 1:
        return config_roles[0], "config", None

    if len(config_roles) > 1:
        return None, None, "Multiple CA configurations found"

    directory_roles = {
        "root": PKI_DIR / "root-ca",
        "intermediate": PKI_DIR / "intermediate-ca",
    }

    existing = [
        role for role, path in directory_roles.items()
        if path.is_dir()
    ]

    if len(existing) == 1:
        return existing[0], "directory", None

    if len(existing) > 1:
        return None, None, "Multiple CA workspaces found"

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
        print(f"Status   : ERROR")
        print(f"Reason   : {error}")
        return 1

    print("Status   : OK")
    return 0

def main():
    parser = argparse.ArgumentParser(
        description="PKI Lab management CLI"
    )

    roles = parser.add_subparsers(dest="role", required=True)

    # Root CA
    root = roles.add_parser("root", help="Root CA operations")
    root_cmds = root.add_subparsers(dest="action", required=True)

    root_cmds.add_parser("init", help="Initialize Root CA")
    root_cmds.add_parser("gencert", help="Generate Root CA certificate")
    root_cmds.add_parser("sign", help="Sign Intermediate CA CSR")

    # Intermediate CA
    intermediate = roles.add_parser(
        "intermediate",
        help="Intermediate CA operations"
    )
    intermediate_cmds = intermediate.add_subparsers(dest="action", required=True)

    intermediate_cmds.add_parser("init", help="Initialize Intermediate CA")
    intermediate_cmds.add_parser("gencsr", help="Generate Intermediate CA CSR")

    # General environment check
    roles.add_parser("check", help="Check current CA environment")

    args = parser.parse_args()

    print(args)
    if args.role == "check":
        return check_environment()

if __name__ == "__main__":
    raise SystemExit(main())

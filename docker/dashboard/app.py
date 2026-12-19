"""Read-only PKI Lab demo dashboard. Runs on the host, never inside a container."""
import os
import subprocess
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).resolve().parents[2]
ENV = {**os.environ, "COMPOSE_FILE": "docker/compose.yaml:docker/compose.dev.yaml"}
SERVER = "192.168.57.30"
CA = "/exchange/certs/ca.crt"
REQ = f"printf 'GET / HTTP/1.1\\r\\nHost: {SERVER}\\r\\nConnection: close\\r\\n\\r\\n'"


def compose(*args, timeout=30):
    r = subprocess.run(["docker", "compose", *args], cwd=ROOT, env=ENV,
                       capture_output=True, text=True, timeout=timeout)
    return (r.stdout + r.stderr).strip()


def in_container(service, script):
    return compose("exec", "-T", service, "sh", "-c", script)


def tls_test(opts, expected):
    script = (f"{REQ} | openssl s_client -connect {SERVER}:443 {opts} 2>&1 "
              "| grep -E 'Verif|return code'")
    out = in_container("client", script)
    code = next((l.split(":")[1].split("(")[0].strip()
                 for l in out.splitlines() if "return code" in l), None)
    return code, out


st.set_page_config(page_title="PKI Lab", layout="wide")
st.title("PKI Lab: demo dashboard")
st.caption("Read-only. Signing and passphrases stay in the terminal.")

st.header("1. Containers")
if st.button("Refresh"):
    pass
st.code(compose("ps"))

st.header("2. pki.py verify")
cols = st.columns(3)
for col, svc in zip(cols, ["root-ca", "intermediate-ca", "www-server"]):
    if col.button(f"Verify {svc}"):
        out = in_container(svc, "./pki.py verify")
        for line in out.splitlines():
            if line.startswith("[PASS]"):
                col.success(line[7:])
            elif line.startswith("[WARN]"):
                col.warning(line[7:])
            elif line.startswith("[FAIL]"):
                col.error(line[7:])
            elif line.startswith("Summary"):
                col.info(line)

st.header("3. TLS tests (from the client container)")
TESTS = [
    ("Valid chain", f"-CAfile {CA} -verify_ip {SERVER}", "0"),
    ("Wrong IP", f"-CAfile {CA} -verify_ip 192.168.57.31", "64"),
    ("Without Root", "-CAfile /exchange/certs/intermediate-ca.crt "
                     f"-no-CApath -no-CAstore -verify_ip {SERVER}", "2"),
]
if st.button("Run TLS tests"):
    for name, opts, expected in TESTS:
        code, out = tls_test(opts, expected)
        if code is None:
            st.error(f"{name}: no answer (is Nginx started with start-nginx?)")
        elif code == expected:
            st.success(f"{name}: code {code} (expected {expected})")
        else:
            st.error(f"{name}: code {code}, expected {expected}")
        with st.expander(f"{name}: raw output"):
            st.code(out)

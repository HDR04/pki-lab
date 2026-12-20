"""Read-only PKI Lab demo dashboard. Runs on the host, never inside a container."""
import json
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).resolve().parents[2]
ENV = {**os.environ, "COMPOSE_FILE": "docker/compose.yaml:docker/compose.dev.yaml"}
SERVER = "192.168.57.30"
CA = "/exchange/certs/ca.crt"
SERVICES = {"root-ca": "192.168.57.10", "intermediate-ca": "192.168.57.20",
            "www-server": SERVER, "client": "192.168.57.40"}
REQ = f"printf 'GET / HTTP/1.1\\r\\nHost: {SERVER}\\r\\nConnection: close\\r\\n\\r\\n'"
CERTS = [("Root CA", "root-ca", "/root/pki/certs/ca.crt"),
         ("Intermediate CA", "intermediate-ca", "/root/pki/certs/intermediate-ca.crt"),
         ("Server (endentity)", "www-server", "/root/pki/certs/endentity.crt")]

st.set_page_config(page_title="PKI Lab", page_icon="🔐", layout="wide")
st.markdown("""<style>
.card{border:1px solid #3a3f4b;border-radius:10px;padding:10px 14px;margin-bottom:8px}
.ok{border-left:6px solid #2ecc71}.bad{border-left:6px solid #e74c3c}
.warn{border-left:6px solid #f1c40f}.info{border-left:6px solid #3498db}
.card small{opacity:.75}
</style>""", unsafe_allow_html=True)


def run(cmd, timeout=30):
    try:
        r = subprocess.run(cmd, cwd=ROOT, env=ENV, capture_output=True,
                           text=True, timeout=timeout)
        return (r.stdout + r.stderr).strip()
    except Exception as e:  # timeout, docker missing...
        return f"ERROR: {e}"


def sh(service, script):
    return run(["docker", "compose", "exec", "-T", service, "sh", "-c", script])


def card(kind, title, detail=""):
    st.markdown(f'<div class="card {kind}"><b>{title}</b><br><small>{detail}</small></div>',
                unsafe_allow_html=True)


def report(key, text):
    st.session_state.setdefault("report", {})[key] = text


# ---------------- data collectors ----------------
def preflight():
    running = run(["docker", "compose", "ps", "--status", "running", "--services"]).split()
    items = [("ok" if s in running else "bad", s,
              f"{ip} - " + ("running" if s in running else "NOT running"))
             for s, ip in SERVICES.items()]
    nginx = sh("www-server", "grep -ci ':01BB' /proc/net/tcp").strip()
    items.append(("ok", "Nginx", "listening on 443") if nginx not in ("", "0") and nginx.isdigit()
                 else ("bad", "Nginx", "not listening: run start-nginx in www-server"))
    for s in ("www-server", "client"):
        ok = "ok" in sh(s, f"test -f {CA} && echo ok")
        items.append(("ok" if ok else "bad", f"{s}: ca.crt",
                      "reachable" if ok else "missing"))
    crl = sh("client", "openssl crl -in /exchange/crl/intermediate-ca.crl -noout -nextupdate")
    items.append(("ok" if "nextUpdate" in crl else "warn", "CRL", crl))
    return items


def cert_info(svc, path):
    out = sh(svc, f"openssl x509 -in {path} -noout -subject -issuer -serial -enddate "
                  "-ext subjectAltName,basicConstraints 2>&1")
    info = {"raw": out}
    for line in out.splitlines():
        for k in ("subject", "issuer", "serial", "notAfter"):
            if line.startswith(k + "="):
                info[k] = line.split("=", 1)[1].strip()
    try:
        end = datetime.strptime(info["notAfter"], "%b %d %H:%M:%S %Y %Z")
        info["days"] = (end.replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)).days
    except (KeyError, ValueError):
        info["days"] = None
    return info


def verify(svc):
    out = sh(svc, "./pki.py verify")
    res = {"PASS": [], "WARN": [], "FAIL": []}
    for line in out.splitlines():
        for k in res:
            if line.startswith(f"[{k}]"):
                res[k].append(line[len(k) + 3:].strip())
    return res, out


def tls(opts):
    out = sh("client", f"{REQ} | openssl s_client -connect {SERVER}:443 {opts} 2>&1 "
                       "| grep -E 'Verif|return code'")
    code = next((l.split(":")[1].split("(")[0].strip()
                 for l in out.splitlines() if "return code" in l), None)
    return code, out


# ---------------- header ----------------
st.title("🔐 PKI Lab: demo dashboard")
st.caption("Read-only. Signing, revocation and passphrases stay in the terminal.")

if "pre" not in st.session_state:
    st.session_state.pre = preflight()
pre = st.session_state.pre
n_ok = sum(1 for k, _, _ in pre if k == "ok")
n_bad = sum(1 for k, _, _ in pre if k == "bad")
m1, m2, m3, m4 = st.columns(4)
m1.metric("Checks OK", f"{n_ok}/{len(pre)}")
m2.metric("Failures", n_bad)
m3.metric("Hierarchy", "Root > Inter > Server")
m4.metric("Network", "192.168.57.0/24")

tabs = st.tabs(["Overview", "Certificates", "Verify", "Security",
                "TLS tests", "Revocation", "Report"])

# ---------------- Overview ----------------
with tabs[0]:
    left, right = st.columns([1, 1])
    with left:
        st.subheader("Pre-flight check")
        if st.button("Re-run pre-flight"):
            st.session_state.pre = pre = preflight()
        for kind, title, detail in pre:
            card(kind, title, detail)
        report("Pre-flight", "\n".join(f"- [{k.upper()}] {t}: {d}" for k, t, d in pre))
    with right:
        st.subheader("Architecture")
        st.graphviz_chart("""digraph {
          rankdir=LR; node [shape=box, style="rounded,filled", fontname=Helvetica];
          root [label="Root CA\\n192.168.57.10", fillcolor="#c0392b", fontcolor=white];
          inter [label="Intermediate CA\\n192.168.57.20", fillcolor="#e67e22", fontcolor=white];
          srv [label="www-server (Nginx)\\n192.168.57.30", fillcolor="#27ae60", fontcolor=white];
          cli [label="client (tests)\\n192.168.57.40", fillcolor="#2980b9", fontcolor=white];
          root -> inter [label="signs"]; inter -> srv [label="signs"];
          cli -> srv [label="TLS", style=dashed];
        }""")
        st.caption("Exchange volumes: each side writes only what it produces, "
                   "the other side mounts read-only. Private keys never leave their container.")

# ---------------- Certificates ----------------
with tabs[1]:
    if st.button("Load certificates"):
        st.session_state.certs = {n: cert_info(s, p) for n, s, p in CERTS}
    lines = []
    for name, info in st.session_state.get("certs", {}).items():
        days = info.get("days")
        kind = "bad" if days is None or days < 0 else "warn" if days < 30 else "ok"
        card(kind, name, f"{info.get('subject', '?')} | issuer: {info.get('issuer', '?')}<br>"
                         f"serial {info.get('serial', '?')} | expires {info.get('notAfter', '?')} "
                         f"({days} days left)")
        with st.expander(f"{name}: extensions"):
            st.code(info["raw"])
        lines.append(f"- {name}: {info.get('subject')} (issuer {info.get('issuer')}), "
                     f"serial {info.get('serial')}, {days} days left")
    if lines:
        report("Certificates", "\n".join(lines))

# ---------------- Verify ----------------
with tabs[2]:
    if st.button("Run pki.py verify on all roles"):
        st.session_state.ver = {s: verify(s) for s in ("root-ca", "intermediate-ca", "www-server")}
    lines = []
    cols = st.columns(3)
    for col, (svc, (res, raw)) in zip(cols, st.session_state.get("ver", {}).items()):
        with col:
            st.markdown(f"**{svc}**")
            a, b, c = st.columns(3)
            a.metric("PASS", len(res["PASS"]))
            b.metric("WARN", len(res["WARN"]))
            c.metric("FAIL", len(res["FAIL"]))
            for t in res["FAIL"]:
                card("bad", t)
            for t in res["WARN"]:
                card("warn", t)
            with st.expander("Passed checks"):
                for t in res["PASS"]:
                    st.write("✅ " + t)
        lines.append(f"- {svc}: {len(res['PASS'])} pass, {len(res['WARN'])} warn, "
                     f"{len(res['FAIL'])} fail")
    if lines:
        report("pki.py verify", "\n".join(lines))

# ---------------- Security ----------------
with tabs[3]:
    if st.button("Inspect containers"):
        rows = []
        for svc in SERVICES:
            raw = run(["docker", "inspect", f"pki-{svc}"])
            try:
                hc = json.loads(raw)[0]["HostConfig"]
                rows.append({"container": svc,
                             "cap_drop": ",".join(hc.get("CapDrop") or []) or "-",
                             "cap_add": ",".join(hc.get("CapAdd") or []) or "-",
                             "no-new-privileges": "no-new-privileges:true" in (hc.get("SecurityOpt") or []),
                             "pids_limit": hc.get("PidsLimit"),
                             "read_only": hc.get("ReadonlyRootfs")})
            except (ValueError, IndexError, KeyError):
                rows.append({"container": svc, "cap_drop": raw[:60]})
        st.session_state.sec = rows
    if "sec" in st.session_state:
        st.table(st.session_state.sec)
        st.caption("read_only is false when compose.dev.yaml is applied (development only). "
                   "Network pki-network is internal: no outbound access.")
        report("Hardening", "\n".join(f"- {r['container']}: {r}" for r in st.session_state.sec))

# ---------------- TLS ----------------
with tabs[4]:
    TESTS = [("Valid chain", "positive", f"-CAfile {CA} -verify_ip {SERVER}", "0"),
             ("Wrong IP", "negative", f"-CAfile {CA} -verify_ip 192.168.57.31", "64"),
             ("Without Root", "negative",
              f"-CAfile /exchange/certs/intermediate-ca.crt -no-CApath -no-CAstore -verify_ip {SERVER}", "2")]
    st.caption("0 = OK | 64 = IP address mismatch | 2 = issuer certificate missing. "
               "A green negative test means the client correctly refused.")
    if st.button("Run TLS tests"):
        st.session_state.tls = [(n, t, e, *tls(o)) for n, t, o, e in TESTS]
        st.session_state.neg = sh("client", f"{REQ} | openssl s_client -connect {SERVER}:443 "
                                            f"-CAfile {CA} 2>&1 | grep -E '^New,|Protocol|Cipher'")
    lines = []
    for n, t, e, code, out in st.session_state.get("tls", []):
        if code is None:
            card("bad", f"{n} ({t})", "no answer: is Nginx started with start-nginx?")
        else:
            card("ok" if code == e else "bad", f"{n} ({t})", f"code {code}, expected {e}")
        with st.expander(f"{n}: raw output"):
            st.code(out)
        lines.append(f"- {n} ({t}): code {code}, expected {e}")
    if "neg" in st.session_state:
        st.subheader("Negotiated parameters")
        st.code(st.session_state.neg)
    if lines:
        report("TLS tests", "\n".join(lines))

# ---------------- Revocation ----------------
with tabs[5]:
    if st.button("Load database and CRL"):
        st.session_state.idx = sh("intermediate-ca", "cat /root/pki/database/index.txt")
        st.session_state.crl = sh("intermediate-ca",
                                  "openssl crl -in /root/pki/crl/intermediate-ca.crl -noout "
                                  "-crlnumber -lastupdate -nextupdate")
        st.session_state.crlser = sh("intermediate-ca",
                                     "openssl crl -in /root/pki/crl/intermediate-ca.crl -noout -text "
                                     "| grep 'Serial Number'")
    if "idx" in st.session_state:
        rows = []
        for line in st.session_state.idx.splitlines():
            f = line.split("\t")
            if len(f) >= 6:
                rows.append({"status": {"V": "Valid", "R": "Revoked"}.get(f[0], f[0]),
                             "serial": f[3], "revocation": f[2] or "-", "subject": f[5]})
        st.table(rows)
        st.code(st.session_state.crl)
        in_crl = [l.split(":")[1].strip().upper()
                  for l in st.session_state.crlser.splitlines() if ":" in l]
        st.subheader("Is this serial revoked?")
        s = st.text_input("Serial (e.g. 1001)").strip().upper()
        if s:
            card("bad" if s in in_crl else "ok", f"Serial {s}",
                 "listed in the CRL: REVOKED" if s in in_crl else "not in the CRL")
        report("Revocation", f"- Revoked serials in CRL: {', '.join(in_crl)}\n```\n{st.session_state.crl}\n```")

# ---------------- Report ----------------
with tabs[6]:
    rep = st.session_state.get("report", {})
    md = f"# PKI Lab report\n\nGenerated: {datetime.now():%Y-%m-%d %H:%M}\n\n" + \
         "\n\n".join(f"## {k}\n{v}" for k, v in rep.items())
    st.download_button("Download report (Markdown)", md, file_name="pki-lab-report.md")
    st.markdown(md if rep else "_Run the checks in the other tabs first._")

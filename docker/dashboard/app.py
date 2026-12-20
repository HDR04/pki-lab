"""Read-only PKI Lab demo dashboard. Runs on the host, never inside a container."""
import html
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

CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Poppins:wght@300;400;500;600;700&family=Space+Grotesk:wght@400;500;700&family=JetBrains+Mono:wght@500;700&display=swap');
:root{--primary:#6366f1;--violet:#8b5cf6;--pink:#ec4899;--cyan:#06b6d4;
--ok:#10b981;--warn:#f59e0b;--bad:#ef4444;--t2:#a1a1aa;--tm:#6b7280}
.stApp{background:linear-gradient(135deg,#0a0a0f 0%,#0f0f1a 50%,#1a1a2e 100%);
font-family:'Poppins',-apple-system,'Segoe UI',sans-serif;color:#fff}
.stApp::before{content:'';position:fixed;inset:0;z-index:0;pointer-events:none;
background:radial-gradient(circle at 20% 15%,rgba(99,102,241,.16),transparent 45%),
radial-gradient(circle at 85% 80%,rgba(236,72,153,.10),transparent 45%),
radial-gradient(circle at 50% 50%,rgba(6,182,212,.06),transparent 45%)}
footer,#MainMenu{visibility:hidden}
.hero{background:linear-gradient(135deg,rgba(99,102,241,.15),rgba(139,92,246,.10) 50%,rgba(236,72,153,.08));
backdrop-filter:blur(20px);border:1px solid rgba(99,102,241,.3);border-radius:28px;
padding:2.2rem 2rem;margin:.5rem 0 1.5rem;text-align:center;position:relative;overflow:hidden;
box-shadow:0 25px 50px -12px rgba(0,0,0,.45),inset 0 1px 0 rgba(255,255,255,.1)}
.hero::before{content:'';position:absolute;top:0;left:-100%;width:100%;height:3px;
background:linear-gradient(90deg,transparent,#3b82f6,#8b5cf6,transparent);animation:shim 4s infinite}
@keyframes shim{to{left:100%}}
.hero h1{font-family:'Space Grotesk',sans-serif;font-weight:700;font-size:clamp(2rem,4.5vw,3.4rem);
margin:0 0 .4rem;background:linear-gradient(135deg,#6366f1,#8b5cf6,#ec4899,#06b6d4,#10b981);
background-size:300% 300%;-webkit-background-clip:text;background-clip:text;
-webkit-text-fill-color:transparent;animation:grad 6s ease-in-out infinite}
@keyframes grad{0%,100%{background-position:0 50%}50%{background-position:100% 50%}}
.hero p{color:var(--t2);font-size:1.05rem;margin:0 0 1rem}
.pill{display:inline-flex;align-items:center;gap:.6rem;padding:.5rem 1.1rem;border-radius:50px;
font-family:'Space Grotesk',sans-serif;font-weight:600;font-size:.9rem;background:rgba(26,26,46,.6);
border:1px solid rgba(255,255,255,.12)}
.dot{width:11px;height:11px;border-radius:50%}
.dot.ok{background:var(--ok);animation:pk 2s infinite}
.dot.bad{background:var(--bad);animation:pb 2s infinite}
@keyframes pk{0%,100%{box-shadow:0 0 0 0 rgba(16,185,129,.7)}50%{box-shadow:0 0 0 9px rgba(16,185,129,0)}}
@keyframes pb{0%,100%{box-shadow:0 0 0 0 rgba(239,68,68,.7)}50%{box-shadow:0 0 0 9px rgba(239,68,68,0)}}
.kpi{background:linear-gradient(135deg,rgba(26,26,46,.8),rgba(15,15,26,.6));backdrop-filter:blur(18px);
border:1px solid rgba(255,255,255,.1);border-top:3px solid var(--primary);border-radius:20px;
padding:1.2rem 1rem;text-align:center;transition:all .35s ease}
.kpi:hover{transform:translateY(-6px);box-shadow:0 25px 50px rgba(99,102,241,.3);border-color:rgba(99,102,241,.5)}
.kpi .v{font-family:'JetBrains Mono',monospace;font-weight:700;font-size:2.2rem;
background:linear-gradient(135deg,#6366f1,#8b5cf6,#ec4899);-webkit-background-clip:text;
background-clip:text;-webkit-text-fill-color:transparent}
.kpi .l{color:var(--t2);text-transform:uppercase;letter-spacing:.14em;font-size:.72rem;
font-family:'Space Grotesk',sans-serif;font-weight:600}
.pc{background:linear-gradient(135deg,rgba(26,26,46,.6),rgba(15,15,26,.4));backdrop-filter:blur(16px);
border:1px solid rgba(255,255,255,.1);border-left:6px solid var(--primary);border-radius:16px;
padding:.8rem 1.1rem;margin-bottom:.6rem;transition:all .3s ease}
.pc:hover{transform:translateX(4px);box-shadow:0 12px 30px rgba(0,0,0,.35)}
.pc.ok{border-left-color:var(--ok)}.pc.bad{border-left-color:var(--bad)}
.pc.warn{border-left-color:var(--warn)}.pc.info{border-left-color:var(--cyan)}
.pc .pt{font-weight:600;font-size:.98rem}
.pc .pd{color:var(--t2);font-size:.82rem;margin-top:.15rem;font-family:'JetBrains Mono',monospace}
.stButton>button,.stDownloadButton>button{background:linear-gradient(135deg,#6366f1,#8b5cf6 50%,#ec4899);
border:none;border-radius:14px;color:#fff;font-weight:600;font-family:'Space Grotesk',sans-serif;
padding:.6rem 1.6rem;box-shadow:0 8px 28px rgba(99,102,241,.4);transition:all .3s ease}
.stButton>button:hover,.stDownloadButton>button:hover{transform:translateY(-3px) scale(1.03);
box-shadow:0 16px 36px rgba(99,102,241,.6);color:#fff}
.stTabs [data-baseweb="tab-list"]{gap:.4rem}
.stTabs [data-baseweb="tab"]{background:rgba(26,26,46,.5);border-radius:12px;padding:.5rem 1.1rem;
font-family:'Space Grotesk',sans-serif}
.stTabs [aria-selected="true"]{background:linear-gradient(135deg,#6366f1,#8b5cf6)!important;color:#fff}
h2,h3{font-family:'Space Grotesk',sans-serif!important}
::-webkit-scrollbar{width:10px}::-webkit-scrollbar-track{background:#0f0f1a}
::-webkit-scrollbar-thumb{background:linear-gradient(135deg,#6366f1,#8b5cf6);border-radius:6px}
</style>
"""
st.markdown(CSS, unsafe_allow_html=True)


def run(cmd, timeout=30):
    try:
        r = subprocess.run(cmd, cwd=ROOT, env=ENV, capture_output=True,
                           text=True, timeout=timeout)
        return (r.stdout + r.stderr).strip()
    except Exception as e:  # timeout, docker missing...
        return f"ERROR: {e}"


def sh(service, script):
    return run(["docker", "compose", "exec", "-T", service, "sh", "-c", script])


def esc(text):
    return html.escape(str(text)).replace("\n", "<br>")


def card(kind, title, detail=""):
    st.markdown(f'<div class="pc {kind}"><div class="pt">{esc(title)}</div>'
                f'<div class="pd">{esc(detail)}</div></div>', unsafe_allow_html=True)


def kpi(col, value, label):
    col.markdown(f'<div class="kpi"><div class="v">{esc(value)}</div>'
                 f'<div class="l">{esc(label)}</div></div>', unsafe_allow_html=True)


def report(key, text):
    st.session_state.setdefault("report", {})[key] = text


# ---------------- data collectors ----------------
def preflight():
    running = run(["docker", "compose", "ps", "--status", "running", "--services"]).split()
    items = [("ok" if s in running else "bad", s,
              f"{ip} - " + ("running" if s in running else "NOT running"))
             for s, ip in SERVICES.items()]
    nginx = sh("www-server", "grep -ci ':01BB' /proc/net/tcp").strip()
    if nginx.isdigit() and nginx != "0":
        items.append(("ok", "Nginx", "listening on 443"))
    else:
        items.append(("bad", "Nginx", "not listening: run start-nginx in www-server"))
    for s in ("www-server", "client"):
        ok = "ok" in sh(s, f"test -f {CA} && echo ok")
        items.append(("ok" if ok else "bad", f"{s}: ca.crt", "reachable" if ok else "missing"))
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
if "pre" not in st.session_state:
    st.session_state.pre = preflight()
pre = st.session_state.pre
n_ok = sum(1 for k, _, _ in pre if k == "ok")
n_bad = sum(1 for k, _, _ in pre if k == "bad")
n_run = sum(1 for k, t, _ in pre if t in SERVICES and k == "ok")
state = "ok" if n_bad == 0 else "bad"
label = "All systems operational" if n_bad == 0 else f"{n_bad} problem(s) detected"
st.markdown(f"""<div class="hero"><h1>🔐 PKI Lab</h1>
<p>Root CA → Intermediate CA → TLS server, with revocation (CRL), hardened Docker containers</p>
<span class="pill"><span class="dot {state}"></span>{label}</span></div>""",
            unsafe_allow_html=True)

revoked_now = "-"
if "crlser" in st.session_state:
    revoked_now = str(len([l for l in st.session_state.crlser.splitlines() if ":" in l]))
k1, k2, k3, k4 = st.columns(4)
kpi(k1, f"{n_run}/4", "Containers running")
kpi(k2, f"{n_ok}/{len(pre)}", "Pre-flight OK")
kpi(k3, str(n_bad), "Failures")
kpi(k4, revoked_now, "Revoked in CRL")
st.write("")

tabs = st.tabs(["Overview", "Certificates", "Verify", "Security",
                "TLS tests", "Revocation", "Report"])

# ---------------- Overview ----------------
with tabs[0]:
    left, right = st.columns(2)
    with left:
        st.subheader("Pre-flight check")
        if st.button("Re-run pre-flight"):
            st.session_state.pre = pre = preflight()
            st.rerun()
        for kind, title, detail in pre:
            card(kind, title, detail)
        report("Pre-flight", "\n".join(f"- [{k.upper()}] {t}: {d}" for k, t, d in pre))
    with right:
        st.subheader("Architecture")
        st.graphviz_chart("""digraph {
          bgcolor="transparent"; rankdir=LR;
          node [shape=box, style="rounded,filled", fontname=Helvetica, color="#00000000"];
          edge [color="#a1a1aa", fontcolor="#a1a1aa", fontname=Helvetica];
          root [label="Root CA\\n192.168.57.10", fillcolor="#c0392b", fontcolor=white];
          inter [label="Intermediate CA\\n192.168.57.20", fillcolor="#e67e22", fontcolor=white];
          srv [label="www-server (Nginx)\\n192.168.57.30", fillcolor="#27ae60", fontcolor=white];
          cli [label="client (tests)\\n192.168.57.40", fillcolor="#2980b9", fontcolor=white];
          root -> inter [label="signs"]; inter -> srv [label="signs"];
          cli -> srv [label="TLS", style=dashed];
        }""")
        card("info", "Isolation", "pki-network is internal: no outbound access.\n"
             "Each side writes only what it produces; private keys never leave their container.")

# ---------------- Certificates ----------------
with tabs[1]:
    if st.button("Load certificates"):
        st.session_state.certs = {n: cert_info(s, p) for n, s, p in CERTS}
    lines = []
    for name, info in st.session_state.get("certs", {}).items():
        days = info.get("days")
        kind = "bad" if days is None or days < 0 else "warn" if days < 30 else "ok"
        card(kind, name, f"{info.get('subject', '?')}\nissuer: {info.get('issuer', '?')}\n"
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
            kpi(a, len(res["PASS"]), "PASS")
            kpi(b, len(res["WARN"]), "WARN")
            kpi(c, len(res["FAIL"]), "FAIL")
            st.write("")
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
        st.caption("read_only is false when compose.dev.yaml is applied (development only).")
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
        st.rerun()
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

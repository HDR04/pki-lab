"""Read-only PKI Lab demo dashboard. Runs on the host, never inside a container."""
import html
import json
import os
import re
import shlex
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
S_CLIENT = f"{REQ} | openssl s_client -connect {SERVER}:443"
CRL = "/root/pki/crl/intermediate-ca.crl"

st.set_page_config(page_title="PKI Lab", page_icon="🔐", layout="wide")
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Poppins:wght@300;400;500;600;700&family=Space+Grotesk:wght@400;500;700&family=JetBrains+Mono:wght@500;700&display=swap');
:root{--primary:#6366f1;--ok:#10b981;--warn:#f59e0b;--bad:#ef4444;--cyan:#06b6d4;--t2:#a1a1aa}
.stApp{background:linear-gradient(135deg,#0a0a0f 0%,#0f0f1a 50%,#1a1a2e 100%);
font-family:'Poppins',-apple-system,'Segoe UI',sans-serif;color:#fff}
.stApp::before{content:'';position:fixed;inset:0;z-index:0;pointer-events:none;
background:radial-gradient(circle at 20% 15%,rgba(99,102,241,.16),transparent 45%),
radial-gradient(circle at 85% 80%,rgba(236,72,153,.10),transparent 45%)}
footer,#MainMenu{visibility:hidden}
.hero{background:linear-gradient(135deg,rgba(99,102,241,.15),rgba(139,92,246,.10) 50%,rgba(236,72,153,.08));
backdrop-filter:blur(20px);border:1px solid rgba(99,102,241,.3);border-radius:28px;padding:2rem;
margin:.5rem 0 1.5rem;text-align:center;position:relative;overflow:hidden;
box-shadow:0 25px 50px -12px rgba(0,0,0,.45),inset 0 1px 0 rgba(255,255,255,.1)}
.hero::before{content:'';position:absolute;top:0;left:-100%;width:100%;height:3px;
background:linear-gradient(90deg,transparent,#3b82f6,#8b5cf6,transparent);animation:shim 4s infinite}
@keyframes shim{to{left:100%}}
.hero h1{font-family:'Space Grotesk',sans-serif;font-weight:700;font-size:clamp(2rem,4.5vw,3.2rem);
margin:0 0 .4rem;background:linear-gradient(135deg,#6366f1,#8b5cf6,#ec4899,#06b6d4,#10b981);
background-size:300% 300%;-webkit-background-clip:text;background-clip:text;
-webkit-text-fill-color:transparent;animation:grad 6s ease-in-out infinite}
@keyframes grad{0%,100%{background-position:0 50%}50%{background-position:100% 50%}}
.hero p{color:var(--t2);font-size:1.05rem;margin:0 0 1rem}
.pill{display:inline-flex;align-items:center;gap:.6rem;padding:.5rem 1.1rem;border-radius:50px;
font-family:'Space Grotesk',sans-serif;font-weight:600;background:rgba(26,26,46,.6);
border:1px solid rgba(255,255,255,.12)}
.dot{width:11px;height:11px;border-radius:50%}
.dot.ok{background:var(--ok);animation:pk 2s infinite}.dot.bad{background:var(--bad);animation:pb 2s infinite}
.dot.idle{background:#6b7280}
@keyframes pk{0%,100%{box-shadow:0 0 0 0 rgba(16,185,129,.7)}50%{box-shadow:0 0 0 9px rgba(16,185,129,0)}}
@keyframes pb{0%,100%{box-shadow:0 0 0 0 rgba(239,68,68,.7)}50%{box-shadow:0 0 0 9px rgba(239,68,68,0)}}
.kpi{background:linear-gradient(135deg,rgba(26,26,46,.8),rgba(15,15,26,.6));backdrop-filter:blur(18px);
border:1px solid rgba(255,255,255,.1);border-top:3px solid var(--primary);border-radius:20px;
padding:1.1rem 1rem;text-align:center;transition:all .35s ease}
.kpi:hover{transform:translateY(-6px);box-shadow:0 25px 50px rgba(99,102,241,.3)}
.kpi .v{font-family:'JetBrains Mono',monospace;font-weight:700;font-size:2.1rem;
background:linear-gradient(135deg,#6366f1,#8b5cf6,#ec4899);-webkit-background-clip:text;
background-clip:text;-webkit-text-fill-color:transparent}
.kpi .l{color:var(--t2);text-transform:uppercase;letter-spacing:.12em;font-size:.72rem;
font-family:'Space Grotesk',sans-serif;font-weight:600}
.pc{background:linear-gradient(135deg,rgba(26,26,46,.6),rgba(15,15,26,.4));backdrop-filter:blur(16px);
border:1px solid rgba(255,255,255,.1);border-left:6px solid var(--primary);border-radius:16px;
padding:.8rem 1.1rem;margin:.6rem 0 .3rem;transition:all .3s ease}
.pc:hover{transform:translateX(4px);box-shadow:0 12px 30px rgba(0,0,0,.35)}
.pc.ok{border-left-color:var(--ok)}.pc.bad{border-left-color:var(--bad)}
.pc.warn{border-left-color:var(--warn)}.pc.info{border-left-color:var(--cyan)}
.pc .pt{font-weight:600;font-size:1rem}
.pc .pd{color:#c4c4cc;font-size:.85rem;margin-top:.3rem;line-height:1.55}
.badge{display:inline-block;padding:.1rem .6rem;border-radius:8px;font-size:.72rem;font-weight:700;
margin-right:.5rem;font-family:'JetBrains Mono',monospace}
.badge.ok{background:rgba(16,185,129,.2);color:#34d399}.badge.bad{background:rgba(239,68,68,.2);color:#f87171}
.badge.warn{background:rgba(245,158,11,.2);color:#fbbf24}.badge.info{background:rgba(107,114,128,.25);color:#9ca3af}
.stButton>button,.stDownloadButton>button{background:linear-gradient(135deg,#6366f1,#8b5cf6 50%,#ec4899);
border:none;border-radius:14px;color:#fff;font-weight:600;font-family:'Space Grotesk',sans-serif;
padding:.6rem 1.6rem;box-shadow:0 8px 28px rgba(99,102,241,.4);transition:all .3s ease}
.stButton>button:hover,.stDownloadButton>button:hover{transform:translateY(-3px) scale(1.03);color:#fff;
box-shadow:0 16px 36px rgba(99,102,241,.6)}
.stTabs [data-baseweb="tab"]{background:rgba(26,26,46,.5);border-radius:12px;padding:.5rem 1.1rem;
font-family:'Space Grotesk',sans-serif}
.stTabs [aria-selected="true"]{background:linear-gradient(135deg,#6366f1,#8b5cf6)!important;color:#fff}
h2,h3{font-family:'Space Grotesk',sans-serif!important}
</style>""", unsafe_allow_html=True)


# ---------------- helpers ----------------
def run(cmd, timeout=40):
    try:
        r = subprocess.run(cmd, cwd=ROOT, env=ENV, capture_output=True, text=True, timeout=timeout)
        return (r.stdout + r.stderr).strip()
    except Exception as e:
        return f"ERROR: {e}"


def sh(service, script):
    return run(["docker", "compose", "exec", "-T", service, "sh", "-c", script])


def esc(t):
    return html.escape(str(t)).replace("\n", "<br>")


def kpi(col, value, label):
    col.markdown(f'<div class="kpi"><div class="v">{esc(value)}</div><div class="l">{esc(label)}</div></div>',
                 unsafe_allow_html=True)


def card(kind, title, detail=""):
    st.markdown(f'<div class="pc {kind}"><div class="pt">{esc(title)}</div>'
                f'<div class="pd">{esc(detail)}</div></div>', unsafe_allow_html=True)


# ---------------- test catalogue ----------------
CHECKS = []


def chk(cat, name, what, why, expect, cmd, test, svc="host", shown=None):
    CHECKS.append(dict(id=len(CHECKS), cat=cat, name=name, what=what, why=why, expect=expect,
                       cmd=cmd, test=test, svc=svc, shown=shown))


def hardening():
    rows = []
    for s in SERVICES:
        raw = run(["docker", "inspect", f"pki-{s}"])
        try:
            hc = json.loads(raw)[0]["HostConfig"]
        except (ValueError, IndexError, KeyError):
            return "ERROR: " + raw[:120]
        nnp = "no-new-privileges:true" in (hc.get("SecurityOpt") or [])
        rows.append(f"{s}: cap_drop={hc.get('CapDrop')} cap_add={hc.get('CapAdd')} "
                    f"no-new-privileges={nnp} pids={hc.get('PidsLimit')} read_only={hc.get('ReadonlyRootfs')}")
    return "\n".join(rows)


FIND_KEYS = "find /exchange -name '*.key' 2>/dev/null | wc -l"


def no_keys_in_exchange():
    return "\n".join(f"{s}: {sh(s, FIND_KEYS).strip()} key file(s)" for s in SERVICES)


def same_crl():
    a = sh("intermediate-ca", f"sha256sum {CRL} | cut -d' ' -f1")
    b = sh("client", "sha256sum /exchange/crl/intermediate-ca.crl | cut -d' ' -f1")
    return f"intermediate: {a}\nclient: {b}"


def crl_fresh(o):
    d = datetime.strptime(o.split("=", 1)[1].strip(), "%b %d %H:%M:%S %Y %Z")
    return d.replace(tzinfo=timezone.utc) > datetime.now(timezone.utc)


def rc(n):
    return lambda o: f"return code: {n} (" in o


C1 = "1. Infrastructure"
chk(C1, "4 conteneurs en fonctionnement", "Root, Intermediate, serveur et client tournent.",
    "Sans les quatre acteurs, la hiérarchie ne peut pas fonctionner.", "root-ca, intermediate-ca, www-server, client listés",
    "docker compose ps --status running --services", lambda o: all(s in o.split() for s in SERVICES))
chk(C1, "Réseau isolé d'Internet", "Le réseau pki-network est de type « internal ».",
    "Les conteneurs ne peuvent ni sortir vers Internet ni être joints de l'extérieur : surface d'attaque réduite.",
    "true", 'docker network inspect pki-lab_pki-network --format "{{.Internal}}"', lambda o: o.strip() == "true")
chk(C1, "Durcissement des conteneurs", "Toutes les capabilities retirées (sauf le strict nécessaire), no-new-privileges, 128 processus max.",
    "Un conteneur compromis a très peu de pouvoirs : principe du moindre privilège.",
    "cap_drop=['ALL'], no-new-privileges=True, pids=128 pour les 4",
    hardening, lambda o: len(o.splitlines()) == 4 and all(
        "cap_drop=['ALL']" in l and "no-new-privileges=True" in l and "pids=128" in l for l in o.splitlines()),
    shown="docker inspect pki-<service> (HostConfig)")
chk(C1, "Volumes d'échange en lecture seule côté lecteur", "Le client ne peut pas écrire dans /exchange/certs.",
    "Chaque acteur n'écrit que ce qu'il produit : personne ne peut remplacer le certificat Root.",
    "l'écriture échoue (rc différent de 0)",
    "touch /exchange/certs/.probe 2>&1; rc=$?; rm -f /exchange/certs/.probe 2>/dev/null; echo rc=$rc",
    lambda o: "rc=0" not in o, svc="client")
chk(C1, "Aucune clé privée dans les volumes partagés", "Aucun fichier .key dans /exchange, vu depuis chaque conteneur.",
    "Les clés privées ne quittent jamais le conteneur qui les a générées.", "0 key file(s) partout",
    no_keys_in_exchange, lambda o: all(l.split(": ")[1].startswith("0 ") for l in o.splitlines()),
    shown="find /exchange -name '*.key' (dans chaque conteneur)")

C2 = "2. Protection des clés"
for s, lab in [("root-ca", "Root CA"), ("intermediate-ca", "Intermediate CA"), ("www-server", "Serveur")]:
    chk(C2, f"Clé privée protégée : {lab}", "La clé est chiffrée par passphrase et lisible par root seulement (mode 600).",
        "Même si le volume est copié, la clé est inutilisable sans la passphrase.",
        "mode=600 et encrypted_lines supérieur à 0",
        'for f in /root/pki/private/*.key; do echo "$f mode=$(stat -c %a $f) encrypted_lines=$(grep -c ENCRYPTED $f)"; done',
        lambda o: "mode=600" in o and "encrypted_lines=" in o and "encrypted_lines=0" not in o, svc=s)

C3 = "3. Certificats"
chk(C3, "Root CA : autorité racine", "ca.crt est une CA (CA:TRUE) et s'auto-signe.", "C'est l'ancre de confiance de toute la hiérarchie.",
    "CA:TRUE", "openssl x509 -in /root/pki/certs/ca.crt -noout -subject -issuer -ext basicConstraints",
    lambda o: "CA:TRUE" in o, svc="root-ca")
chk(C3, "Intermediate CA : peut signer", "CA:TRUE avec les usages Certificate Sign et CRL Sign.",
    "L'Intermediate signe les certificats et la CRL, ce qui protège la clé du Root.", "CA:TRUE, Certificate Sign, CRL Sign",
    "openssl x509 -in /root/pki/certs/intermediate-ca.crt -noout -ext basicConstraints,keyUsage",
    lambda o: "CA:TRUE" in o and "Certificate Sign" in o and "CRL Sign" in o, svc="intermediate-ca")
chk(C3, "Serveur : n'est pas une CA et sert TLS", "Pas CA:TRUE, usage « TLS Web Server Authentication ».",
    "Un serveur compromis ne doit pas pouvoir émettre d'autres certificats.", "pas de CA:TRUE, serverAuth présent",
    "openssl x509 -in /root/pki/certs/endentity.crt -noout -ext basicConstraints,extendedKeyUsage",
    lambda o: "CA:TRUE" not in o and "TLS Web Server Authentication" in o, svc="www-server")
chk(C3, "Serveur : SAN IP 192.168.57.30", "L'adresse IP du serveur est dans le Subject Alternative Name.",
    "Le client compare l'IP visitée au SAN : c'est ce qui empêche l'usurpation d'identité.", "IP Address:192.168.57.30",
    "openssl x509 -in /root/pki/certs/endentity.crt -noout -ext subjectAltName", lambda o: SERVER in o, svc="www-server")
chk(C3, "Chaîne de confiance valide", "Serveur, signé par l'Intermediate, signé par le Root.",
    "Prouve que le certificat remonte bien à l'ancre de confiance.", "endentity.crt: OK",
    "openssl verify -CAfile /root/pki/certs/ca.crt -untrusted /root/pki/certs/intermediate-ca.crt /root/pki/certs/endentity.crt",
    lambda o: o.strip().endswith("OK"), svc="www-server")
chk(C3, "Certificat serveur non expiré (30 jours)", "Le certificat reste valide au moins 30 jours.",
    "Un certificat expiré est refusé par tous les clients.", "Certificate will not expire",
    "openssl x509 -in /root/pki/certs/endentity.crt -noout -checkend 2592000",
    lambda o: "will not expire" in o, svc="www-server")

C4 = "4. Contrôle pki.py"
for s in ("root-ca", "intermediate-ca", "www-server"):
    chk(C4, f"pki.py verify : {s}", "Le contrôle intégré à pki.py (droits, clés, certificats, chaîne, série) ne signale aucun échec.",
        "Validation indépendante, faite par l'outil du binôme.", "« 0 failed » dans le résumé",
        "./pki.py verify | grep Summary", lambda o: re.search(r"\b0 failed", o) is not None, svc=s)

C5 = "5. TLS (client vers serveur)"
chk(C5, "Handshake valide (positif)", "Le client, avec seulement ca.crt, accepte le serveur.",
    "Montre que la PKI fonctionne de bout en bout.", "Verify return code: 0 (ok)",
    f"{S_CLIENT} -CAfile {CA} -verify_ip {SERVER} 2>&1 | grep -E 'Verif|return code'", rc(0), svc="client")
chk(C5, "Mauvaise IP refusée (négatif)", "Le client attend 192.168.57.31, absente du SAN.",
    "Un certificat valide ne suffit pas : l'identité doit correspondre.", "Verify return code: 64 (IP address mismatch)",
    f"{S_CLIENT} -CAfile {CA} -verify_ip 192.168.57.31 2>&1 | grep -E 'Verif|return code'", rc(64), svc="client")
chk(C5, "Sans le Root refusé (négatif)", "Le client ne connaît que l'Intermediate, pas le Root.",
    "Sans ancre de confiance auto-signée, la chaîne n'est pas acceptée.", "Verify return code: 2 (unable to get issuer certificate)",
    f"{S_CLIENT} -CAfile /exchange/certs/intermediate-ca.crt -no-CApath -no-CAstore -verify_ip {SERVER} 2>&1 | grep -E 'Verif|return code'",
    rc(2), svc="client")
chk(C5, "Le site répond en HTTPS", "Nginx renvoie la page via TLS.", "Le service est réellement utilisable.", "HTTP/1.1 200 OK",
    f"{S_CLIENT} -CAfile {CA} -verify_ip {SERVER} -quiet 2>/dev/null | head -1", lambda o: "200" in o, svc="client")
chk(C5, "Version TLS moderne", "Protocole et suite de chiffrement négociés.", "TLS 1.2 ou 1.3 seulement : pas de protocoles obsolètes.",
    "TLSv1.3 (ou TLSv1.2)", f"{S_CLIENT} -CAfile {CA} 2>&1 | grep -E 'Protocol|Cipher'",
    lambda o: "TLSv1.3" in o or "TLSv1.2" in o, svc="client")

C6 = "6. Nginx"
chk(C6, "Workers Nginx sans privilèges", "Le processus maître est root, les workers tournent sous www-data (uid 33).",
    "Une faille dans un worker ne donne pas les droits root.", "« 0 nginx: master » et « 33 nginx: worker »",
    r'''for p in /proc/[0-9]*; do n=$(tr '\0' ' ' < $p/cmdline 2>/dev/null); case "$n" in nginx*) echo "$(awk '/^Uid:/{print $2}' $p/status) $n";; esac; done''',
    lambda o: "0 nginx: master" in o and "33 nginx: worker" in o, svc="www-server",
    shown="lecture de /proc (uid de chaque processus nginx)")
chk(C6, "Passphrase absente du disque", "Le fichier temporaire /tmp/ssl.pass a été supprimé après le démarrage.",
    "La passphrase de la clé n'est jamais stockée en clair.", "absent",
    "test -e /tmp/ssl.pass && echo PRESENT || echo absent", lambda o: "absent" in o, svc="www-server")

C7 = "7. Révocation (CRL)"
chk(C7, "Signature de la CRL valide", "La CRL est signée par l'Intermediate.", "Un client ne doit pas croire une CRL falsifiée.", "verify OK",
    f"openssl crl -in {CRL} -CAfile /root/pki/certs/intermediate-ca.crt -noout -verify 2>&1", lambda o: "verify OK" in o, svc="intermediate-ca")
chk(C7, "CRL non expirée", "La date nextUpdate est dans le futur.", "Une CRL périmée n'est plus fiable.", "nextUpdate futur",
    f"openssl crl -in {CRL} -noout -nextupdate", crl_fresh, svc="intermediate-ca")
chk(C7, "Série 1001 révoquée", "Le certificat défectueux (sans SAN IP) figure dans la CRL.", "La révocation rend le certificat inutilisable.",
    "Serial Number: 1001", f"openssl crl -in {CRL} -noout -text | grep 'Serial Number'", lambda o: "1001" in o, svc="intermediate-ca")
chk(C7, "Série 1002 non révoquée", "Le certificat serveur en service n'est pas dans la CRL.", "On ne révoque que les certificats compromis.",
    "1002 absent", f"openssl crl -in {CRL} -noout -text | grep 'Serial Number'", lambda o: "1002" not in o, svc="intermediate-ca")
chk(C7, "Le client a la même CRL", "La CRL publiée dans le volume est identique à celle de l'Intermediate.",
    "Les clients vérifient la même liste que celle de la CA.", "deux empreintes identiques",
    same_crl, lambda o: len(o.splitlines()) == 2 and o.splitlines()[0].split(": ")[1] == o.splitlines()[1].split(": ")[1] != "",
    shown="sha256sum de la CRL (Intermediate et client)")

CATS = list(dict.fromkeys(c["cat"] for c in CHECKS))


def execute(c):
    if callable(c["cmd"]):
        out = c["cmd"]()
    elif c["svc"] == "host":
        out = run(shlex.split(c["cmd"]))
    else:
        out = sh(c["svc"], c["cmd"])
    if out.startswith("ERROR:"):
        return "ERROR", out
    try:
        return ("PASS" if c["test"](out) else "FAIL"), out
    except Exception:
        return "FAIL", out


def run_checks(items):
    bar = st.progress(0.0)
    for i, c in enumerate(items):
        bar.progress(i / len(items), text=f"{c['name']}")
        st.session_state.res[c["id"]] = execute(c)
    bar.empty()


def check_card(c):
    status, out = st.session_state.res.get(c["id"], ("-", ""))
    kind = {"PASS": "ok", "FAIL": "bad", "ERROR": "warn"}.get(status, "info")
    st.markdown(f'<div class="pc {kind}"><div class="pt"><span class="badge {kind}">{status}</span>{esc(c["name"])}</div>'
                f'<div class="pd"><b>Vérifie :</b> {esc(c["what"])}<br><b>Pourquoi :</b> {esc(c["why"])}<br>'
                f'<b>Attendu :</b> {esc(c["expect"])}</div></div>', unsafe_allow_html=True)
    if status != "-":
        with st.expander("Commande et sortie brute"):
            st.code(c["shown"] or f"[{c['svc']}] {c['cmd']}", language="bash")
            st.code(out or "(vide)")


st.session_state.setdefault("res", {})
res = st.session_state.res
n_pass = sum(1 for v in res.values() if v[0] == "PASS")
n_fail = sum(1 for v in res.values() if v[0] != "PASS")
state = "idle" if not res else "ok" if n_fail == 0 else "bad"
label = ("Tests non lancés" if not res else
         f"Tous les tests réussis ({n_pass}/{len(res)})" if n_fail == 0 else f"{n_fail} test(s) en échec")
st.markdown(f"""<div class="hero"><h1>🔐 PKI Lab</h1>
<p>Root CA → Intermediate CA → serveur TLS, avec révocation (CRL) et conteneurs durcis</p>
<span class="pill"><span class="dot {state}"></span>{label}</span></div>""", unsafe_allow_html=True)
k1, k2, k3, k4 = st.columns(4)
kpi(k1, len(CHECKS), "Tests au catalogue")
kpi(k2, n_pass, "Réussis")
kpi(k3, n_fail, "En échec")
kpi(k4, f"{round(100 * n_pass / len(res))}%" if res else "-", "Score")
st.write("")

tabs = st.tabs(["Vue d'ensemble", "Tests", "Certificats", "Révocation", "Scénario de démo", "Rapport"])

# ---------------- Overview ----------------
with tabs[0]:
    if st.button("▶ Lancer tous les tests"):
        run_checks(CHECKS)
        st.rerun()
    left, right = st.columns(2)
    with left:
        st.subheader("Résultats par catégorie")
        for cat in CATS:
            items = [c for c in CHECKS if c["cat"] == cat]
            done = [res[c["id"]][0] for c in items if c["id"] in res]
            ok = done.count("PASS")
            st.markdown(f"**{cat}** : {ok}/{len(items)}" + ("" if done else " (non lancé)"))
            st.progress(ok / len(items))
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
          root -> inter [label="signe"]; inter -> srv [label="signe"];
          cli -> srv [label="TLS", style=dashed];
        }""")
        card("info", "Principe", "Chaque acteur n'écrit que ce qu'il produit dans les volumes d'échange. "
             "Les clés privées ne quittent jamais leur conteneur. La signature et les passphrases restent dans le terminal.")

# ---------------- Tests ----------------
with tabs[1]:
    choice = st.selectbox("Catégorie", ["Toutes"] + CATS)
    items = CHECKS if choice == "Toutes" else [c for c in CHECKS if c["cat"] == choice]
    if st.button(f"▶ Lancer ({len(items)} tests)"):
        run_checks(items)
        st.rerun()
    for cat in CATS:
        group = [c for c in items if c["cat"] == cat]
        if group:
            st.subheader(cat)
            for c in group:
                check_card(c)

# ---------------- Certificates ----------------
with tabs[2]:
    CERTS = [("Root CA", "root-ca", "/root/pki/certs/ca.crt"),
             ("Intermediate CA", "intermediate-ca", "/root/pki/certs/intermediate-ca.crt"),
             ("Serveur", "www-server", "/root/pki/certs/endentity.crt")]
    if st.button("Charger les certificats"):
        data = {}
        for n, s, p in CERTS:
            out = sh(s, f"openssl x509 -in {p} -noout -subject -issuer -serial -enddate "
                        "-ext subjectAltName,basicConstraints,keyUsage,extendedKeyUsage 2>&1")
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
            data[n] = info
        st.session_state.certs = data
    for name, info in st.session_state.get("certs", {}).items():
        d = info.get("days")
        card("bad" if d is None or d < 0 else "warn" if d < 30 else "ok", name,
             f"Sujet : {info.get('subject', '?')}\nÉmetteur : {info.get('issuer', '?')}\n"
             f"Série : {info.get('serial', '?')} | expire : {info.get('notAfter', '?')} ({d} jours restants)")
        with st.expander(f"{name} : extensions"):
            st.code(info["raw"])

# ---------------- Revocation ----------------
with tabs[3]:
    if st.button("Charger la base et la CRL"):
        st.session_state.idx = sh("intermediate-ca", "cat /root/pki/database/index.txt")
        st.session_state.crl = sh("intermediate-ca", f"openssl crl -in {CRL} -noout -crlnumber -lastupdate -nextupdate")
        st.session_state.crlser = sh("intermediate-ca", f"openssl crl -in {CRL} -noout -text | grep 'Serial Number'")
    if "idx" in st.session_state:
        rows = []
        for line in st.session_state.idx.splitlines():
            f = line.split("\t")
            if len(f) >= 6:
                rows.append({"statut": {"V": "Valide", "R": "Révoqué"}.get(f[0], f[0]), "série": f[3],
                             "révocation": f[2] or "-", "sujet": f[5]})
        st.table(rows)
        st.code(st.session_state.crl)
        in_crl = [l.split(":")[1].strip().upper() for l in st.session_state.crlser.splitlines() if ":" in l]
        st.subheader("Cette série est-elle révoquée ?")
        s = st.text_input("Numéro de série (ex. 1001)").strip().upper()
        if s:
            card("bad" if s in in_crl else "ok", f"Série {s}", "dans la CRL : RÉVOQUÉ" if s in in_crl else "absente de la CRL")

# ---------------- Demo script ----------------
with tabs[4]:
    steps = [
        ("1. Hiérarchie", "Montrer l'architecture (Vue d'ensemble) puis la catégorie 3 : Root, Intermediate, serveur.",
         "Le Root signe l'Intermediate, qui signe le serveur : la clé du Root reste isolée."),
        ("2. Protection des clés", "Catégories 1 et 2.", "Clés chiffrées, droits 600, jamais dans les volumes partagés, conteneurs durcis."),
        ("3. Handshake TLS", "Catégorie 5, premier test.", "Le client ne connaît que ca.crt et valide toute la chaîne."),
        ("4. Tests négatifs", "Catégorie 5, deux tests suivants.", "Mauvaise IP et Root absent : le client refuse, la PKI protège."),
        ("5. Nginx", "Catégorie 6.", "Workers sans privilèges, passphrase saisie au démarrage puis supprimée."),
        ("6. Révocation", "Catégorie 7 et onglet Révocation.", "1001 révoqué, 1002 valide, CRL signée et distribuée au client."),
        ("7. Rapport", "Onglet Rapport.", "Export Markdown de tous les résultats avec leur explication."),
    ]
    for t, what, say in steps:
        card("info", t, f"À montrer : {what}\nÀ dire : {say}")
    card("warn", "Avant la démo", "Lancer start-nginx dans www-server (passphrase), puis « Lancer tous les tests ».")

# ---------------- Report ----------------
with tabs[5]:
    md = [f"# Rapport PKI Lab\n\nGénéré le {datetime.now():%Y-%m-%d %H:%M}\n"]
    for cat in CATS:
        md.append(f"\n## {cat}\n\n| Résultat | Test | Vérifie | Attendu |\n|---|---|---|---|")
        for c in [c for c in CHECKS if c["cat"] == cat]:
            md.append(f"| {res.get(c['id'], ('-',))[0]} | {c['name']} | {c['what']} | {c['expect']} |")
    text = "\n".join(md)
    st.download_button("Télécharger le rapport (Markdown)", text, file_name="pki-lab-report.md")
    st.markdown(text if res else "_Lance d'abord les tests._")

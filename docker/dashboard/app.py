"""PKI Lab — dashboard académique (v2, lecture seule).

Objectif : un dashboard présentable en soutenance — clair pour un jury,
utile pour apprendre, fidèle aux 29 contrôles du lab.

Plan du fichier :
    1. Configuration        — lab, services, constantes
    2. Modèles              — Check, CheckResult, RunHistory
    3. Exécution            — docker compose / openssl, lecture seule
    4. Catalogue des tests  — 29 contrôles, 7 catégories, objectifs pédagogiques
    5. Moteur               — exécution, durées, historique des runs
    6. Composants UI        — KPI, jauge de score, cartes, badges
    7. Pages                — Vue d'ensemble, Tests, Chaîne de confiance,
                              TLS en direct, Révocation, Soutenance, Rapport
    8. main()               — navigation latérale, en-tête, routage

Lancement, depuis la racine du dépôt pki-lab :
    streamlit run docker/dashboard/app.py

Le dashboard tourne sur l'hôte, jamais dans un conteneur. Il ne fait que
lire (docker compose ps / exec / inspect, openssl x509 / verify / crl).
Seule exception : le test « volume en lecture seule », qui crée puis
supprime immédiatement un fichier .probe — et échoue si la création réussit.
"""
from __future__ import annotations

import html
import json
import os
import re
import shlex
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

import streamlit as st

try:
    import plotly.graph_objects as go
    HAS_PLOTLY = True
except ImportError:
    HAS_PLOTLY = False


# ======================================================================
# 1. Configuration
# ======================================================================
ROOT = Path(__file__).resolve().parents[2]
ENV = {**os.environ, "COMPOSE_FILE": "docker/compose.yaml:docker/compose.dev.yaml"}

SERVER_IP = "192.168.57.30"
CA_CERT = "/exchange/certs/ca.crt"
CRL_PATH = "/root/pki/crl/intermediate-ca.crl"
REVOKED_SERIAL = "1001"   # certificat défectueux (sans SAN IP)
VALID_SERIAL = "1002"     # certificat serveur en service

SERVICES: dict[str, str] = {
    "root-ca": "192.168.57.10",
    "intermediate-ca": "192.168.57.20",
    "www-server": SERVER_IP,
    "client": "192.168.57.40",
}
SERVICE_ROLE = {
    "root-ca": "Ancre de confiance",
    "intermediate-ca": "Signe les certificats et la CRL",
    "www-server": "Nginx + TLS",
    "client": "Vérifie la chaîne",
}

_TLS_REQ = f"printf 'GET / HTTP/1.1\\r\\nHost: {SERVER_IP}\\r\\nConnection: close\\r\\n\\r\\n'"
S_CLIENT = f"{_TLS_REQ} | openssl s_client -connect {SERVER_IP}:443"

PASS, FAIL, ERROR, NOT_RUN = "PASS", "FAIL", "ERROR", "-"

# Objectif pédagogique de chaque catégorie — affiché dans l'UI, pas dans les tests.
CATEGORY_GOAL = {
    "1. Infrastructure": "Prouver que l'environnement est isolé et durci avant même de parler de certificats.",
    "2. Protection des clés": "Prouver que les clés privées sont chiffrées, protégées (600) et ne quittent jamais leur conteneur.",
    "3. Certificats": "Prouver que la chaîne Root → Intermediate → Serveur est valide et que le serveur n'est pas une CA.",
    "4. Contrôle pki.py": "Valider le lab avec l'outil du binôme, indépendamment du dashboard.",
    "5. TLS (client vers serveur)": "Prouver que le handshake fonctionne — et que les mauvais cas sont refusés.",
    "6. Nginx": "Prouver que le serveur web tourne avec le moindre privilège et sans secret sur disque.",
    "7. Révocation (CRL)": "Prouver qu'un certificat compromis peut être révoqué, et que la CRL arrive bien au client.",
}


# ======================================================================
# 2. Modèles
# ======================================================================
@dataclass
class Check:
    id: int
    category: str
    name: str
    what: str
    why: str
    expect: str
    cmd: str | Callable[[], str]
    test: Callable[[str], bool]
    svc: str = "host"
    shown: str | None = None


@dataclass
class CheckResult:
    status: str
    output: str
    duration_ms: int = 0


@dataclass
class RunRecord:
    when: str
    passed: int
    failed: int
    total: int
    duration_s: float


# ======================================================================
# 3. Exécution (lecture seule)
# ======================================================================
def run_host(cmd: list[str], timeout: int = 40) -> str:
    try:
        r = subprocess.run(cmd, cwd=ROOT, env=ENV, capture_output=True, text=True, timeout=timeout)
        return (r.stdout + r.stderr).strip()
    except Exception as exc:
        return f"ERROR: {exc}"


def exec_in(service: str, script: str, timeout: int = 40) -> str:
    return run_host(["docker", "compose", "exec", "-T", service, "sh", "-c", script], timeout)


def _int_after(text: str, marker: str) -> int | None:
    m = re.search(rf"{re.escape(marker)}\s*(\d+)", text)
    return int(m.group(1)) if m else None


def hardening_report() -> str:
    rows = []
    for name in SERVICES:
        try:
            cfg = json.loads(run_host(["docker", "inspect", f"pki-{name}"]))[0]["HostConfig"]
        except (ValueError, IndexError, KeyError) as exc:
            return f"ERROR: docker inspect pki-{name}: {exc}"
        nnp = "no-new-privileges:true" in (cfg.get("SecurityOpt") or [])
        rows.append(f"{name}: cap_drop={cfg.get('CapDrop')} cap_add={cfg.get('CapAdd')} "
                    f"no-new-privileges={nnp} pids={cfg.get('PidsLimit')} read_only={cfg.get('ReadonlyRootfs')}")
    return "\n".join(rows)


def keys_in_exchange() -> str:
    rows = []
    for name in SERVICES:
        count = exec_in(name, "find /exchange -name '*.key' 2>/dev/null | wc -l").strip()
        rows.append(f"{name}: {count} key file(s)")
    return "\n".join(rows)


def crl_hashes() -> str:
    a = exec_in("intermediate-ca", f"sha256sum {CRL_PATH} | cut -d' ' -f1")
    b = exec_in("client", "sha256sum /exchange/crl/intermediate-ca.crl | cut -d' ' -f1")
    return f"intermediate: {a}\nclient: {b}"


def check_environment() -> list[tuple[str, bool, str]]:
    """Prérequis avant une démo. Ne lance rien, ne fait que lire."""
    out = run_host(["docker", "compose", "ps", "--status", "running", "--services"])
    running = out.split() if not out.startswith("ERROR") else []
    checks = [("Docker Compose joignable", not out.startswith("ERROR"), out[:120] or "ok")]
    for name in SERVICES:
        checks.append((f"Conteneur {name}", name in running, "en cours" if name in running else "absent / arrêté"))
    nginx = exec_in("www-server", "grep -qi :01BB /proc/net/tcp && echo up || echo down")
    checks.append(("Nginx démarré (www-server)", "up" in nginx,
                   "pense à lancer start-nginx + passphrase" if "up" not in nginx else "en cours"))
    return checks


# --- Prédicats robustes : sortie vide ou en erreur -> False, jamais de crash ---
def _hardening_ok(o: str) -> bool:
    lines = o.splitlines()
    return len(lines) == 4 and all("cap_drop=['ALL']" in l and "no-new-privileges=True" in l and "pids=128" in l for l in lines)


def _no_keys_ok(o: str) -> bool:
    return bool(o.splitlines()) and all(_int_after(l, ":") == 0 for l in o.splitlines())


def _same_crl_ok(o: str) -> bool:
    h = [l.split(": ", 1)[1].strip() for l in o.splitlines() if ": " in l]
    return len(h) == 2 and h[0] != "" and h[0] == h[1]


def _crl_fresh(o: str) -> bool:
    try:
        end = datetime.strptime(o.split("=", 1)[1].strip(), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        return end > datetime.now(timezone.utc)
    except (IndexError, ValueError):
        return False


def _rc_is(code: int) -> Callable[[str], bool]:
    return lambda o: f"return code: {code} (" in o


def _contains(*needles: str) -> Callable[[str], bool]:
    return lambda o: all(n in o for n in needles)


def _not_contains(needle: str) -> Callable[[str], bool]:
    # Une sortie vide ne prouve rien.
    return lambda o: bool(o.strip()) and needle not in o


# ======================================================================
# 4. Catalogue des tests — les 29 contrôles d'origine, inchangés
# ======================================================================
def build_checks() -> list[Check]:
    checks: list[Check] = []

    def add(category, name, what, why, expect, cmd, test, svc="host", shown=None):
        checks.append(Check(len(checks), category, name, what, why, expect, cmd, test, svc, shown))

    c1 = "1. Infrastructure"
    add(c1, "4 conteneurs en fonctionnement", "Root, Intermediate, serveur et client tournent.",
        "Sans les quatre acteurs, la hiérarchie ne peut pas fonctionner.",
        "root-ca, intermediate-ca, www-server, client listés",
        "docker compose ps --status running --services",
        lambda o: all(s in o.split() for s in SERVICES))
    add(c1, "Réseau isolé d'Internet", "Le réseau pki-network est de type « internal ».",
        "Les conteneurs ne peuvent ni sortir vers Internet ni être joints de l'extérieur : surface d'attaque réduite.",
        "true", 'docker network inspect pki-lab_pki-network --format "{{.Internal}}"',
        lambda o: o.strip() == "true")
    add(c1, "Durcissement des conteneurs",
        "Toutes les capabilities retirées (sauf le strict nécessaire), no-new-privileges, 128 processus max.",
        "Un conteneur compromis a très peu de pouvoirs : principe du moindre privilège.",
        "cap_drop=['ALL'], no-new-privileges=True, pids=128 pour les 4",
        hardening_report, _hardening_ok, shown="docker inspect pki-<service> (HostConfig)")
    add(c1, "Volumes d'échange en lecture seule côté lecteur",
        "Le client ne peut pas écrire dans /exchange/certs.",
        "Chaque acteur n'écrit que ce qu'il produit : personne ne peut remplacer le certificat Root.",
        "l'écriture échoue (rc différent de 0)",
        "touch /exchange/certs/.probe 2>&1; rc=$?; rm -f /exchange/certs/.probe 2>/dev/null; echo rc=$rc",
        lambda o: bool(o.strip()) and "rc=0" not in o, svc="client")
    add(c1, "Aucune clé privée dans les volumes partagés",
        "Aucun fichier .key dans /exchange, vu depuis chaque conteneur.",
        "Les clés privées ne quittent jamais le conteneur qui les a générées.", "0 key file(s) partout",
        keys_in_exchange, _no_keys_ok, shown="find /exchange -name '*.key' (dans chaque conteneur)")

    c2 = "2. Protection des clés"
    for svc, label in [("root-ca", "Root CA"), ("intermediate-ca", "Intermediate CA"), ("www-server", "Serveur")]:
        add(c2, f"Clé privée protégée : {label}",
            "La clé est chiffrée par passphrase et lisible par root seulement (mode 600).",
            "Même si le volume est copié, la clé est inutilisable sans la passphrase.",
            "mode=600 et encrypted_lines supérieur à 0",
            "for f in /root/pki/private/*.key; do echo \"$f mode=$(stat -c %a $f) "
            "encrypted_lines=$(grep -c ENCRYPTED $f)\"; done",
            lambda o: "mode=600" in o and "encrypted_lines=0" not in o, svc=svc)

    c3 = "3. Certificats"
    add(c3, "Root CA : autorité racine", "ca.crt est une CA (CA:TRUE) et s'auto-signe.",
        "C'est l'ancre de confiance de toute la hiérarchie.", "CA:TRUE",
        "openssl x509 -in /root/pki/certs/ca.crt -noout -subject -issuer -ext basicConstraints",
        _contains("CA:TRUE"), svc="root-ca")
    add(c3, "Intermediate CA : peut signer", "CA:TRUE avec les usages Certificate Sign et CRL Sign.",
        "L'Intermediate signe les certificats et la CRL, ce qui protège la clé du Root.",
        "CA:TRUE, Certificate Sign, CRL Sign",
        "openssl x509 -in /root/pki/certs/intermediate-ca.crt -noout -ext basicConstraints,keyUsage",
        _contains("CA:TRUE", "Certificate Sign", "CRL Sign"), svc="intermediate-ca")
    add(c3, "Serveur : n'est pas une CA et sert TLS", "Pas CA:TRUE, usage « TLS Web Server Authentication ».",
        "Un serveur compromis ne doit pas pouvoir émettre d'autres certificats.",
        "pas de CA:TRUE, serverAuth présent",
        "openssl x509 -in /root/pki/certs/endentity.crt -noout -ext basicConstraints,extendedKeyUsage",
        lambda o: "CA:TRUE" not in o and "TLS Web Server Authentication" in o, svc="www-server")
    add(c3, "Serveur : SAN IP 192.168.57.30", "L'adresse IP du serveur est dans le Subject Alternative Name.",
        "Le client compare l'IP visitée au SAN : c'est ce qui empêche l'usurpation d'identité.",
        f"IP Address:{SERVER_IP}",
        "openssl x509 -in /root/pki/certs/endentity.crt -noout -ext subjectAltName",
        _contains(SERVER_IP), svc="www-server")
    add(c3, "Chaîne de confiance valide", "Serveur, signé par l'Intermediate, signé par le Root.",
        "Prouve que le certificat remonte bien à l'ancre de confiance.", "endentity.crt: OK",
        "openssl verify -CAfile /root/pki/certs/ca.crt -untrusted /root/pki/certs/intermediate-ca.crt "
        "/root/pki/certs/endentity.crt",
        lambda o: o.strip().endswith("OK"), svc="www-server")
    add(c3, "Certificat serveur non expiré (30 jours)", "Le certificat reste valide au moins 30 jours.",
        "Un certificat expiré est refusé par tous les clients.", "Certificate will not expire",
        "openssl x509 -in /root/pki/certs/endentity.crt -noout -checkend 2592000",
        _contains("will not expire"), svc="www-server")

    c4 = "4. Contrôle pki.py"
    for svc in ("root-ca", "intermediate-ca", "www-server"):
        add(c4, f"pki.py verify : {svc}",
            "Le contrôle intégré à pki.py (droits, clés, certificats, chaîne, série) ne signale aucun échec.",
            "Validation indépendante, faite par l'outil du binôme.", "« 0 failed » dans le résumé",
            "./pki.py verify | grep Summary",
            lambda o: re.search(r"\b0 failed", o) is not None, svc=svc)

    c5 = "5. TLS (client vers serveur)"
    add(c5, "Handshake valide (positif)", "Le client, avec seulement ca.crt, accepte le serveur.",
        "Montre que la PKI fonctionne de bout en bout.", "Verify return code: 0 (ok)",
        f"{S_CLIENT} -CAfile {CA_CERT} -verify_ip {SERVER_IP} 2>&1 | grep -E 'Verif|return code'",
        _rc_is(0), svc="client")
    add(c5, "Mauvaise IP refusée (négatif)", "Le client attend 192.168.57.31, absente du SAN.",
        "Un certificat valide ne suffit pas : l'identité doit correspondre.",
        "Verify return code: 64 (IP address mismatch)",
        f"{S_CLIENT} -CAfile {CA_CERT} -verify_ip 192.168.57.31 2>&1 | grep -E 'Verif|return code'",
        _rc_is(64), svc="client")
    add(c5, "Sans le Root refusé (négatif)", "Le client ne connaît que l'Intermediate, pas le Root.",
        "Sans ancre de confiance auto-signée, la chaîne n'est pas acceptée.",
        "Verify return code: 2 (unable to get issuer certificate)",
        f"{S_CLIENT} -CAfile /exchange/certs/intermediate-ca.crt -no-CApath -no-CAstore "
        f"-verify_ip {SERVER_IP} 2>&1 | grep -E 'Verif|return code'",
        _rc_is(2), svc="client")
    add(c5, "Le site répond en HTTPS", "Nginx renvoie la page via TLS.",
        "Le service est réellement utilisable.", "HTTP/1.1 200 OK",
        f"{S_CLIENT} -CAfile {CA_CERT} -verify_ip {SERVER_IP} -quiet 2>/dev/null | head -1",
        _contains("200"), svc="client")
    add(c5, "Version TLS moderne", "Protocole et suite de chiffrement négociés.",
        "TLS 1.2 ou 1.3 seulement : pas de protocoles obsolètes.", "TLSv1.3 (ou TLSv1.2)",
        f"{S_CLIENT} -CAfile {CA_CERT} 2>&1 | grep -E 'Protocol|Cipher'",
        lambda o: "TLSv1.3" in o or "TLSv1.2" in o, svc="client")

    c6 = "6. Nginx"
    add(c6, "Workers Nginx sans privilèges", "Le processus maître est root, les workers tournent sous www-data (uid 33).",
        "Une faille dans un worker ne donne pas les droits root.", "« 0 nginx: master » et « 33 nginx: worker »",
        r'''for p in /proc/[0-9]*; do n=$(tr '\0' ' ' < $p/cmdline 2>/dev/null); case "$n" in nginx*) echo "$(awk '/^Uid:/{print $2}' $p/status) $n";; esac; done''',
        lambda o: "0 nginx: master" in o and "33 nginx: worker" in o, svc="www-server",
        shown="lecture de /proc (uid de chaque processus nginx)")
    add(c6, "Passphrase absente du disque", "Le fichier temporaire /tmp/ssl.pass a été supprimé après le démarrage.",
        "La passphrase de la clé n'est jamais stockée en clair.", "absent",
        "test -e /tmp/ssl.pass && echo PRESENT || echo absent", _contains("absent"), svc="www-server")

    c7 = "7. Révocation (CRL)"
    add(c7, "Signature de la CRL valide", "La CRL est signée par l'Intermediate.",
        "Un client ne doit pas croire une CRL falsifiée.", "verify OK",
        f"openssl crl -in {CRL_PATH} -CAfile /root/pki/certs/intermediate-ca.crt -noout -verify 2>&1",
        _contains("verify OK"), svc="intermediate-ca")
    add(c7, "CRL non expirée", "La date nextUpdate est dans le futur.", "Une CRL périmée n'est plus fiable.",
        "nextUpdate futur", f"openssl crl -in {CRL_PATH} -noout -nextupdate", _crl_fresh, svc="intermediate-ca")
    add(c7, "Série 1001 révoquée", "Le certificat défectueux (sans SAN IP) figure dans la CRL.",
        "La révocation rend le certificat inutilisable.", "Serial Number: 1001",
        f"openssl crl -in {CRL_PATH} -noout -text | grep 'Serial Number'",
        _contains(REVOKED_SERIAL), svc="intermediate-ca")
    add(c7, "Série 1002 non révoquée", "Le certificat serveur en service n'est pas dans la CRL.",
        "On ne révoque que les certificats compromis.", "1002 absent",
        f"openssl crl -in {CRL_PATH} -noout -text | grep 'Serial Number'",
        _not_contains(VALID_SERIAL), svc="intermediate-ca")
    add(c7, "Le client a la même CRL", "La CRL publiée dans le volume est identique à celle de l'Intermediate.",
        "Les clients vérifient la même liste que celle de la CA.", "deux empreintes identiques",
        crl_hashes, _same_crl_ok, shown="sha256sum de la CRL (Intermediate et client)")
    return checks


CHECKS = build_checks()
CATEGORIES = list(dict.fromkeys(c.category for c in CHECKS))
BY_ID = {c.id: c for c in CHECKS}


# ======================================================================
# 5. Moteur
# ======================================================================
def execute(check: Check) -> CheckResult:
    start = time.monotonic()
    if callable(check.cmd):
        out = check.cmd()
    elif check.svc == "host":
        out = run_host(shlex.split(check.cmd))
    else:
        out = exec_in(check.svc, check.cmd)
    duration = int((time.monotonic() - start) * 1000)
    if out.startswith("ERROR:"):
        return CheckResult(ERROR, out, duration)
    try:
        return CheckResult(PASS if check.test(out) else FAIL, out, duration)
    except Exception as exc:
        return CheckResult(FAIL, f"{out}\n[prédicat en erreur : {exc}]", duration)


def run_checks(items: list[Check]) -> None:
    start = time.monotonic()
    bar = st.progress(0.0)
    for i, check in enumerate(items):
        bar.progress(i / len(items), text=f"{check.name} ({i + 1}/{len(items)})")
        st.session_state.results[check.id] = execute(check)
    bar.progress(1.0, text="Terminé")
    time.sleep(0.25)
    bar.empty()
    results = st.session_state.results
    done = [r.status for r in results.values()]
    st.session_state.history.append(RunRecord(
        when=datetime.now().strftime("%d/%m/%Y %H:%M:%S"),
        passed=done.count(PASS), failed=len(done) - done.count(PASS),
        total=len(CHECKS), duration_s=round(time.monotonic() - start, 1)))
    st.session_state.last_run = datetime.now().strftime("%d/%m/%Y %H:%M:%S")


def summary(results: dict[int, CheckResult]) -> tuple[int, int, int]:
    done = [r.status for r in results.values()]
    return done.count(PASS), len(done) - done.count(PASS), len(CHECKS) - len(done)


def failed_checks() -> list[Check]:
    return [c for c in CHECKS
            if st.session_state.results.get(c.id, CheckResult(NOT_RUN, "")).status in (FAIL, ERROR)]


# ======================================================================
# 6. Composants UI
# ======================================================================
CSS = """
<style>
.stApp{font-family:'Inter',system-ui,sans-serif}
h1,h2,h3{letter-spacing:-.01em}
.hero{background:linear-gradient(135deg,#eef2ff,#f5f3ff);border:1px solid #e0e7ff;
border-radius:16px;padding:1.4rem 1.6rem;margin-bottom:1rem}
.hero h1{margin:0 0 .25rem;font-size:1.9rem}
.hero p{color:#475569;margin:0}
.badge{display:inline-block;padding:.1rem .55rem;border-radius:6px;font-size:.72rem;font-weight:700;
font-family:ui-monospace,monospace}
.badge.PASS{background:#dcfce7;color:#166534}.badge.FAIL{background:#fee2e2;color:#991b1b}
.badge.ERROR{background:#fef3c7;color:#92400e}.badge.-{background:#e2e8f0;color:#475569}
.callout{border:1px solid #e2e8f0;border-left:4px solid #6366f1;border-radius:10px;
padding:.8rem 1rem;margin:.6rem 0;background:#fff}
.callout.ok{border-left-color:#16a34a}.callout.bad{border-left-color:#dc2626}
.callout.warn{border-left-color:#d97706}.callout.info{border-left-color:#0891b2}
.callout .t{font-weight:600}.callout .d{color:#475569;font-size:.88rem;line-height:1.55;margin-top:.25rem}
</style>
"""


def esc(text: object) -> str:
    return html.escape(str(text)).replace("\n", "<br>")


def callout(kind: str, title: str, detail: str = "") -> None:
    st.markdown(f'<div class="callout {kind}"><div class="t">{esc(title)}</div>'
                f'<div class="d">{esc(detail)}</div></div>', unsafe_allow_html=True)


def score_gauge(passed: int, total: int) -> None:
    """Jauge de score (Plotly si dispo, sinon barre native)."""
    score = round(100 * passed / total) if total else 0
    if HAS_PLOTLY:
        fig = go.Figure(go.Indicator(mode="gauge+number", value=score, number={"suffix": " %"},
            gauge={"axis": {"range": [0, 100]}, "bar": {"color": "#4f46e5"},
                   "steps": [{"range": [0, 50], "color": "#fee2e2"},
                             {"range": [50, 80], "color": "#fef3c7"},
                             {"range": [80, 100], "color": "#dcfce7"}],
                   "threshold": {"line": {"color": "#16a34a", "width": 3}, "value": 100}}))
        fig.update_layout(height=220, margin={"t": 10, "b": 10, "l": 20, "r": 20})
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.metric("Score", f"{score} %")
        st.progress(score / 100)


def check_card(check: Check, show_output: bool = True) -> None:
    result = st.session_state.results.get(check.id)
    status = result.status if result else NOT_RUN
    kind = {"PASS": "ok", "FAIL": "bad", "ERROR": "warn"}.get(status, "info")
    st.markdown(
        f'<div class="callout {kind}"><div class="t">'
        f'<span class="badge {status}">{status}</span> {esc(check.name)}</div>'
        f'<div class="d">{esc(check.what)}</div></div>',
        unsafe_allow_html=True)
    if check.shown:
        cmd = check.shown
    elif isinstance(check.cmd, str):
        cmd = check.cmd if check.svc == "host" else f"# dans {check.svc}
{check.cmd}"
    else:
        cmd = "# fonction Python (voir le code)"
    st.code(cmd, language="bash")
    st.caption(f"Attendu : {check.expect}")
    if result and show_output and not st.session_state.get("presentation"):
        with st.expander(f"Pourquoi et sortie brute ({result.duration_ms} ms)"):
            st.markdown(f"**Pourquoi :** {check.why}")
            st.code(result.output or "(vide)")



def category_block(category: str, show_goal: bool = True) -> None:
    items = [c for c in CHECKS if c.category == category]
    done = [st.session_state.results[c.id].status for c in items if c.id in st.session_state.results]
    ok = done.count(PASS)
    st.markdown(f"**{category}** — {ok}/{len(items)}" + ("" if done else " (non lancé)"))
    st.progress(ok / len(items) if items else 0)
    if show_goal:
        st.caption(CATEGORY_GOAL[category])


def parse_cert(raw: str) -> dict:
    info: dict = {"raw": raw}
    for line in raw.splitlines():
        for key in ("subject", "issuer", "serial", "notAfter"):
            if line.startswith(key + "="):
                info[key] = line.split("=", 1)[1].strip()
    try:
        end = datetime.strptime(info["notAfter"], "%b %d %H:%M:%S %Y %Z")
        info["days"] = (end.replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)).days
    except (KeyError, ValueError):
        info["days"] = None
    return info


def load_certificates() -> dict:
    specs = [("Root CA", "root-ca", "/root/pki/certs/ca.crt"),
             ("Intermediate CA", "intermediate-ca", "/root/pki/certs/intermediate-ca.crt"),
             ("Serveur", "www-server", "/root/pki/certs/endentity.crt")]
    return {name: parse_cert(exec_in(svc, f"openssl x509 -in {p} -noout -subject -issuer -serial "
                                          "-enddate -ext subjectAltName,basicConstraints,keyUsage,"
                                          "extendedKeyUsage 2>&1"))
            for name, svc, p in specs}


def load_revocation() -> dict:
    idx = exec_in("intermediate-ca", "cat /root/pki/database/index.txt")
    crl = exec_in("intermediate-ca", f"openssl crl -in {CRL_PATH} -noout -crlnumber -lastupdate -nextupdate")
    serials = exec_in("intermediate-ca", f"openssl crl -in {CRL_PATH} -noout -text | grep 'Serial Number'")
    rows, revoked = [], 0
    for line in idx.splitlines():
        f = line.split("\t")
        if len(f) >= 6:
            revoked += f[0] == "R"
            rows.append({"Statut": "Révoqué" if f[0] == "R" else "Valide", "Série": f[3],
                         "Révocation": f[2] or "-", "Sujet": f[5]})
    return {"rows": rows, "revoked": revoked, "crl": crl,
            "serials": {l.split(":")[1].strip().upper() for l in serials.splitlines() if ":" in l}}


# ======================================================================
# 7. Pages
# ======================================================================
def page_overview() -> None:
    n_pass, n_fail, n_pending = summary(st.session_state.results)
    col_a, col_b, col_c = st.columns(3)
    with col_a:
        if st.button("▶ Lancer tous les tests", type="primary", use_container_width=True):
            run_checks(CHECKS); st.rerun()
    with col_b:
        failed = failed_checks()
        if st.button("↻ Relancer les échecs", disabled=not failed, use_container_width=True):
            run_checks(failed); st.rerun()
    with col_c:
        if st.button("✓ Vérifier l'environnement", use_container_width=True):
            st.session_state.env = check_environment()

    if st.session_state.get("env"):
        st.subheader("Prérequis")
        for name, ok, note in st.session_state.env:
            st.markdown(f"{'✅' if ok else '❌'} **{name}** — {note}")
        if not all(ok for _, ok, _ in st.session_state.env):
            callout("warn", "Environnement incomplet",
                    "Démarre les conteneurs (docker compose up -d), puis start-nginx dans www-server "
                    "avec la passphrase, avant de lancer les tests.")

    left, right = st.columns([3, 2])
    with left:
        st.subheader("Résultats par catégorie")
        for cat in CATEGORIES:
            category_block(cat)
        if n_fail:
            st.subheader("À corriger en priorité")
            for c in failed_checks():
                r = st.session_state.results[c.id]
                callout("bad", f"{c.name} — {r.status}", c.what)
        elif st.session_state.results:
            callout("ok", "Tout est vert", "Les 29 contrôles passent. Le lab est prêt pour la démo.")
        if st.session_state.history:
            st.subheader("Historique des exécutions")
            st.table([{"Heure": h.when, "Réussis": h.passed, "En échec": h.failed,
                       "Durée (s)": h.duration_s} for h in reversed(st.session_state.history)])
    with right:
        st.subheader("Score global")
        score_gauge(n_pass, len(st.session_state.results) or len(CHECKS))
        st.subheader("Architecture")
        st.graphviz_chart("""digraph {
          bgcolor="transparent"; rankdir=LR;
          node [shape=box, style="rounded,filled", fontname=Helvetica, color="#00000000"];
          edge [color="#64748b", fontcolor="#64748b", fontname=Helvetica];
          root [label="Root CA\\n192.168.57.10", fillcolor="#7f1d1d", fontcolor=white];
          inter [label="Intermediate CA\\n192.168.57.20", fillcolor="#92400e", fontcolor=white];
          srv [label="www-server (Nginx)\\n192.168.57.30", fillcolor="#065f46", fontcolor=white];
          cli [label="client (tests)\\n192.168.57.40", fillcolor="#1e3a5f", fontcolor=white];
          root -> inter [label="signe"]; inter -> srv [label="signe"];
          cli -> srv [label="TLS", style=dashed];
        }""")
        st.caption("Réseau interne, sans accès Internet. Chaque acteur n'écrit que ce qu'il produit ; "
                   "les clés privées ne quittent jamais leur conteneur.")
        st.subheader("Services")
        for name, ip in SERVICES.items():
            st.markdown(f"- **{name}** `{ip}` — {SERVICE_ROLE[name]}")
    if n_pending:
        st.caption(f"{n_pending} test(s) non lancé(s).")


def page_tests() -> None:
    col_cat, col_status, col_search = st.columns([2, 1, 2])
    with col_cat:
        category = st.selectbox("Catégorie", ["Toutes"] + CATEGORIES)
    with col_status:
        status_filter = st.selectbox("Statut", ["Tous", "PASS", "FAIL", "ERROR", "Non lancé"])
    with col_search:
        query = st.text_input("Rechercher un test").strip().lower()

    items = CHECKS
    if category != "Toutes":
        items = [c for c in items if c.category == category]
    if status_filter != "Tous":
        wanted = NOT_RUN if status_filter == "Non lancé" else status_filter
        items = [c for c in items if st.session_state.results.get(c.id, CheckResult(NOT_RUN, "")).status == wanted]
    if query:
        items = [c for c in items if query in c.name.lower() or query in c.what.lower()]

    col_run, col_info = st.columns([1, 2])
    with col_run:
        if st.button(f"▶ Lancer la sélection ({len(items)} tests)", type="primary"):
            run_checks(items); st.rerun()
    with col_info:
        st.caption("Chaque test affiche ce qu'il vérifie, pourquoi ça compte, ce qui est attendu, "
                   "puis la commande exacte et sa sortie brute — tout est vérifiable.")
    if not items:
        st.info("Aucun test ne correspond à ces filtres.")
        return
    for cat in CATEGORIES:
        group = [c for c in items if c.category == cat]
        if group:
            st.subheader(f"{cat} — {len(group)} test(s)")
            with st.container():
                st.caption(CATEGORY_GOAL[cat])
                for c in group:
                    check_card(c)


def page_certificates() -> None:
    if st.button("Charger les certificats", type="primary"):
        st.session_state.certs = load_certificates()
    certs = st.session_state.get("certs") or {}
    if not certs:
        st.info("Clique sur « Charger les certificats » pour lire les 3 certificats depuis leurs conteneurs.")
        st.graphviz_chart("""digraph {
          bgcolor="transparent"; rankdir=TB;
          node [shape=box, style="rounded,filled", fontname=Helvetica, color="#00000000"];
          root [label="Root CA (auto-signé)\\nAncre de confiance", fillcolor="#7f1d1d", fontcolor=white];
          inter [label="Intermediate CA\\nCA:TRUE, Certificate Sign, CRL Sign", fillcolor="#92400e", fontcolor=white];
          srv [label="Serveur — endentity.crt\\nSAN 192.168.57.30, serverAuth, pas CA", fillcolor="#065f46", fontcolor=white];
          root -> inter; inter -> srv;
        }""")
        return
    rows = []
    for name, info in certs.items():
        days = info.get("days")
        rows.append({"Certificat": name, "Sujet": info.get("subject", "?"), "Émetteur": info.get("issuer", "?"),
                     "Série": info.get("serial", "?"), "Expire": info.get("notAfter", "?"),
                     "Jours restants": days if days is not None else "?"})
    st.table(rows)
    for name, info in certs.items():
        days = info.get("days")
        kind = "bad" if days is None or days < 0 else "warn" if days < 30 else "ok"
        callout(kind, name,
                f"Sujet : {info.get('subject', '?')}\nÉmetteur : {info.get('issuer', '?')}\n"
                f"Série : {info.get('serial', '?')} | expire : {info.get('notAfter', '?')} ({days} jours restants)")
        with st.expander(f"{name} : extensions"):
            st.code(info["raw"])


def page_tls() -> None:
    st.markdown("### Le handshake, étape par étape")
    steps = [
        ("1. ClientHello", "Le client propose TLS 1.2 / 1.3 et ses suites de chiffrement."),
        ("2. ServerHello + certificat", "Le serveur envoie endentity.crt, signé par l'Intermediate, signé par le Root."),
        ("3. Vérification de la chaîne", "Le client remonte jusqu'à ca.crt, son ancre de confiance."),
        ("4. Vérification de l'identité", "Le client compare l'IP visitée (192.168.57.30) au SAN du certificat."),
        ("5. Vérification de la CRL", "Le client s'assure que la série n'est pas révoquée, puis la session chiffrée commence."),
    ]
    for title, text in steps:
        callout("info", title, text)
    st.markdown("### Vérifier en direct")
    tls_checks = [c for c in CHECKS if c.category == "5. TLS (client vers serveur)"]
    if st.button("▶ Lancer les 5 tests TLS", type="primary"):
        run_checks(tls_checks); st.rerun()
    for c in tls_checks:
        check_card(c)
    st.caption("Les 3 tests négatifs sont aussi importants que les 2 positifs : "
               "une PKI qui accepte tout ne protège rien.")


def page_revocation() -> None:
    if st.button("Charger la base et la CRL", type="primary"):
        st.session_state.rev = load_revocation()
    rev = st.session_state.get("rev")
    if not rev:
        st.info("Clique sur « Charger la base et la CRL » pour lire la base de l'Intermediate CA.")
        callout("info", "Pourquoi révoquer ?",
                "Un certificat peut devenir dangereux avant son expiration : clé compromise, "
                "certificat émis par erreur (ici, sans SAN IP). La CRL est la liste des séries "
                "à ne plus accepter — signée par l'Intermediate, distribuée au client.")
        return
    c1, c2, c3 = st.columns(3)
    c1.metric("Certificats émis", len(rev["rows"]))
    c2.metric("Révoqués", rev["revoked"])
    c3.metric("Valides", len(rev["rows"]) - rev["revoked"])
    st.table(rev["rows"])
    st.code(rev["crl"])
    st.subheader("Cette série est-elle révoquée ?")
    serial = st.text_input("Numéro de série (ex. 1001)").strip().upper()
    if serial:
        callout("bad" if serial in rev["serials"] else "ok", f"Série {serial}",
                "dans la CRL : RÉVOQUÉ" if serial in rev["serials"] else "absente de la CRL")
    st.caption(f"Cas du lab : {REVOKED_SERIAL} révoqué (certificat défectueux), "
               f"{VALID_SERIAL} valide (serveur en service).")


DEMO_STEPS = [
    ("1. Hiérarchie (1 min)", "Vue d'ensemble + Chaîne de confiance.",
     "Le Root signe l'Intermediate, qui signe le serveur : la clé du Root reste isolée."),
    ("2. Protection des clés (1 min)", "Catégories 1 et 2.",
     "Clés chiffrées, droits 600, jamais dans les volumes partagés, conteneurs durcis."),
    ("3. Handshake TLS (2 min)", "Page TLS en direct, premier test.",
     "Le client ne connaît que ca.crt et valide toute la chaîne."),
    ("4. Tests négatifs (2 min)", "Page TLS, deux tests suivants.",
     "Mauvaise IP et Root absent : le client refuse, la PKI protège."),
    ("5. Nginx (1 min)", "Catégorie 6.",
     "Workers sans privilèges, passphrase saisie au démarrage puis supprimée."),
    ("6. Révocation (2 min)", "Page Révocation.",
     "1001 révoqué, 1002 valide, CRL signée et distribuée au client."),
    ("7. Rapport (1 min)", "Page Rapport.",
     "Export Markdown / JSON de tous les résultats avec leur explication."),
]


def page_demo() -> None:
    st.markdown("### Scénario de soutenance — environ 10 minutes")
    st.caption("Active le mode présentation pour masquer les sorties brutes et ne garder que l'essentiel à l'écran.")
    st.toggle("Mode présentation (masquer les sorties brutes)", key="presentation")
    for title, what, say in DEMO_STEPS:
        callout("info", title, f"À montrer : {what}\nÀ dire : {say}")
    callout("warn", "Avant la démo",
            "Lancer start-nginx dans www-server (passphrase), vérifier l'environnement "
            "(Vue d'ensemble), puis « Lancer tous les tests ».")
    if st.button("▶ Lancer tous les tests", type="primary"):
        run_checks(CHECKS); st.rerun()


def build_markdown_report() -> str:
    results = st.session_state.results
    n_pass, n_fail, _ = summary(results)
    score = f"{round(100 * n_pass / len(CHECKS))} %" if results else "-"
    lines = [f"# Rapport PKI Lab\n\nGénéré le {datetime.now():%Y-%m-%d %H:%M} — "
             f"score {score} ({n_pass}/{len(CHECKS)} réussis, {n_fail} en échec)\n"]
    for cat in CATEGORIES:
        lines.append(f"\n## {cat}\n\n{CATEGORY_GOAL[cat]}\n\n| Résultat | Test | Vérifie | Attendu |\n|---|---|---|---|")
        for c in [c for c in CHECKS if c.category == cat]:
            lines.append(f"| {results.get(c.id, CheckResult(NOT_RUN, '')).status} | {c.name} | {c.what} | {c.expect} |")
    return "\n".join(lines)


def build_html_report() -> str:
    """Version HTML imprimable du rapport (ouvrir dans un navigateur, puis PDF)."""
    body = build_markdown_report().replace("\n", "<br>")
    return ("<!DOCTYPE html><html lang='fr'><head><meta charset='utf-8'>"
            "<title>Rapport PKI Lab</title><style>body{font-family:system-ui,sans-serif;"
            "max-width:800px;margin:2rem auto;line-height:1.6}h1{color:#4f46e5}</style></head>"
            f"<body>{body}</body></html>")


def page_report() -> None:
    results = st.session_state.results
    if not results:
        st.info("Lance d'abord les tests, puis reviens ici pour exporter le rapport.")
        return
    n_pass, n_fail, _ = summary(results)
    c1, c2, c3 = st.columns(3)
    c1.metric("Réussis", n_pass)
    c2.metric("En échec", n_fail)
    c3.metric("Score", f"{round(100 * n_pass / len(results))} %")
    md = build_markdown_report()
    js = json.dumps({c.name: {"category": c.category,
                              "status": results.get(c.id, CheckResult(NOT_RUN, "")).status,
                              "output": results.get(c.id, CheckResult(NOT_RUN, "")).output}
                     for c in CHECKS}, ensure_ascii=False, indent=2)
    col_md, col_json, col_html = st.columns(3)
    with col_md:
        st.download_button("⬇ Markdown", md, file_name="pki-lab-report.md", use_container_width=True)
    with col_json:
        st.download_button("⬇ JSON", js, file_name="pki-lab-results.json", use_container_width=True)
    with col_html:
        st.download_button("⬇ HTML (→ PDF)", build_html_report(), file_name="pki-lab-report.html",
                           use_container_width=True)
    st.markdown(md)


# ======================================================================
# 8. main()
# ======================================================================
PAGES = {
    "Vue d'ensemble": page_overview,
    "Tests": page_tests,
    "Chaîne de confiance": page_certificates,
    "TLS en direct": page_tls,
    "Révocation": page_revocation,
    "Soutenance": page_demo,
    "Rapport": page_report,
}


def init_state() -> None:
    st.session_state.setdefault("results", {})
    st.session_state.setdefault("history", [])
    st.session_state.setdefault("last_run", None)
    st.session_state.setdefault("certs", {})
    st.session_state.setdefault("rev", None)
    st.session_state.setdefault("env", None)
    st.session_state.setdefault("presentation", False)


def main() -> None:
    st.set_page_config(page_title="PKI Lab — Dashboard", page_icon="🔐", layout="wide")
    st.markdown(CSS, unsafe_allow_html=True)
    init_state()

    results = st.session_state.results
    n_pass, n_fail, _ = summary(results)
    status = "Tests non lancés" if not results else (
        f"Tous les tests réussis ({n_pass}/{len(results)})" if n_fail == 0 else f"{n_fail} test(s) en échec")

    with st.sidebar:
        st.header("🔐 PKI Lab")
        st.caption("Dashboard académique — lecture seule")
        st.info(f"**État :** {status}")
        page = st.radio("Naviguer", list(PAGES), label_visibility="collapsed")
        st.divider()
        st.subheader("Actions")
        if st.button("▶ Lancer tous les tests", use_container_width=True):
            run_checks(CHECKS); st.rerun()
        failed = failed_checks()
        if st.button("↻ Relancer les échecs", disabled=not failed, use_container_width=True):
            run_checks(failed); st.rerun()
        if st.button("🗑 Effacer les résultats", use_container_width=True):
            st.session_state.results = {}
            st.session_state.history = []
            st.session_state.last_run = None
            st.rerun()
        st.divider()
        st.caption(f"Dernière exécution : {st.session_state.last_run or 'jamais'}")
        st.caption("Serveur TLS : 192.168.57.30:443")
        st.caption("Le dashboard tourne sur l'hôte, jamais dans un conteneur.")

    st.markdown(
        """<div class="hero"><h1>🔐 PKI Lab</h1>
        <p>Root CA → Intermediate CA → serveur TLS, avec révocation (CRL) et conteneurs durcis</p></div>""",
        unsafe_allow_html=True)
    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Tests au catalogue", len(CHECKS))
    k2.metric("Réussis", n_pass)
    k3.metric("En échec", n_fail)
    k4.metric("Score", f"{round(100 * n_pass / len(results))} %" if results else "-")

    PAGES[page]()


if __name__ == "__main__":
    main()

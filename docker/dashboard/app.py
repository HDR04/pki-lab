import os
import shlex
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).resolve().parents[2]
ENV = {**os.environ, "COMPOSE_FILE": "docker/compose.yaml:docker/compose.dev.yaml"}
SERVER = "192.168.57.30"
CA = "/exchange/certs/ca.crt"
CRL = "/root/pki/crl/intermediate-ca.crl"
REQ = f"printf 'GET / HTTP/1.1\\r\\nHost: {SERVER}\\r\\nConnection: close\\r\\n\\r\\n'"
SCLIENT = f"{REQ} | openssl s_client -connect {SERVER}:443"
GREP = "2>&1 | grep -E 'Verif|return code'"
SERVICES = ["root-ca", "intermediate-ca", "www-server", "client"]


def run(svc, script):
    cmd = shlex.split(script) if svc == "host" else \
        ["docker", "compose", "exec", "-T", svc, "sh", "-c", script]
    try:
        r = subprocess.run(cmd, cwd=ROOT, env=ENV, capture_output=True, text=True, timeout=40)
        return (r.stdout + r.stderr).strip()
    except Exception as exc:
        return f"ERROR: {exc}"


def rc(n):
    return lambda o: f"return code: {n} (" in o


def ok(o):
    return o.strip().endswith("OK")


def verify(serial, crl):
    base = ("openssl verify {flag} -CAfile {ca} -untrusted /root/pki/certs/intermediate-ca.crt "
            f"/root/pki/newcerts/{serial}.pem")
    if not crl:
        return base.format(flag="", ca="/root/pki/certs/ca.crt")
    return ("cat /root/pki/certs/ca.crt " + CRL + " > /tmp/trust.pem && "
            + base.format(flag="-crl_check", ca="/tmp/trust.pem") + " 2>&1; rm -f /tmp/trust.pem")


# (groupe, titre, phrase simple, conteneur, commande, attendu, verification)
TESTS = [
    ("Le laboratoire", "Les 4 machines tournent",
     "L'autorité racine, l'autorité intermédiaire, le serveur et le client sont démarrés.",
     "host", "docker compose ps --status running --services",
     "root-ca, intermediate-ca, www-server, client",
     lambda o: all(s in o.split() for s in SERVICES)),
    ("Le laboratoire", "Le réseau est fermé",
     "Les machines se parlent entre elles, mais n'ont aucun accès à Internet.",
     "host", 'docker network inspect pki-lab_pki-network --format "{{.Internal}}"', "true",
     lambda o: o.strip() == "true"),
    ("Les certificats", "La chaîne de confiance est complète",
     "Le certificat du serveur remonte jusqu'à l'autorité racine.",
     "www-server", "openssl verify -CAfile /root/pki/certs/ca.crt -untrusted "
     "/root/pki/certs/intermediate-ca.crt /root/pki/certs/endentity.crt", "endentity.crt: OK", ok),
    ("Les certificats", "Le serveur est bien celui qu'on attend",
     "Son adresse IP est inscrite dans le certificat.",
     "www-server", "openssl x509 -in /root/pki/certs/endentity.crt -noout -ext subjectAltName",
     f"IP Address:{SERVER}", lambda o: SERVER in o),
    ("La connexion sécurisée", "Le client fait confiance au serveur",
     "Avec seulement le certificat racine, la connexion est acceptée.",
     "client", f"{SCLIENT} -CAfile {CA} -verify_ip {SERVER} {GREP}", "return code: 0 (ok)", rc(0)),
    ("La connexion sécurisée", "Une mauvaise adresse est refusée",
     "Si l'adresse attendue ne correspond pas au certificat, le client refuse.",
     "client", f"{SCLIENT} -CAfile {CA} -verify_ip 192.168.57.31 {GREP}",
     "return code: 64 (IP address mismatch)", rc(64)),
    ("La connexion sécurisée", "Sans l'autorité racine, c'est refusé",
     "Un client qui ne connaît pas la racine ne peut pas valider la chaîne.",
     "client", f"{SCLIENT} -CAfile /exchange/certs/intermediate-ca.crt -no-CApath -no-CAstore "
     f"-verify_ip {SERVER} {GREP}", "return code: 2 (unable to get issuer certificate)", rc(2)),
    ("La connexion sécurisée", "Le site s'affiche en HTTPS",
     "Le serveur web répond bien à travers la connexion chiffrée.",
     "client", f"{SCLIENT} -CAfile {CA} -verify_ip {SERVER} -quiet 2>/dev/null | head -1",
     "HTTP/1.1 200 OK", lambda o: "200" in o),
    ("La révocation", "La liste de révocation est authentique",
     "Elle est signée par l'autorité intermédiaire, donc non falsifiable.",
     "intermediate-ca", f"openssl crl -in {CRL} -CAfile /root/pki/certs/intermediate-ca.crt -noout -verify 2>&1",
     "verify OK", lambda o: "verify OK" in o),
    ("La révocation", "Un certificat révoqué passe sans la liste",
     "Sans la liste de révocation, l'ancien certificat 1001 serait encore accepté.",
     "intermediate-ca", verify("1001", False), "1001.pem: OK", ok),
    ("La révocation", "Le même certificat est refusé avec la liste",
     "Avec la liste, le certificat 1001 est rejeté : il a été révoqué.",
     "intermediate-ca", verify("1001", True), "error 23 ... certificate revoked",
     lambda o: "error 23" in o and "revoked" in o),
    ("La révocation", "Le certificat du serveur reste valide",
     "On ne révoque que ce qui est compromis : le certificat en service (1002) passe.",
     "intermediate-ca", verify("1002", True), "1002.pem: OK", ok),
]

ARCHI = """digraph {
  bgcolor="transparent"; rankdir=LR;
  node [shape=box, style="rounded,filled", fontname=Helvetica, color="#00000000", fontcolor=white];
  edge [color="#94a3b8", fontcolor="#94a3b8", fontname=Helvetica, fontsize=11];
  subgraph cluster_net { label="Réseau fermé 192.168.57.0/24"; fontcolor="#a5b4fc";
    color="#6366f1"; style=dashed;
    root [label="Autorité racine\\n.10", fillcolor="#991b1b"];
    inter [label="Autorité intermédiaire\\n.20", fillcolor="#b45309"];
    srv [label="Serveur web\\n.30", fillcolor="#047857"];
    cli [label="Client de test\\n.40", fillcolor="#1d4ed8"];
  }
  root -> inter [label="signe"];
  inter -> srv [label="signe"];
  cli -> srv [label="connexion HTTPS", style=dashed, color="#818cf8"];
  inter -> cli [label="liste de révocation", style=dotted];
}"""

st.set_page_config(page_title="PKI Lab", layout="centered")
st.session_state.setdefault("res", {})
res = st.session_state.res

st.title("PKI Lab")
st.caption("Une infrastructure à clés publiques, de l'autorité racine jusqu'à la connexion HTTPS. "
           "Ce tableau ne fait que lire : aucun mot de passe n'y est jamais saisi.")

if res:
    bad = [t for i, t in enumerate(TESTS) if res.get(i, ("-",))[0] != "PASS"]
    if not bad:
        st.success("Tout fonctionne : les %d vérifications sont réussies." % len(TESTS))
    else:
        st.warning("%d point(s) à vérifier sur %d." % (len(bad), len(TESTS)))

tab_arch, tab_tests = st.tabs(["Comment ça marche", "Vérifications"])

with tab_arch:
    st.graphviz_chart(ARCHI)
    st.markdown(
        "- **L'autorité racine** est le point de départ de la confiance. Elle signe l'intermédiaire.\n"
        "- **L'autorité intermédiaire** signe le certificat du serveur et publie la liste des certificats révoqués.\n"
        "- **Le client** ne connaît que la racine : s'il accepte le serveur, c'est que toute la chaîne est valide.")
    st.caption("Les clés privées ne quittent jamais leur machine. La signature se fait dans un terminal, "
               "avec mot de passe. Mode développement : le système de fichiers n'est pas en lecture seule.")

with tab_tests:
    st.caption("Avant de lancer : démarrer Nginx avec start-nginx dans www-server (mot de passe saisi dans le terminal).")
    if st.button("Lancer les vérifications", type="primary"):
        bar = st.progress(0.0)
        for i, (_, title, _, svc, cmd, _, check) in enumerate(TESTS):
            bar.progress(i / len(TESTS), text=title)
            out = run(svc, cmd)
            try:
                status = "PASS" if out.strip() and not out.startswith("ERROR:") and check(out) else "FAIL"
            except Exception:
                status = "FAIL"
            res[i] = (status, out)
        bar.progress(1.0, text="Terminé")
        time.sleep(0.3)
        st.rerun()
    group = ""
    for i, (grp, title, plain, svc, cmd, expect, _) in enumerate(TESTS):
        if grp != group:
            group = grp
            st.subheader(grp)
        status, out = res.get(i, ("-", ""))
        label = {"PASS": ":green[Réussi]", "FAIL": ":red[Échec]"}.get(status, ":gray[Non lancé]")
        st.markdown(f"**{title}** : {label}  \n{plain}")
        with st.expander("Détails techniques"):
            st.code(f"# dans {svc}\n{cmd}" if svc != "host" else cmd, language="bash")
            st.caption(f"Attendu : {expect}")
            if status != "-":
                st.code(out or "(vide)")

INDEX = "/root/pki/database/index.txt"
CRL_CLIENT = "/exchange/crl/intermediate-ca.crl"


def parse_crl(text):
    rows, cur, want_reason = [], None, False
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("Serial Number:"):
            cur = {"Série": line.split(":", 1)[1].strip(), "Date de révocation": "-", "Motif": "-"}
            rows.append(cur)
            want_reason = False
        elif cur is not None and line.startswith("Revocation Date:"):
            cur["Date de révocation"] = line.split(":", 1)[1].strip()
        elif cur is not None and line.startswith("X509v3 CRL Reason Code"):
            want_reason = True
        elif cur is not None and want_reason:
            cur["Motif"] = line
            want_reason = False
    return rows


def parse_head(text):
    out = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def parse_index(text):
    rows = []
    for line in text.splitlines():
        f = line.split("\t")
        if len(f) >= 6:
            reason = f[2].split(",", 1)[1] if "," in f[2] else "-"
            rows.append({"Série": f[3], "Statut": "Révoqué" if f[0] == "R" else "Valide",
                         "Motif": reason if f[0] == "R" else "-", "Sujet": f[5]})
    return rows


def not_expired(next_update):
    try:
        end = datetime.strptime(next_update, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        return end > datetime.now(timezone.utc)
    except ValueError:
        return False


def load_crl():
    cmd_head = f"openssl crl -in {CRL} -noout -crlnumber -lastupdate -nextupdate"
    cmd_text = f"openssl crl -in {CRL} -noout -text"
    return {
        "cmd_head": cmd_head,
        "head": run("intermediate-ca", cmd_head),
        "text": run("intermediate-ca", cmd_text),
        "index": run("intermediate-ca", f"cat {INDEX}"),
        "hash_inter": run("intermediate-ca", f"sha256sum {CRL} | cut -d' ' -f1"),
        "hash_client": run("client", f"sha256sum {CRL_CLIENT} | cut -d' ' -f1"),
    }


st.session_state.setdefault("crl", {})

with tab_tests:
    st.divider()
    st.subheader("Liste de révocation (CRL)")
    st.markdown("La liste de révocation (CRL) est publiée et signée par l'autorité intermédiaire. "
                "Elle contient les numéros de série des certificats à ne plus accepter.")
    if st.button("Afficher la liste de révocation", type="primary"):
        st.session_state.crl = load_crl()
        st.rerun()
    crl = st.session_state.crl
    if not crl:
        st.info("Clique sur le bouton pour lire la liste depuis l'autorité intermédiaire.")
    else:
        head = parse_head(crl["head"])
        if "crlNumber" not in head:
            st.error("Impossible de lire la liste de révocation.")
            st.code(crl["head"] or "(vide)")
        else:
            c1, c2, c3 = st.columns(3)
            c1.metric("Numéro de la liste", head["crlNumber"])
            c2.metric("Dernière mise à jour", head.get("lastUpdate", "?"))
            c3.metric("Prochaine échéance", head.get("nextUpdate", "?"))
            if not_expired(head.get("nextUpdate", "")):
                st.success("La liste est à jour : sa date d'échéance n'est pas dépassée.")
            else:
                st.warning("La liste est périmée : il faut la régénérer.")

            revoked = parse_crl(crl["text"])
            st.subheader("Certificats révoqués dans la liste")
            if revoked:
                st.table(revoked)
            else:
                st.info("Aucun certificat révoqué dans la liste.")

            st.subheader("Tous les certificats émis")
            issued = parse_index(crl["index"])
            st.table(issued)

            st.subheader("Contrôles de cohérence")
            in_crl = {r["Série"] for r in revoked}
            in_db = {r["Série"] for r in issued if r["Statut"] == "Révoqué"}
            if in_crl == in_db:
                st.success("La liste correspond à la base : les mêmes certificats sont révoqués des deux côtés.")
            else:
                st.warning("La liste et la base diffèrent : certificats absents de la liste : %s ; "
                           "absents de la base : %s. Il faut régénérer la liste."
                           % (", ".join(sorted(in_db - in_crl)) or "aucun",
                              ", ".join(sorted(in_crl - in_db)) or "aucun"))
            hi, hc = crl["hash_inter"].strip(), crl["hash_client"].strip()
            if hi and hi == hc:
                st.success("Le client a exactement la même liste que l'autorité intermédiaire.")
            else:
                st.warning("Le client n'a pas la même liste : lancer pki-exchange send-crl dans intermediate-ca.")

            with st.expander("Détails techniques"):
                st.code("# dans intermediate-ca\n" + crl["cmd_head"], language="bash")
                st.code(crl["text"] or "(vide)")
                st.caption("Empreinte SHA-256 : intermédiaire %s / client %s" % (hi or "?", hc or "?"))

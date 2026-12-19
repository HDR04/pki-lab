#!/usr/bin/env bash
# pki-exchange : transfert de CSR et de certificats via les volumes d'échange.
# À lancer DANS chaque conteneur : le rôle est déduit du hostname.
set -euo pipefail

ROLE="$(hostname)"
PKI=/root/pki

die()  { echo "Erreur: $*" >&2; exit 1; }
need() { [ -f "$1" ] || die "fichier introuvable: $1"; }

# copy SOURCE DOSSIER [NOUVEAU_NOM] : copie et affiche les empreintes
copy() {
  local src="$1" dir="$2" name="${3:-$(basename "$1")}"
  need "$src"
  [ -w "$dir" ] || die "$dir est en lecture seule depuis $ROLE"
  cp "$src" "$dir/$name"
  sha256sum "$src" "$dir/$name"
}

# show_csr DOSSIER : liste et contrôle les CSR reçues
show_csr() {
  local dir="$1" found=0 f
  for f in "$dir"/*.csr; do
    [ -f "$f" ] || continue
    found=1
    echo "== $f"
    openssl req -in "$f" -noout -verify 2>&1
    openssl req -in "$f" -noout -subject
    openssl req -in "$f" -noout -text | grep -A1 "Subject Alternative Name" || true
    sha256sum "$f"
  done
  [ "$found" = 1 ] || die "aucune CSR dans $dir"
}

usage() {
  cat >&2 <<EOF
Usage (rôle détecté : $ROLE)
  pki-exchange send-csr             envoyer sa CSR      (intermediate-ca, www-server)
  pki-exchange send-certs [CERT]    publier des certificats (root-ca, intermediate-ca)
  pki-exchange get-csr              lister/contrôler les CSR reçues (root-ca, intermediate-ca)
  pki-exchange get-certs            récupérer les certificats (intermediate-ca, www-server, client)
  pki-exchange send-crl             envoyer crl (intermediate-ca)
  pki-exchange get-crl              récupérer crl (www-server, client)
EOF
  exit 1
}

case "${1:-}:$ROLE" in

  # ---------- envoyer une CSR ----------
  send-csr:intermediate-ca)
    copy "$PKI/csr/intermediate-ca.csr" /exchange/csr ;;
  send-csr:www-server)
    copy "$PKI/certs/endentity.csr" /exchange/server-csr ;;

  # ---------- publier des certificats ----------
  send-certs:root-ca)
    copy "$PKI/certs/ca.crt" /exchange/certs
    copy "$PKI/certs/intermediate-ca.crt" /exchange/certs ;;
  send-certs:intermediate-ca)
    # Certificat signé par "intermediate sign" ; chemin en argument si différent
    crt="${2:-$PKI/certs/endentity.crt}"
    copy "$crt" /exchange/server-certs endentity.crt
    copy "$PKI/certs/intermediate-ca.crt" /exchange/server-certs ;;

  # ---------- lire les CSR reçues ----------
  get-csr:root-ca)
    show_csr /exchange/csr ;;
  get-csr:intermediate-ca)
    show_csr /exchange/server-csr ;;

  # ---------- récupérer les certificats ----------
  get-certs:intermediate-ca)
    copy /exchange/certs/ca.crt "$PKI/certs"
    copy /exchange/certs/intermediate-ca.crt "$PKI/certs"
    openssl verify -CAfile "$PKI/certs/ca.crt" "$PKI/certs/intermediate-ca.crt" ;;

  get-certs:www-server)
    copy /exchange/certs/ca.crt "$PKI/certs"
    copy /exchange/server-certs/endentity.crt "$PKI/certs"
    copy /exchange/server-certs/intermediate-ca.crt "$PKI/certs"
    cat "$PKI/certs/endentity.crt" "$PKI/certs/intermediate-ca.crt" > "$PKI/certs/fullchain.crt"
    echo "fullchain.crt : $(grep -c 'BEGIN CERTIFICATE' "$PKI/certs/fullchain.crt") certificats"
    openssl verify -CAfile /exchange/certs/ca.crt \
      -untrusted "$PKI/certs/intermediate-ca.crt" "$PKI/certs/endentity.crt"
    openssl x509 -in "$PKI/certs/endentity.crt" -noout -ext subjectAltName
    # La clé privée correspond-elle au certificat ?
    if pub="$(openssl pkey -in "$PKI/private/endentity.key" -passin pass: -pubout 2>/dev/null)"; then
      [ "$(openssl x509 -in "$PKI/certs/endentity.crt" -noout -pubkey | sha256sum)" \
        = "$(printf '%s\n' "$pub" | sha256sum)" ] \
        && echo "Clé et certificat correspondent : OK" \
        || die "la clé privée ne correspond PAS au certificat"
    else
      echo "Clé chiffrée : contrôle clé/certificat ignoré"
    fi ;;

  get-certs:client)
    need /exchange/certs/ca.crt
    echo "Le client utilise directement /exchange/certs/ca.crt (-CAfile)"
    openssl x509 -in /exchange/certs/ca.crt -noout -subject -fingerprint -sha256 ;;

  send-crl:intermediate-ca)
    copy "$PKI/crl/intermediate-ca.crl" /exchange/crl ;;
  get-crl:www-server|get-crl:client)
    need /exchange/crl/intermediate-ca.crl
    openssl crl -in /exchange/crl/intermediate-ca.crl -noout -issuer -nextupdate
    openssl crl -in /exchange/crl/intermediate-ca.crl \
      -CAfile /exchange/certs/intermediate-ca.crt -noout -verify ;;

  *) usage ;;
esac

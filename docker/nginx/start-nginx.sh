#!/usr/bin/env bash
# Start Nginx with the passphrase-protected key (passphrase never stored on disk).
set -euo pipefail
PKI=/root/pki
[ -f "$PKI/certs/fullchain.crt" ] || { echo "Erreur: fullchain.crt absent (pki-exchange get-certs)" >&2; exit 1; }
[ -f "$PKI/private/endentity.key" ] || { echo "Erreur: endentity.key absent" >&2; exit 1; }

mkdir -p /etc/nginx/ssl
ln -sf "$PKI/certs/fullchain.crt" /etc/nginx/ssl/fullchain.crt
ln -sf "$PKI/certs/ca.crt" /etc/nginx/ssl/ca.crt
ln -sf "$PKI/private/endentity.key" /etc/nginx/ssl/endentity.key

read -rsp "Passphrase de la clé: " PASS; echo
umask 077
printf '%s\n' "$PASS" > /tmp/ssl.pass
unset PASS
trap 'rm -f /tmp/ssl.pass' EXIT

nginx -t
nginx
sleep 1
echo "Nginx démarré (passphrase supprimée du disque)"

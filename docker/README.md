# PKI Lab: Docker implementation

Four containers reproduce the four machines of the VirtualBox version.
`pki.py` and the templates in `configs/` are not modified: they are copied
into the image at build time.

## Architecture

| Container       | Role                | IP            |
|-----------------|---------------------|---------------|
| root-ca         | Root CA             | 192.168.57.10 |
| intermediate-ca | Intermediate CA     | 192.168.57.20 |
| www-server      | endentity (server)  | 192.168.57.30 |
| client          | TLS test machine    | 192.168.57.40 |

Network `pki-network`: 192.168.57.0/24, `internal: true` (no Internet access).
The server IP must stay 192.168.57.30: it is the one set in `role.conf`, and
therefore the one in the certificate SAN.

## Files

| File               | Purpose                                                   |
|--------------------|-----------------------------------------------------------|
| `Dockerfile`       | Image `pki-lab:dev` (Debian bookworm-slim, OpenSSL, Python 3) |
| `compose.yaml`     | Hardened configuration, used by default                   |
| `compose.dev.yaml` | Development override (`read_only: false`)                 |
| `exchange.sh`      | Installed in the image as `pki-exchange`                  |

## Getting started

From the project root:

```bash
# Development mode (writable filesystem)
docker compose -f docker/compose.yaml -f docker/compose.dev.yaml up -d --build

# Hardened mode
docker compose -f docker/compose.yaml up -d --build
```

Shortcut for the current shell session:

```bash
export COMPOSE_FILE=docker/compose.yaml:docker/compose.dev.yaml
docker compose exec root-ca bash
```

When `pki.py` is updated, rebuild the image (`up -d --build`). Volumes are
kept, so keys and certificates are preserved.

## Usage

Each command runs inside the container indicated. `pki-exchange` detects its
role from the hostname; without arguments it prints the help for that role.

### 1. Root CA and Intermediate CA

| Container       | Command |
|-----------------|---------|
| root-ca         | `python3 /app/pki.py root init` |
| root-ca         | `python3 /app/pki.py root gencert` |
| intermediate-ca | `python3 /app/pki.py intermediate init` |
| intermediate-ca | `python3 /app/pki.py intermediate gencsr` |
| intermediate-ca | `pki-exchange send-csr` |
| root-ca         | `pki-exchange get-csr` |
| root-ca         | `python3 /app/pki.py root sign /exchange/csr/intermediate-ca.csr` |
| root-ca         | `pki-exchange send-certs` |
| intermediate-ca | `pki-exchange get-certs` |

### 2. Server certificate (endentity)

| Container       | Command |
|-----------------|---------|
| www-server      | `python3 /app/pki.py endentity init` |
| www-server      | `python3 /app/pki.py endentity gencsr` |
| www-server      | `pki-exchange send-csr` |
| intermediate-ca | `pki-exchange get-csr` |
| intermediate-ca | `python3 /app/pki.py intermediate sign /exchange/server-csr/endentity.csr` |
| intermediate-ca | `pki-exchange send-certs` |
| www-server      | `pki-exchange get-certs` |

Signing stays manual: it requires the Intermediate CA passphrase.

### 3. TLS test

In www-server (the key is encrypted, the passphrase is requested):

```bash
cd ~/pki
openssl s_server -accept 4433 \
  -cert certs/endentity.crt -key private/endentity.key \
  -cert_chain certs/intermediate-ca.crt -www
```

In client (which only knows the Root CA):

```bash
openssl s_client -connect 192.168.57.30:4433 \
  -CAfile /exchange/certs/ca.crt -verify_ip 192.168.57.30 \
  </dev/null 2>&1 | grep -E "depth|Verification|Verify return code"
```

Expected: three levels (Root, Intermediate, server) and `Verification: OK`.

## Volumes

| Volume                | Content                          | Written by      | Read-only mounted by |
|-----------------------|----------------------------------|-----------------|----------------------|
| root-pki              | Root CA data                     | root-ca         |                      |
| intermediate-pki      | Intermediate CA data             | intermediate-ca |                      |
| endentity-pki         | server key, CSR, certificate     | www-server      |                      |
| root-config, intermediate-config, endentity-config | deployed configurations | each role | |
| exchange-csr          | Intermediate CA CSR              | intermediate-ca | root-ca              |
| exchange-certs        | `ca.crt`, `intermediate-ca.crt`  | root-ca         | intermediate-ca, www-server, client |
| exchange-server-csr   | server CSR                       | www-server      | intermediate-ca      |
| exchange-server-certs | server certificate               | intermediate-ca | www-server           |

Each container only writes what it produces. The server private key never
leaves `endentity-pki`.

## Security

- `cap_drop: ALL`, then only CHOWN, DAC_OVERRIDE and FOWNER
- `no-new-privileges`, `pids_limit: 128`
- read-only root filesystem, `tmpfs` on `/tmp`
- internal network, no Internet access
- exchange volumes mounted read-only depending on the role

`compose.dev.yaml` only disables `read_only`. Do not use it for a final delivery.

## Warning

Volumes contain private keys and the CA databases.
**Do not run `docker compose down -v`**: it deletes them.
`docker compose down` (without `-v`) is safe.

## Troubleshooting

| Symptom | Likely cause |
|---------|--------------|
| `intermediate sign`: "the issued certificate lacks the requested IP SAN" | the deployed `openssl.cnf` has no `copy_extensions = copy` (init done before `configs/` was updated). Copy `/app/configs/intermediate-ca/openssl.cnf` to `/etc/pki-lab/intermediate-ca/`. The faulty certificate is already in the CA database: revoke it before signing again. |
| `Read-only file system` | expected in hardened mode outside `/root/pki`, `/exchange/...` and `/tmp`; use `compose.dev.yaml` to develop |
| `service ... is not running` | containers are stopped: `docker compose up -d` |
| `Pool overlaps with other IPs` | subnet 192.168.57.0/24 is already in use (VirtualBox, another Docker network) |
| `pki-exchange`: file not found | a previous step of the flow was not done |

## To do

Nginx (`demo/nginx`), client certificates, CRL, renewal, volume backup and
restore.

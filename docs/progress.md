## Milestone 1 — VM Network & SSH Setup

**Status:** Completed

**Objective:** Configure network connectivity and enable remote SSH administration across the four Alpine Linux VMs.

**Machines:**
- Root CA
- Intermediate CA
- Server
- Client

**Tasks completed:**
- Set hostnames and configured network interfaces.
- Restarted networking and verified interfaces using `ip a`.
- Configured DNS resolution using Google's public DNS (`8.8.8.8`).
- Installed OpenSSH using `apk`.
- Enabled SSH at system startup using OpenRC.
- Started the SSH service.
- Verified remote connectivity from the host.

**Commands used:**
```sh
hostname
vi /etc/network/interfaces
rc-service networking restart
ip a
echo "nameserver 8.8.8.8" > /etc/resolv.conf
apk add openssh
rc-update add sshd
rc-service sshd start
ssh user0@192.168.1.10
```

**Result:** All four Alpine VMs are accessible remotely through SSH.

**Next milestone:** Prepare the Alpine environments for PKI implementation.

## Milestone 2 — Base Environment Preparation

**Status:** Completed

**Objective:** Prepare all four Alpine VMs for PKI operations and establish reliable internal communication.

**Tasks completed:**
- Installed OpenSSL on all four VMs.
- Verified OpenSSL installation and version.
- Configured static hostname resolution through `/etc/hosts`.
- Established connectivity between VMs using hostname aliases.
- Verified communication over the VirtualBox Host-only network.

**Software:**
- Alpine Linux
- OpenSSL 3.5.10 (1 Dec 2026)
- OpenSSH

**Result:** All four machines can communicate through their hostnames, and OpenSSL is available for cryptographic operations.

**Next milestone:** Configure the Root Certificate Authority.

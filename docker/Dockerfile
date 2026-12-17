
FROM debian:bookworm-slim

# Install Python and OpenSSL
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        python3 \
        openssl \
        ca-certificates \
	tree \
	nano &&\ 
    rm -rf /var/lib/apt/lists/*

# Application directory
WORKDIR /app

# Copy PKI application and configuration templates
COPY pki.py /app/pki.py
COPY configs/ /app/configs/

# Make the application executable
RUN chmod +x /app/pki.py

# Script de transfert CSR / certificats (utilisé dans chaque conteneur)
COPY docker/exchange.sh /usr/local/bin/pki-exchange
RUN chmod +x /usr/local/bin/pki-exchange

# Keep container running for interactive PKI operations
CMD ["sleep", "infinity"]

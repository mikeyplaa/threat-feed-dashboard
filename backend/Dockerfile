FROM python:3.12-slim

WORKDIR /app

# Optional extra root CAs, e.g. a corporate TLS-inspection proxy (iboss).
# Drop PEM-encoded *.crt files into backend/certs/ (gitignored). They're added
# to the system bundle alongside the normal Mozilla roots; verification stays on.
COPY certs/ /usr/local/share/ca-certificates/extra/
RUN update-ca-certificates \
 && (ls /usr/local/share/ca-certificates/extra/*.crt >/dev/null 2>&1 \
     || echo "WARNING: backend/certs/ has no *.crt - behind iboss, run scripts/export-proxy-ca.ps1 first or every feed will fail TLS verification")
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    PIP_CERT=/etc/ssl/certs/ca-certificates.crt

# Pull Debian security fixes newer than the base image (e.g. glibc, OpenSSL);
# the CI Trivy image scan blocks the push on fixable HIGH/CRITICAL findings.
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Run as an unprivileged user. /data (the compose volume) must stay writable
# for feeds.db and crowdsec_state.json.
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin app \
 && mkdir -p /data \
 && chown app /data
USER app

EXPOSE 8070

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8070"]

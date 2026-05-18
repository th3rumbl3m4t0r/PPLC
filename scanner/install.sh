#!/bin/bash
# install.sh — set up the pplc.cz scanner service on Rocky Linux 9
# Run this as root. Idempotent-ish; re-running it won't break things.

set -euo pipefail

# ---- 1. System user ----
id scanner &>/dev/null || useradd -r -s /sbin/nologin -d /opt/scanner scanner

# ---- 2. Install layout ----
mkdir -p /opt/scanner /etc/scanner
cp scanner.py /opt/scanner/scanner.py
chown -R root:scanner /opt/scanner
chmod -R u=rwX,g=rX,o= /opt/scanner

# ---- 3. Python venv with the one dependency ----
dnf install -y python3 python3-pip nmap   # nmap is already installed per the question, but harmless
python3 -m venv /opt/scanner/venv
/opt/scanner/venv/bin/pip install --upgrade pip
/opt/scanner/venv/bin/pip install websockets

# ---- 4. Generate the shared secret ----
SECRET_FILE=/etc/scanner/scanner.env
if [ ! -f "$SECRET_FILE" ]; then
    SECRET=$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')
    cat > "$SECRET_FILE" <<EOF
# Shared secret for /api/scan WebSocket auth.
# Put this exact value into the encrypted scanner HTML page.
SCANNER_SECRET=$SECRET

# Optional overrides:
# SCANNER_MAX_CONCURRENT=2
# SCANNER_MAX_SECONDS=300
# SCANNER_MAX_PORTS=1000
EOF
    chown root:scanner "$SECRET_FILE"
    chmod 0640 "$SECRET_FILE"
    echo
    echo "===================================================="
    echo "  Shared secret generated. Copy this into your HTML:"
    echo "  $SECRET"
    echo "===================================================="
    echo
else
    echo "Existing $SECRET_FILE preserved. cat it to retrieve the secret."
fi

# ---- 5. Systemd unit ----
cp scanner.service /etc/systemd/system/scanner.service
systemctl daemon-reload
systemctl enable scanner.service
systemctl restart scanner.service

# ---- 6. nginx (manual step — review first) ----
echo
echo "Next steps:"
echo "  1. Add the contents of nginx-snippet.conf to your pplc.cz server block"
echo "     (e.g. inside /etc/nginx/conf.d/pplc.cz.conf)"
echo "  2. nginx -t && systemctl reload nginx"
echo "  3. Verify with: curl -i -N -H 'Connection: Upgrade' -H 'Upgrade: websocket' \\"
echo "       -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' \\"
echo "       https://pplc.cz/api/scan"
echo "     -> expect '101 Switching Protocols'"
echo "  4. Check the service: systemctl status scanner; journalctl -u scanner -f"

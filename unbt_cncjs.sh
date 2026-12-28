#!/usr/bin/env bash
# ==============================================================================
# Repository: universalbit-dev/universalbit-cnc-rig
# Module: unbt_cncjs.sh
# Version: Hardened Node.js + CNCjs + PM2 + Nginx (localhost TLS proxy)
# Description:
#   - Installs/updates Node.js 22, cncjs, pm2, nginx
#   - Grants serial port access (dialout) to target user
#   - Resets stale PM2 daemon state safely
#   - Creates SAN-enabled self-signed TLS certs (if missing)
#   - Runs CNCjs on 127.0.0.1:8000
#   - Proxies HTTPS on 8443 via Nginx (with WebSockets & unbuffered stream)
#   - Applies optional UFW rules & systemd PM2 startup
#
# NOTE:
#   - This script intentionally contains no hardcoded personal/sensitive data.
#   - Replace defaults via env vars if needed.
# ==============================================================================

set -euo pipefail
IFS=$'\n\t'

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

log_info() { echo -e "${YELLOW}--> $*${NC}"; }
log_ok()   { echo -e "${GREEN}✓ $*${NC}"; }
log_err()  { echo -e "${RED}Error: $*${NC}" >&2; }

echo -e "${GREEN}=== [UniversalBit CNC] CNCjs + PM2 + Nginx secure localhost profile ===${NC}"

# ------------------------------------------------------------------------------
# Root enforcement
# ------------------------------------------------------------------------------
if [[ "${EUID}" -ne 0 ]]; then
  log_err "run this script with sudo/root."
  exit 1
fi

# ------------------------------------------------------------------------------
# Configurable defaults (override with environment variables)
# ------------------------------------------------------------------------------
NODE_MAJOR="${NODE_MAJOR:-22}"
INTERNAL_PORT="${INTERNAL_PORT:-8000}"
PUBLIC_TLS_PORT="${PUBLIC_TLS_PORT:-8443}"
CNCJS_HOST="${CNCJS_HOST:-127.0.0.1}"
CERT_CN="${CERT_CN:-localhost}"
CERT_DAYS="${CERT_DAYS:-365}"
ALLOW_FRAME_ORIGIN="${ALLOW_FRAME_ORIGIN:-}" # e.g. https://universalbit-dev.github.io

APP_NAME="${APP_NAME:-unbt-cnc}"
REAL_USER="${SUDO_USER:-${USER:-root}}"
if ! id "${REAL_USER}" >/dev/null 2>&1; then
  log_err "target user '${REAL_USER}' does not exist."
  exit 1
fi
USER_HOME="$(getent passwd "${REAL_USER}" | cut -d: -f6)"
if [[ -z "${USER_HOME}" || ! -d "${USER_HOME}" ]]; then
  log_err "could not resolve home directory for '${REAL_USER}'."
  exit 1
fi

CNCJS_CONFIG_DIR="${CNCJS_CONFIG_DIR:-${USER_HOME}/.cncjs}"
CONFIG_JSON="${CONFIG_JSON:-${CNCJS_CONFIG_DIR}/cncjs.json}"
CERT_FILE="${CERT_FILE:-${CNCJS_CONFIG_DIR}/server.crt}"
KEY_FILE="${KEY_FILE:-${CNCJS_CONFIG_DIR}/server.key}"
PM2_HOME_DIR="${USER_HOME}/.pm2"

for port in "${INTERNAL_PORT}" "${PUBLIC_TLS_PORT}"; do
  if ! [[ "${port}" =~ ^[0-9]+$ ]] || (( port < 1 || port > 65535 )); then
    log_err "invalid port '${port}'."
    exit 1
  fi
done

# ------------------------------------------------------------------------------
# Basic dependencies
# ------------------------------------------------------------------------------
log_info "Installing required packages..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y --no-install-recommends \
  curl ca-certificates gnupg lsb-release build-essential nginx openssl

# ------------------------------------------------------------------------------
# Serial port permissions for CNC controllers
# ------------------------------------------------------------------------------
if getent group dialout >/dev/null 2>&1; then
  usermod -aG dialout "${REAL_USER}" || true
  log_ok "Ensured '${REAL_USER}' is in dialout group."
fi

# ------------------------------------------------------------------------------
# Node.js repo + install
# ------------------------------------------------------------------------------
log_info "Configuring NodeSource Node.js ${NODE_MAJOR}.x..."
rm -f /etc/apt/sources.list.d/nodesource.list
curl -fsSL "https://deb.nodesource.com/setup_${NODE_MAJOR}.x" | bash -
apt-get install -y nodejs

# ------------------------------------------------------------------------------
# Global npm tools
# ------------------------------------------------------------------------------
log_info "Installing global npm tools (cncjs, pm2)..."
npm install -g --no-fund --no-audit pm2@latest cncjs

# ------------------------------------------------------------------------------
# PM2 cleanup/mismatch guard (for target user)
# ------------------------------------------------------------------------------
log_info "Resetting PM2 runtime state for user '${REAL_USER}'..."
sudo -u "${REAL_USER}" env PM2_HOME="${PM2_HOME_DIR}" pm2 kill >/dev/null 2>&1 || true
rm -rf "${PM2_HOME_DIR}"
mkdir -p "${PM2_HOME_DIR}"
chown -R "${REAL_USER}:${REAL_USER}" "${PM2_HOME_DIR}"

# ------------------------------------------------------------------------------
# CNCjs config dir + TLS certs (with SAN for localhost/IP)
# ------------------------------------------------------------------------------
log_info "Preparing CNCjs config and TLS material..."
install -d -o "${REAL_USER}" -g "${REAL_USER}" -m 0750 "${CNCJS_CONFIG_DIR}"

if [[ ! -f "${CERT_FILE}" || ! -f "${KEY_FILE}" ]]; then
  log_info "Generating self-signed certificate (${CERT_CN}) with SAN..."
  SAN="DNS:${CERT_CN}"
  if [[ "${CERT_CN}" != "localhost" ]]; then
    SAN="${SAN},DNS:localhost"
  fi
  SAN="${SAN},IP:127.0.0.1"

  openssl req -x509 -nodes -days "${CERT_DAYS}" -newkey rsa:2048 \
    -keyout "${KEY_FILE}" \
    -out "${CERT_FILE}" \
    -subj "/CN=${CERT_CN}" \
    -addext "subjectAltName=${SAN}"
  log_ok "Generated TLS certificate and key."
else
  log_ok "Existing TLS certificate/key found."
fi

chown "${REAL_USER}:${REAL_USER}" "${CERT_FILE}" "${KEY_FILE}"
chmod 0644 "${CERT_FILE}"
chmod 0600 "${KEY_FILE}"

# ------------------------------------------------------------------------------
# Write CNCjs JSON config (localhost only)
# ------------------------------------------------------------------------------
log_info "Writing CNCjs config: ${CONFIG_JSON}"
cat > "${CONFIG_JSON}" <<EOF
{
  "port": ${INTERNAL_PORT},
  "host": "${CNCJS_HOST}",
  "allowRemoteAccess": false
}
EOF
chown "${REAL_USER}:${REAL_USER}" "${CONFIG_JSON}"
chmod 0644 "${CONFIG_JSON}"

# ------------------------------------------------------------------------------
# Optional firewall rules
# ------------------------------------------------------------------------------
if command -v ufw >/dev/null 2>&1; then
  log_info "Applying UFW rules..."
  ufw deny "${INTERNAL_PORT}/tcp" comment 'Block direct CNCjs HTTP (loopback only)' >/dev/null 2>&1 || true
  ufw allow "${PUBLIC_TLS_PORT}/tcp" comment 'Allow CNCjs TLS proxy' >/dev/null 2>&1 || true
  if ufw status | grep -q "Status: active"; then
    ufw reload >/dev/null 2>&1 || true
  fi
fi

# ------------------------------------------------------------------------------
# Nginx reverse proxy (HTTPS :PUBLIC_TLS_PORT -> http://CNCJS_HOST:INTERNAL_PORT)
# ------------------------------------------------------------------------------
log_info "Configuring Nginx reverse proxy on ${PUBLIC_TLS_PORT}..."

FRAME_HEADERS=""
if [[ -n "${ALLOW_FRAME_ORIGIN}" ]]; then
  FRAME_HEADERS="add_header Content-Security-Policy \"frame-ancestors 'self' ${ALLOW_FRAME_ORIGIN}\" always;"
else
  FRAME_HEADERS="add_header X-Frame-Options \"SAMEORIGIN\" always;"
fi

NGINX_SITE="/etc/nginx/sites-available/${APP_NAME}"
cat > "${NGINX_SITE}" <<EOF
server {
    listen ${PUBLIC_TLS_PORT} ssl;
    server_name _;

    ssl_certificate ${CERT_FILE};
    ssl_certificate_key ${KEY_FILE};

    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers on;

    ${FRAME_HEADERS}
    add_header X-Content-Type-Options "nosniff" always;

    location / {
        proxy_pass http://${CNCJS_HOST}:${INTERNAL_PORT};
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;

        # WebSocket & live telemetry streaming
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_buffering off;

        proxy_read_timeout 86400s;
        proxy_send_timeout 86400s;
    }
}
EOF

ln -sf "${NGINX_SITE}" "/etc/nginx/sites-enabled/${APP_NAME}"
nginx -t
systemctl restart nginx
systemctl enable nginx >/dev/null 2>&1 || true
log_ok "Nginx proxy active."

# ------------------------------------------------------------------------------
# Start CNCjs via PM2 (single app, stable name)
# ------------------------------------------------------------------------------
log_info "Starting CNCjs under PM2..."
CNCJS_BIN="$(command -v cncjs || true)"
if [[ -z "${CNCJS_BIN}" ]]; then
  log_err "cncjs binary not found in PATH."
  exit 1
fi

sudo -u "${REAL_USER}" env PM2_HOME="${PM2_HOME_DIR}" pm2 delete "${APP_NAME}" >/dev/null 2>&1 || true
sudo -u "${REAL_USER}" env PM2_HOME="${PM2_HOME_DIR}" pm2 start "${CNCJS_BIN}" \
  --name "${APP_NAME}" \
  -- --config "${CONFIG_JSON}"

sudo -u "${REAL_USER}" env PM2_HOME="${PM2_HOME_DIR}" pm2 save

if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
  env PATH="${PATH}:/usr/bin" pm2 startup systemd -u "${REAL_USER}" --hp "${USER_HOME}" >/dev/null 2>&1 || true
fi

# ------------------------------------------------------------------------------
# Post-deploy check
# ------------------------------------------------------------------------------
sleep 2
if curl -skI --max-time 5 "https://127.0.0.1:${PUBLIC_TLS_PORT}/" >/dev/null 2>&1; then
  log_ok "HTTPS proxy responded on https://127.0.0.1:${PUBLIC_TLS_PORT}/"
else
  log_info "Proxy check did not return headers yet; inspect 'pm2 logs ${APP_NAME}'."
fi

echo -e "${GREEN}=== Deployment complete ===${NC}"
echo -e "CNCjs internal:  http://${CNCJS_HOST}:${INTERNAL_PORT} (loopback intended)"
echo -e "CNCjs secure UI: https://localhost:${PUBLIC_TLS_PORT}"
echo -e ""
echo -e "Useful checks:"
echo -e "  sudo -u ${REAL_USER} PM2_HOME=${PM2_HOME_DIR} pm2 list"
echo -e "  sudo -u ${REAL_USER} PM2_HOME=${PM2_HOME_DIR} pm2 logs ${APP_NAME} --lines 100"
echo -e "  ss -ltnp | grep ${PUBLIC_TLS_PORT}"


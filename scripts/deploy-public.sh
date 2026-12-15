#!/usr/bin/env bash
# One-command public deployment for eBPF Runtime Guard on an Ubuntu cloud VM.
#
# Run this ON THE UBUNTU VM, not on Windows:
#
#   ssh <username>@<VM_PUBLIC_IP>
#   git clone https://github.com/prathibha-1234/ebpf-runtime-guard.git
#   cd ebpf-runtime-guard
#   bash scripts/deploy-public.sh
#
# The script will ask for:
#   - DuckDNS token from https://www.duckdns.org
#   - Dashboard password
#
# It uses the DuckDNS name:
#   ebpf-runtime-guard.duckdns.org
#
# You still need to allow inbound TCP 80 and 443 in the cloud provider's
# firewall/security group. Do not open TCP 8080 publicly.

set -Eeuo pipefail

DUCKDNS_SUB="${DUCKDNS_SUB:-ebpf-runtime-guard}"
DUCKDNS_HOST="${DUCKDNS_HOST:-${DUCKDNS_SUB}.duckdns.org}"
DASH_USER="${DASH_USER:-admin}"
APP_DIR="${APP_DIR:-/opt/ebpf-runtime-guard}"
REPO_URL="${REPO_URL:-https://github.com/prathibha-1234/ebpf-runtime-guard.git}"
IMAGE="${IMAGE:-ebpf-runtime-guard:latest}"
CONTAINER="${CONTAINER:-ebpf-runtime-guard}"
RUN_DEMO="${RUN_DEMO:-1}"

if [[ $EUID -ne 0 ]]; then
  echo "Re-running with sudo..."
  exec sudo bash "$0" "$@"
fi

echo "== [1/8] Installing packages =="
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y curl cron nginx certbot python3-certbot-nginx git docker.io
systemctl enable --now docker
systemctl enable --now cron
systemctl enable --now nginx

echo "== [2/8] Reading secrets =="
if [[ -z "${DUCKDNS_TOKEN:-}" ]]; then
  read -r -s -p "DuckDNS token: " DUCKDNS_TOKEN
  echo
fi

if [[ -z "${RG_DASHBOARD_PASSWORD:-}" ]]; then
  read -r -s -p "Dashboard password: " RG_DASHBOARD_PASSWORD
  echo
fi

if [[ -z "${DUCKDNS_TOKEN}" ]]; then
  echo "ERROR: DuckDNS token is empty" >&2
  exit 1
fi

if [[ ${#RG_DASHBOARD_PASSWORD} -lt 12 ]]; then
  echo "ERROR: dashboard password must be at least 12 characters" >&2
  exit 1
fi

echo "== [3/8] Updating DuckDNS =="
mkdir -p /root/duckdns
cat > /root/duckdns/duck.sh <<EOF
#!/usr/bin/env bash
curl -fsS "https://www.duckdns.org/update?domains=${DUCKDNS_SUB}&token=${DUCKDNS_TOKEN}&ip=" -o /root/duckdns/duck.log
EOF
chmod 700 /root/duckdns /root/duckdns/duck.sh
/root/duckdns/duck.sh

DUCK_RESULT="$(cat /root/duckdns/duck.log)"
echo "DuckDNS result: ${DUCK_RESULT}"
if [[ "${DUCK_RESULT}" != "OK" && "${DUCK_RESULT}" != "NOCHANGE" ]]; then
  echo "ERROR: DuckDNS update failed. Check the subdomain and token." >&2
  exit 1
fi

CRON_LINE="*/5 * * * * /root/duckdns/duck.sh >/dev/null 2>&1"
(
  crontab -l 2>/dev/null | grep -Fv '/root/duckdns/duck.sh' || true
  echo "${CRON_LINE}"
) | crontab -

echo "== [4/8] Preparing application =="
if [[ ! -d "${APP_DIR}/.git" ]]; then
  git clone "${REPO_URL}" "${APP_DIR}"
else
  git -C "${APP_DIR}" pull --ff-only
fi
cd "${APP_DIR}"

echo "== [5/8] Building image =="
docker build -t "${IMAGE}" .

echo "== [6/8] Starting agent with private dashboard port =="
docker rm -f "${CONTAINER}" >/dev/null 2>&1 || true

docker run -d --name "${CONTAINER}" --restart unless-stopped \
  --privileged --pid=host --cgroupns=host \
  -p 127.0.0.1:8080:8080 \
  -e RG_DASHBOARD_PASSWORD \
  -v /sys/kernel/debug:/sys/kernel/debug:ro \
  -v /sys/fs/bpf:/sys/fs/bpf \
  -v /proc:/host/proc:ro \
  -v /sys/fs/cgroup:/host/sys/fs/cgroup:ro \
  -v ebpf-alerts:/app/data \
  "${IMAGE}" \
  --rules /app/internal/rules/default_rules.yaml \
  --baseline /app/internal/baseline/default_baseline.yaml \
  --proc-root /host/proc \
  --cgroup-root /host/sys/fs/cgroup \
  --db-path /app/data/alerts.db \
  --dashboard \
  --dashboard-host 0.0.0.0 \
  --dashboard-port 8080 \
  --dashboard-user "${DASH_USER}" \
  --log-all

sleep 3
if ! docker ps --format '{{.Names}}' | grep -Fxq "${CONTAINER}"; then
  echo "ERROR: container failed to start. Logs:" >&2
  docker logs --tail 80 "${CONTAINER}" >&2 || true
  exit 1
fi

echo "== [7/8] Configuring Nginx reverse proxy =="
tee "/etc/nginx/sites-available/${DUCKDNS_SUB}" >/dev/null <<EOF
server {
    listen 80;
    server_name ${DUCKDNS_HOST};

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }
}
EOF

ln -sfn "/etc/nginx/sites-available/${DUCKDNS_SUB}" "/etc/nginx/sites-enabled/${DUCKDNS_SUB}"
rm -f /etc/nginx/sites-enabled/default
nginx -t
systemctl reload nginx

if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
  ufw allow 80/tcp >/dev/null
  ufw allow 443/tcp >/dev/null
fi

echo "== [8/8] Waiting for DNS and enabling HTTPS =="
DNS_READY=0
for _ in $(seq 1 60); do
  if getent hosts "${DUCKDNS_HOST}" >/dev/null 2>&1; then
    DNS_READY=1
    break
  fi
  sleep 3
done

if [[ "${DNS_READY}" -ne 1 ]]; then
  echo "WARNING: ${DUCKDNS_HOST} has not resolved yet. Certbot may fail." >&2
fi

certbot --nginx \
  -d "${DUCKDNS_HOST}" \
  --non-interactive \
  --agree-tos \
  --register-unsafely-without-email \
  --redirect

if [[ "${RUN_DEMO}" == "1" ]]; then
  echo "== Generating harmless demo alerts =="
  docker cp "${APP_DIR}/scripts/demo-triggers.sh" "${CONTAINER}:/tmp/demo-triggers.sh" >/dev/null
  docker exec "${CONTAINER}" sh /tmp/demo-triggers.sh || true
fi

echo
echo "DEPLOYMENT COMPLETE"
echo "Public URL: https://${DUCKDNS_HOST}"
echo "Username:   ${DASH_USER}"
echo "Dashboard is private on the VM at 127.0.0.1:8080"
echo
echo "Remember: inbound TCP 80 and 443 must be open in the cloud security group."
echo "Do not open TCP 8080 publicly."

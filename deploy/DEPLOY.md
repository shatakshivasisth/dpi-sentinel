# Deploying `dpi-sentinel` on Public HTTP Port 80 (Ubuntu / Debian VPS)

This guide deploys `dpi-sentinel` continuously on a public **plain HTTP** endpoint (`http://<PUBLIC_IP>`) behind Nginx with Docker Compose (`restart: unless-stopped`), resource caps, upload limits, and external uptime monitoring.

> **Security Note:** The engine container runs as non-root user `dpi` (UID `10001`). Do **not** run the web server or engine as `root`.

---

## 1. Provision & Secure the VPS

Recommended minimum specs: **1 vCPU, 1 GB RAM, 10 GB disk** (Ubuntu 22.04/24.04 or Debian 12).

Update packages and configure UFW so **only SSH (22) and HTTP (80)** are open publicly:

```bash
sudo apt update && sudo apt upgrade -y
sudo apt install -y ufw curl git ca-certificates

sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 22/tcp
sudo ufw allow 80/tcp
sudo ufw enable
sudo ufw status verbose
```

## 2. Install Docker & Docker Compose Plugin

```bash
curl -fsSL https://get.docker.com | sh
sudo usermod -aG docker "$USER"
# Log out and back in so docker group membership takes effect
docker --version
docker compose version
```

## 3. Clone Repository & Configure `.env`

```bash
git clone https://github.com/shatakshivasisth/dpi-sentinel.git /opt/dpi-sentinel
cd /opt/dpi-sentinel
cp .env.example .env
```

Generate a strong `ADMIN_TOKEN` (required only if switching to live capture mode) and edit `.env`:

```bash
openssl rand -hex 32
nano .env
```

Recommended `.env` values for public demo deployment:

```dotenv
BIND_HOST=0.0.0.0
BIND_PORT=8080
ENGINE_MODE=demo
ADMIN_TOKEN=<paste-generated-hex-token>
DEMO_PCAP_PATH=/app/data/samples/combined_demo.pcap
CAPTURE_INTERFACE=eth0
MAX_UPLOAD_MB=25
MAX_STORAGE_MB=256
SLICE_TTL_MINUTES=60
```

> Never commit `.env` to Git. Keep `ADMIN_TOKEN` private.

## 4. Launch the Stack on Public Port 80

```bash
cd /opt/dpi-sentinel
docker compose up -d --build
docker compose ps
docker compose logs --tail=50
```

## 5. Smoke Test Public HTTP Endpoints

Replace `<PUBLIC_IP>` with your VPS IP address:

```bash
# 1. Dashboard loads on plain HTTP port 80
curl -sS -o /dev/null -w "%{http_code}\n" http://<PUBLIC_IP>/

# 2. Health endpoint returns JSON status=ok
curl -sS http://<PUBLIC_IP>/api/health | python3 -m json.tool

# 3. SSE stream pushes live telemetry unbuffered
curl -sS -N --max-time 4 http://<PUBLIC_IP>/events

# 4. Upload deterministic sample PCAP
curl -sS -F "file=@data/samples/arp_spoof.pcap" http://<PUBLIC_IP>/api/upload | python3 -m json.tool

# 5. Live mode without token must return 401
curl -sS -o /dev/null -w "%{http_code}\n" \
  -X POST -H "Content-Type: application/json" \
  -d '{"mode":"live"}' \
  http://<PUBLIC_IP>/api/mode
```

Open `http://<PUBLIC_IP>` in your browser to verify the live SOC dashboard, chart, alerts, JA3/JA4 table, PCAP upload, and `.pcap` slice downloads.

## 6. External Uptime Monitoring (UptimeRobot / Better Stack)

1. Create a free monitor in **UptimeRobot** or **Better Stack**.
2. Monitor type: **HTTP(s)** (Keyword check optional: `"status":"ok"`).
3. Target URL: `http://<PUBLIC_IP>/api/health`
4. Interval: **5 minutes** (exempt from Nginx rate limiting).
5. Enable email/Slack alerts so you are notified immediately if the container or VPS stops responding.

## 7. Optional: Non-Root `systemd` Deployment (Without Docker)

If you prefer running natively on the host with live capture capabilities:

```bash
sudo useradd --system --home /opt/dpi-sentinel --shell /usr/sbin/nologin dpi
sudo chown -R dpi:dpi /opt/dpi-sentinel
sudo setcap cap_net_raw,cap_net_admin=eip /opt/dpi-sentinel/build/dpi-sentinel-server
sudo cp /opt/dpi-sentinel/deploy/dpi-sentinel.service /etc/systemd/system/dpi-sentinel.service
sudo systemctl daemon-reload
sudo systemctl enable --now dpi-sentinel
sudo systemctl status dpi-sentinel
```

*(Note: Keep Nginx bound on port 80 proxying to `127.0.0.1:8080` so the server never binds privileged ports as root.)*

## 8. Future Upgrade: Adding HTTPS (Optional, When a Domain Is Available)

Once you point a domain (e.g., `dpi.example.com`) to `<PUBLIC_IP>`:

```bash
sudo ufw allow 443/tcp
sudo apt install -y certbot python3-certbot-nginx
sudo certbot --nginx -d dpi.example.com
```

Certbot will automatically configure TLS certificates and renewal timers.

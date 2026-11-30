#!/bin/bash
# ============================================================================
# sc-new — port IPv6-only
# Installer untuk VPS/container IPv6-only (Debian 12/13, systemd).
# Layanan: HAProxy+Nginx (80/443) -> Xray (VLESS/VMess/Trojan/Shadowsocks,
# WS + gRPC), SSH WebSocket (OpenSSH + Dropbear), panel web akun, UDPGW.
# Domain WAJIB sudah dipasang di Cloudflare (proxied, AAAA -> IPv6 server ini)
# sebelum installer dijalankan, karena sertifikat diterbitkan lewat proxy CF.
#
# Pakai:  ./install.sh <domain>        contoh: ./install.sh ipv6.contoh.com
# Jalan dari root direktori repo ini (fodder/ dan panel/ dibaca relatif).
# ============================================================================
set -e
cd "$(dirname "$0")"
ROOT_DIR="$(pwd)"

# Sumber file repo lewat CDN jsDelivr (cdn.jsdelivr.net punya AAAA;
# github.com dan api.github.com TIDAK punya AAAA jadi tidak bisa dijangkau
# dari server IPv6-only). Dipakai hanya bila file lokal tidak ada
# (mis. install.sh dijalankan sendirian tanpa clone repo).
REPO_RAW="${REPO_RAW:-https://cdn.jsdelivr.net/gh/feri99/sc-new-ipv6@main}"
get_file() { # get_file <path-relatif-di-repo> <tujuan>
    if [ -f "$ROOT_DIR/$1" ]; then
        install -m644 "$ROOT_DIR/$1" "$2" 2>/dev/null || cp "$ROOT_DIR/$1" "$2"
    else
        echo "ambil $1 dari $REPO_RAW"
        curl -fsSL "$REPO_RAW/$1" -o "$2"
    fi
}

DOMAIN="${1:-}"
if [ -z "$DOMAIN" ]; then
    read -rp "Masukkan domain (sudah proxied Cloudflare, AAAA ke server ini): " DOMAIN
fi
if [ -z "$DOMAIN" ]; then echo "Domain kosong, batal."; exit 1; fi
if [ "$(id -u)" != "0" ]; then echo "Jalankan sebagai root."; exit 1; fi

echo "=== [1/10] Deteksi IPv6 publik ==="
HOST_IP="$(ip -6 -o addr show scope global | awk '{print $4}' | cut -d/ -f1 | head -1)"
if [ -z "$HOST_IP" ]; then echo "Tidak ada IPv6 publik global. Installer ini khusus IPv6-only."; exit 1; fi
echo "Domain : $DOMAIN"
echo "IPv6   : $HOST_IP"

echo "=== [2/10] Perbaiki DNS ke resolver IPv6 publik ==="
# Resolver bawaan sebagian provider LXC menunjuk DNS internal yang mati.
cp -a /etc/resolv.conf /etc/resolv.conf.bak-scnew6 2>/dev/null || true
printf 'nameserver 2606:4700:4700::1111\nnameserver 2001:4860:4860::8888\n' > /etc/resolv.conf
cat > /usr/local/bin/fix-resolv.sh << 'EOF'
#!/bin/sh
grep -q '2606:4700:4700::1111' /etc/resolv.conf || printf 'nameserver 2606:4700:4700::1111\nnameserver 2001:4860:4860::8888\n' > /etc/resolv.conf
EOF
chmod +x /usr/local/bin/fix-resolv.sh
cat > /etc/systemd/system/fix-resolv.service << 'EOF'
[Unit]
Description=Paksa resolv.conf ke resolver IPv6 publik
Before=network-pre.target
Wants=network-pre.target
[Service]
Type=oneshot
ExecStart=/usr/local/bin/fix-resolv.sh
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable fix-resolv >/dev/null 2>&1 || true
getent hosts deb.debian.org >/dev/null || { echo "DNS masih gagal resolve deb.debian.org"; exit 1; }
echo "DNS OK"

echo "=== [3/10] Install paket ==="
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    nginx haproxy certbot unzip socat cron dropbear-bin python3 curl ca-certificates

echo "=== [4/10] Sertifikat Let's Encrypt untuk $DOMAIN ==="
systemctl stop nginx 2>/dev/null || true
systemctl stop haproxy 2>/dev/null || true
sleep 1
if [ -f "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" ]; then
    echo "Sertifikat sudah ada, dipakai ulang."
else
    certbot certonly --standalone --non-interactive --agree-tos \
        --register-unsafely-without-email -d "$DOMAIN"
fi
cat "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" "/etc/letsencrypt/live/$DOMAIN/privkey.pem" > /etc/haproxy/cert.pem
chmod 600 /etc/haproxy/cert.pem
mkdir -p /etc/letsencrypt/renewal-hooks/deploy
cat > /etc/letsencrypt/renewal-hooks/deploy/rebuild-haproxy-pem.sh << EOF
#!/bin/sh
cat /etc/letsencrypt/live/$DOMAIN/fullchain.pem /etc/letsencrypt/live/$DOMAIN/privkey.pem > /etc/haproxy/cert.pem
chmod 600 /etc/haproxy/cert.pem
systemctl reload haproxy
EOF
chmod +x /etc/letsencrypt/renewal-hooks/deploy/rebuild-haproxy-pem.sh

echo "=== [5/10] Install Xray-core (binary dibundel di repo: bin/xray.zip) ==="
# github.com tidak punya record AAAA sehingga mustahil diunduh dari server
# IPv6-only. Karena itu binary Xray (versi teruji 26.11.9) dibundel di repo
# ini sebagai bin/xray.zip; bila file lokal tidak ada, diambil lewat jsDelivr.
cd /tmp
if [ -f "$ROOT_DIR/bin/xray.zip" ]; then
    cp "$ROOT_DIR/bin/xray.zip" /tmp/xray.zip
else
    curl -fsSL "$REPO_RAW/bin/xray.zip" -o /tmp/xray.zip
fi
ls -la /tmp/xray.zip
mkdir -p /usr/local/share/xray /tmp/xray_extract
unzip -o -q /tmp/xray.zip -d /tmp/xray_extract
install -m755 /tmp/xray_extract/xray /usr/local/bin/xray
install -m644 /tmp/xray_extract/geoip.dat /tmp/xray_extract/geosite.dat /usr/local/share/xray/ 2>/dev/null || true
/usr/local/bin/xray version | head -1
cd "$ROOT_DIR"

echo "=== [6/10] Config Xray (8 inbound, outbound UseIPv6) ==="
mkdir -p /etc/xray
python3 - << 'PYEOF'
import json, uuid
def u(): return str(uuid.uuid4())
seed = {p: u() for p in ("vless", "vmess")}
seed_pw = {p: u().replace("-", "")[:16] for p in ("trojan", "ss")}
inbounds = []
def mk(port, proto, tag, path=None, grpc_name=None):
    ib = {"listen": "127.0.0.1", "port": port, "protocol": proto, "tag": tag,
          "settings": {}, "sniffing": {"enabled": True, "destOverride": ["http", "tls"]}}
    if proto == "vless":
        ib["settings"] = {"clients": [{"id": seed["vless"], "email": "seed-vless"}], "decryption": "none"}
    elif proto == "vmess":
        ib["settings"] = {"clients": [{"id": seed["vmess"], "alterId": 0, "email": "seed-vmess"}]}
    elif proto == "trojan":
        ib["settings"] = {"clients": [{"password": seed_pw["trojan"], "email": "seed-trojan"}]}
    elif proto == "shadowsocks":
        ib["settings"] = {"clients": [{"password": seed_pw["ss"], "method": "aes-128-gcm", "email": "seed-ss"}], "network": "tcp,udp"}
    if path:
        ib["streamSettings"] = {"network": "ws", "security": "none", "wsSettings": {"path": path}}
    else:
        ib["streamSettings"] = {"network": "grpc", "security": "none", "grpcSettings": {"serviceName": grpc_name}}
    inbounds.append(ib)
mk(10001, "vless", "vless-ws", path="/vless")
mk(10002, "vmess", "vmess-ws", path="/vmess")
mk(10003, "trojan", "trojan-ws", path="/trojan-ws")
mk(10004, "shadowsocks", "ss-ws", path="/ss-ws")
mk(10005, "vless", "vless-grpc", grpc_name="vless-grpc")
mk(10006, "vmess", "vmess-grpc", grpc_name="vmess-grpc")
mk(10007, "trojan", "trojan-grpc", grpc_name="trojan-grpc")
mk(10008, "shadowsocks", "ss-grpc", grpc_name="ss-grpc")
cfg = {"log": {"loglevel": "warning"},
       "dns": {"servers": ["2606:4700:4700::1111", "2001:4860:4860::8888"], "queryStrategy": "UseIPv6"},
       "inbounds": inbounds,
       "outbounds": [{"protocol": "freedom", "tag": "direct", "settings": {"domainStrategy": "UseIPv6"}},
                     {"protocol": "blackhole", "tag": "block"}],
       "routing": {"rules": [{"type": "field", "ip": ["geoip:private"], "outboundTag": "block"}]}}
open("/etc/xray/config.json", "w").write(json.dumps(cfg, indent=2))
print("config xray ditulis")
PYEOF
cat > /etc/systemd/system/xray.service << 'EOF'
[Unit]
Description=Xray Service
After=network.target
[Service]
ExecStart=/usr/local/bin/xray run -config /etc/xray/config.json
Restart=on-failure
RestartSec=3
LimitNOFILE=1000000
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
/usr/local/bin/xray run -test -config /etc/xray/config.json 2>/dev/null | tail -1
systemctl enable --now xray

echo "=== [7/10] SSH WebSocket (proxy toleran) + Dropbear + UDPGW ==="
get_file fodder/sshws-proxy.py /usr/local/bin/sshws-proxy.py; chmod +x /usr/local/bin/sshws-proxy.py
for pair in "sshws 10080 22" "sshws-db 10081 109"; do
    set -- $pair
    cat > /etc/systemd/system/$1.service << EOF
[Unit]
Description=SSH WebSocket raw proxy ($1)
After=network.target
[Service]
ExecStart=/usr/bin/python3 /usr/local/bin/sshws-proxy.py $2 $3
Restart=always
RestartSec=2
[Install]
WantedBy=multi-user.target
EOF
done
mkdir -p /etc/dropbear
[ -f /etc/dropbear/dropbear_ed25519_host_key ] || dropbearkey -t ed25519 -f /etc/dropbear/dropbear_ed25519_host_key >/dev/null 2>&1
[ -f /etc/dropbear/dropbear_rsa_host_key ] || dropbearkey -t rsa -s 2048 -f /etc/dropbear/dropbear_rsa_host_key >/dev/null 2>&1
cat > /etc/systemd/system/dropbear-local.service << 'EOF'
[Unit]
Description=Dropbear SSH (localhost, untuk SSH WS)
After=network.target
[Service]
ExecStart=/usr/sbin/dropbear -F -p 127.0.0.1:109 -g
Restart=always
RestartSec=2
[Install]
WantedBy=multi-user.target
EOF
grep -qx '/bin/false' /etc/shells || echo '/bin/false' >> /etc/shells
get_file fodder/udpgw.py /usr/local/bin/udpgw.py; chmod +x /usr/local/bin/udpgw.py
cat > /etc/systemd/system/udpgw.service << 'EOF'
[Unit]
Description=UDP Gateway (protokol badvpn-udpgw) 7100/7200/7300
After=network.target
[Service]
ExecStart=/usr/bin/python3 /usr/local/bin/udpgw.py
Restart=always
RestartSec=2
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now dropbear-local sshws sshws-db udpgw

echo "=== [8/10] Nginx (WS/gRPC/www) ==="
mkdir -p /var/www/html
rm -f /etc/nginx/sites-enabled/default
get_file fodder/nginx/xray-stack.conf /etc/nginx/conf.d/xray-stack.conf
nginx -t
systemctl enable --now nginx
systemctl reload nginx 2>/dev/null || true

echo "=== [9/10] HAProxy (front 80/443) ==="
cp -a /etc/haproxy/haproxy.cfg /etc/haproxy/haproxy.cfg.bak-scnew6 2>/dev/null || true
get_file fodder/haproxy.cfg /etc/haproxy/haproxy.cfg
haproxy -c -f /etc/haproxy/haproxy.cfg
systemctl enable --now haproxy
systemctl reload haproxy 2>/dev/null || systemctl restart haproxy

echo "=== [10/10] Panel web + reaper kadaluarsa ==="
get_file panel/panel6.py /usr/local/bin/panel6.py; chmod +x /usr/local/bin/panel6.py
sed -i "s|^DOMAIN = .*|DOMAIN = \"$DOMAIN\"|" /usr/local/bin/panel6.py
sed -i "s|^HOST_IP = .*|HOST_IP = \"$HOST_IP\"|" /usr/local/bin/panel6.py
get_file fodder/panel-exp.py /usr/local/bin/panel-exp.py; chmod +x /usr/local/bin/panel-exp.py
cat > /etc/systemd/system/panel.service << 'EOF'
[Unit]
Description=Panel akun Xray+SSH
After=network.target xray.service
[Service]
ExecStart=/usr/bin/python3 /usr/local/bin/panel6.py
Restart=always
RestartSec=2
[Install]
WantedBy=multi-user.target
EOF
cat > /etc/cron.d/panel-exp << 'EOF'
5 0 * * * root /usr/bin/python3 /usr/local/bin/panel-exp.py >> /var/log/panel-exp.log 2>&1
EOF
systemctl daemon-reload
systemctl enable --now panel cron 2>/dev/null || systemctl enable --now panel
sleep 2

echo
echo "================ RINGKASAN ================"
for s in xray haproxy nginx panel sshws sshws-db dropbear-local udpgw; do
    printf '%-14s %s\n' "$s" "$(systemctl is-active $s 2>/dev/null)"
done
echo "Panel   : https://$DOMAIN/"
echo "Login   : user 'fst', password di /root/panel-password.txt"
cat /root/panel-password.txt 2>/dev/null || true
echo "SSH WS  : wss://$DOMAIN/ (OpenSSH), /ssh, /dropbear"
echo "UDPGW   : 127.0.0.1:7300 (lewat tunnel SSH)"
echo "==========================================="

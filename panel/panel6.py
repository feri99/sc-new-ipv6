#!/usr/bin/env python3
"""Panel akun Xray + SSH untuk ipv6.fstore.us.ci (stdlib only).
Mengelola: SSH (user sistem), VMess, VLess, Trojan, Shadowsocks.
Akun xray disimpan di DB JSON lalu ditulis ulang ke config xray (kedua inbound WS+gRPC).
"""
import base64, datetime, hashlib, hmac, json, os, re, secrets, string, subprocess, sys, threading, time, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

DOMAIN = "ipv6.fstore.us.ci"
HOST_IP = "2a06:9801:0700:0000:70c8:7263:8348:4916"
PANEL_PORT = 10019
BASE = "/etc/xray-panel"
DB_PATH = os.path.join(BASE, "accounts.json")
TRIAL_PATH = os.path.join(BASE, "public-trial.json")
PASS_PATH = "/root/panel-password.txt"
WWW = "/var/www/html"
XRAY_CFG = "/etc/xray/config.json"
LOGO = "data:image/webp;base64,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"

PROTOS = ("ssh", "vmess", "vless", "trojan", "shadowsocks")
INBOUNDS = {  # proto -> (tag ws, tag grpc)
    "vless": ("vless-ws", "vless-grpc"),
    "vmess": ("vmess-ws", "vmess-grpc"),
    "trojan": ("trojan-ws", "trojan-grpc"),
    "shadowsocks": ("ss-ws", "ss-grpc"),
}
WS_PATH = {"vless": "/vless", "vmess": "/vmess", "trojan": "/trojan-ws", "shadowsocks": "/ss-ws"}
GRPC_SVC = {"vless": "vless-grpc", "vmess": "vmess-grpc", "trojan": "trojan-grpc", "shadowsocks": "ss-grpc"}
SS_METHOD = "aes-128-gcm"
TRIAL_DAILY_CAP = 500

_lock = threading.Lock()

# ---------------- util ----------------

def today():
    return datetime.date.today()

def exp_date(days):
    return (today() + datetime.timedelta(days=int(days))).isoformat()

def days_left(exp):
    try:
        return (datetime.date.fromisoformat(exp) - today()).days
    except Exception:
        return 0

def rand_pass(n=12):
    alpha = string.ascii_letters + string.digits
    return "".join(secrets.choice(alpha) for _ in range(n))

def valid_user(u):
    return bool(re.fullmatch(r"[a-zA-Z0-9_.-]{3,32}", u or ""))

def run(cmd, **kw):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=60, **kw)

# ---------------- DB akun xray ----------------

def db_load():
    if os.path.exists(DB_PATH):
        with open(DB_PATH) as f:
            return json.load(f)
    db = {p: [] for p in INBOUNDS}
    # impor seed dari config xray yang sedang jalan
    try:
        cfg = json.load(open(XRAY_CFG))
        tag2proto = {}
        for proto, (w, g) in INBOUNDS.items():
            tag2proto[w] = proto
        for ib in cfg.get("inbounds", []):
            proto = tag2proto.get(ib.get("tag"))
            if not proto:
                continue
            for c in ib.get("settings", {}).get("clients", []):
                name = c.get("email", "seed")
                secret = c.get("id") or c.get("password")
                if not any(a["user"] == name for a in db[proto]):
                    db[proto].append({"user": name, "secret": secret, "exp": "2099-12-31"})
    except Exception as e:
        print("db init dari config gagal:", e, file=sys.stderr)
    db_save(db)
    return db

def db_save(db):
    os.makedirs(BASE, exist_ok=True)
    tmp = DB_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump(db, f, indent=1)
    os.replace(tmp, DB_PATH)

def xray_apply(db):
    """Tulis ulang clients di config xray dari DB, test, restart. Rollback bila gagal."""
    cfg = json.load(open(XRAY_CFG))
    tag2proto = {}
    for proto, (w, g) in INBOUNDS.items():
        tag2proto[w] = proto
        tag2proto[g] = proto
    for ib in cfg.get("inbounds", []):
        proto = tag2proto.get(ib.get("tag"))
        if not proto:
            continue
        clients = []
        for a in db.get(proto, []):
            if proto in ("vless",):
                clients.append({"id": a["secret"], "email": a["user"]})
            elif proto == "vmess":
                clients.append({"id": a["secret"], "alterId": 0, "email": a["user"]})
            elif proto == "trojan":
                clients.append({"password": a["secret"], "email": a["user"]})
            elif proto == "shadowsocks":
                clients.append({"password": a["secret"], "method": SS_METHOD, "email": a["user"]})
        ib.setdefault("settings", {})["clients"] = clients
        if proto == "shadowsocks":
            ib["settings"]["network"] = "tcp,udp"
    backup = open(XRAY_CFG).read()
    with open(XRAY_CFG, "w") as f:
        json.dump(cfg, f, indent=2)
    t = run("/usr/local/bin/xray run -test -config " + XRAY_CFG)
    if t.returncode != 0:
        with open(XRAY_CFG, "w") as f:
            f.write(backup)
        raise RuntimeError("xray test gagal: " + (t.stderr or t.stdout)[-300:])
    r = run("systemctl restart xray")
    if r.returncode != 0:
        with open(XRAY_CFG, "w") as f:
            f.write(backup)
        run("systemctl restart xray")
        raise RuntimeError("restart xray gagal")

# ---------------- SSH accounts ----------------

def ssh_users():
    out = []
    pw = run("getent passwd").stdout
    for line in pw.splitlines():
        parts = line.split(":")
        if len(parts) < 7:
            continue
        name, uid, shell = parts[0], int(parts[2]), parts[6]
        if uid < 1000 or shell not in ("/bin/false", "/usr/sbin/nologin"):
            continue
        ch = run(f"chage -l {name}").stdout
        exp = "-"
        for l in ch.splitlines():
            if l.startswith("Account expires"):
                v = l.split(":", 1)[1].strip()
                if v and v != "never":
                    try:
                        exp = datetime.datetime.strptime(v, "%b %d, %Y").date().isoformat()
                    except Exception:
                        exp = v
        out.append({"user": name, "exp": exp})
    return sorted(out, key=lambda x: x["user"])

def ssh_create(user, password, days):
    if run(f"id {user}").returncode == 0:
        raise RuntimeError("user sudah ada")
    r = run(f"useradd -m -s /bin/false -e {exp_date(days)} {user}")
    if r.returncode != 0:
        raise RuntimeError("useradd gagal: " + r.stderr[-200:])
    r = run(f"echo '{user}:{password}' | chpasswd")
    if r.returncode != 0:
        run(f"userdel -r {user}")
        raise RuntimeError("set password gagal")

def ssh_delete(user):
    run(f"pkill -u {user} 2>/dev/null; sleep 1; userdel -r {user} 2>/dev/null; userdel {user} 2>/dev/null")
    if run(f"id {user}").returncode == 0:
        raise RuntimeError("gagal menghapus user")

def ssh_renew(user, days):
    cur = None
    for u in ssh_users():
        if u["user"] == user:
            cur = u["exp"]
    base = today()
    if cur and cur != "-":
        try:
            d = datetime.date.fromisoformat(cur)
            if d > base:
                base = d
        except Exception:
            pass
    newexp = (base + datetime.timedelta(days=int(days))).isoformat()
    r = run(f"chage -E {newexp} {user}")
    if r.returncode != 0:
        raise RuntimeError("chage gagal: " + r.stderr[-200:])
    return newexp

# ---------------- link & detail ----------------

def b64(s):
    return base64.b64encode(s.encode()).decode()

def links_for(proto, user, secret):
    d = DOMAIN
    if proto == "vless":
        ws = f"vless://{secret}@{d}:443?encryption=none&security=tls&sni={d}&type=ws&host={d}&path=%2Fvless#{user}"
        gr = f"vless://{secret}@{d}:443?encryption=none&security=tls&sni={d}&type=grpc&serviceName=vless-grpc&authority={d}#{user}-grpc"
        return {"ws": ws, "grpc": gr}
    if proto == "vmess":
        j = {"v": "2", "ps": user, "add": d, "port": "443", "id": secret, "aid": "0",
             "net": "ws", "type": "none", "host": d, "path": "/vmess", "tls": "tls", "sni": d}
        jg = dict(j); jg["ps"] = user + "-grpc"; jg["net"] = "grpc"; jg["path"] = "vmess-grpc"; jg["type"] = "gun"
        return {"ws": "vmess://" + b64(json.dumps(j)), "grpc": "vmess://" + b64(json.dumps(jg))}
    if proto == "trojan":
        ws = f"trojan://{secret}@{d}:443?security=tls&sni={d}&type=ws&host={d}&path=%2Ftrojan-ws#{user}"
        gr = f"trojan://{secret}@{d}:443?security=tls&sni={d}&type=grpc&serviceName=trojan-grpc&authority={d}#{user}-grpc"
        return {"ws": ws, "grpc": gr}
    if proto == "shadowsocks":
        ui = b64(f"{SS_METHOD}:{secret}")
        ws = (f"ss://{ui}@{d}:443?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Bhost%3D{d}"
              f"%3Bpath%3D%2Fss-ws%3Btls#{user}")
        return {"ws": ws, "grpc": ""}
    return {}

def ssh_details(user, password, exp):
    payload = ("CONNECT [host_port] [protocol][crlf]Host: [host][crlf]"
               "Connection: Keep-Alive[crlf][crlf]")
    wspayload = ("GET / HTTP/1.1[crlf]Host: [host][crlf]Connection: Upgrade[crlf]"
                 "Upgrade: websocket[crlf]Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==[crlf]"
                 "Sec-WebSocket-Version: 13[crlf][crlf]")
    return {
        "user": user, "password": password, "exp": exp, "host": DOMAIN, "ip": HOST_IP,
        "port_tls": 443, "port_http": 80, "payload_ws": wspayload, "payload_direct": payload,
    }

def write_txt(proto, data):
    os.makedirs(WWW, exist_ok=True)
    user = data["user"]
    lines = []
    if proto == "ssh":
        lines = [
            "SSH Account Details", "=" * 32,
            f"Username    : {data['user']}",
            f"Password    : {data['password']}",
            f"Host        : {DOMAIN}",
            f"IP          : {HOST_IP}",
            "Port TLS    : 443",
            "Port HTTP   : 80",
            "Path WS     : / , /ssh (OpenSSH) , /dropbear (Dropbear)",
            f"Expired     : {data['exp']}",
            "", "Payload WS:", data["payload_ws"], "", "Payload Direct:", data["payload_direct"],
        ]
    else:
        lk = data["links"]
        lines = [
            f"{proto.upper()} Account Details", "=" * 32,
            f"Username    : {data['user']}",
            f"UUID/Pass   : {data['secret']}",
            f"Host        : {DOMAIN}",
            "Port        : 443 (TLS)",
            f"Path WS     : {WS_PATH[proto]}",
            f"gRPC Service: {GRPC_SVC[proto]}",
        ]
        if proto == "shadowsocks":
            lines.append(f"Method      : {SS_METHOD}")
        lines += [f"Expired     : {data['exp']}", "", "Link WS:", lk.get("ws", "")]
        if lk.get("grpc"):
            lines += ["", "Link gRPC:", lk["grpc"]]
    path = os.path.join(WWW, f"{proto}-{user}.txt")
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")
    return f"https://{DOMAIN}/{proto}-{user}.txt"

def delete_txt(proto, user):
    try:
        os.remove(os.path.join(WWW, f"{proto}-{user}.txt"))
    except OSError:
        pass

# ---------------- operasi akun (dipakai API + trial) ----------------

def create_account(proto, user, days, password=None):
    if proto not in PROTOS:
        raise RuntimeError("protokol tidak dikenal")
    if not valid_user(user):
        raise RuntimeError("username tidak valid (3-32 huruf/angka/._-)")
    days = max(1, min(3650, int(days)))
    exp = exp_date(days)
    if proto == "ssh":
        pw = password or rand_pass()
        with _lock:
            ssh_create(user, pw, days)
            txt = write_txt("ssh", ssh_details(user, pw, exp))
        return {"user": user, "password": pw, "exp": exp, "link": txt, "kind": "ssh"}
    with _lock:
        db = db_load()
        if any(a["user"] == user for a in db[proto]):
            raise RuntimeError("akun sudah ada")
        if proto in ("vless", "vmess"):
            secret = str(uuid.uuid4())
        else:
            secret = password or rand_pass(16)
        acc = {"user": user, "secret": secret, "exp": exp}
        db[proto].append(acc)
        try:
            xray_apply(db)
        except Exception:
            db[proto] = [a for a in db[proto] if a["user"] != user]
            raise
        db_save(db)
        lk = links_for(proto, user, secret)
        txt = write_txt(proto, {"user": user, "secret": secret, "exp": exp, "links": lk})
        return {"user": user, "secret": secret, "exp": exp, "links": lk, "link": txt, "kind": "xray"}

def delete_account(proto, user):
    if proto == "ssh":
        with _lock:
            ssh_delete(user)
            delete_txt("ssh", user)
        return
    with _lock:
        db = db_load()
        if not any(a["user"] == user for a in db[proto]):
            raise RuntimeError("akun tidak ditemukan")
        db[proto] = [a for a in db[proto] if a["user"] != user]
        xray_apply(db)
        db_save(db)
        delete_txt(proto, user)

def renew_account(proto, user, days):
    days = max(1, min(3650, int(days)))
    if proto == "ssh":
        with _lock:
            return ssh_renew(user, days)
    with _lock:
        db = db_load()
        for a in db[proto]:
            if a["user"] == user:
                base = today()
                try:
                    d = datetime.date.fromisoformat(a["exp"])
                    if d > base:
                        base = d
                except Exception:
                    pass
                a["exp"] = (base + datetime.timedelta(days=days)).isoformat()
                db_save(db)
                return a["exp"]
        raise RuntimeError("akun tidak ditemukan")

def list_accounts(proto):
    if proto == "ssh":
        return [{"user": u["user"], "exp": u["exp"], "days_left": days_left(u["exp"]) if u["exp"] != "-" else "-"}
                for u in ssh_users()]
    db = db_load()
    return [{"user": a["user"], "secret": a["secret"], "exp": a["exp"], "days_left": days_left(a["exp"])}
            for a in db.get(proto, [])]

def trial_allowed():
    rec = {"date": today().isoformat(), "count": 0}
    if os.path.exists(TRIAL_PATH):
        try:
            rec = json.load(open(TRIAL_PATH))
        except Exception:
            pass
    if rec.get("date") != today().isoformat():
        rec = {"date": today().isoformat(), "count": 0}
    if rec["count"] >= TRIAL_DAILY_CAP:
        return False
    rec["count"] += 1
    os.makedirs(BASE, exist_ok=True)
    with open(TRIAL_PATH, "w") as f:
        json.dump(rec, f)
    return True

def make_trial(proto):
    if not trial_allowed():
        raise RuntimeError("Kuota trial hari ini sudah habis, coba lagi besok ya.")
    user = "trial-" + secrets.token_hex(3)
    return create_account(proto, user, 1)

# ---------------- auth & sesi ----------------

def panel_password():
    if os.path.exists(PASS_PATH):
        return open(PASS_PATH).read().strip().split(":", 1)[-1].strip()
    pw = rand_pass(14)
    with open(PASS_PATH, "w") as f:
        f.write("user: fst\npass: " + pw + "\n")
    os.chmod(PASS_PATH, 0o600)
    return pw

PANEL_USER = "fst"
PANEL_PASS = panel_password()
sessions = {}  # token -> {"exp": ts, "csrf": str}
login_fails = {}  # ip -> [ts,...]

def new_session():
    tok = secrets.token_urlsafe(32)
    sessions[tok] = {"exp": time.time() + 12 * 3600, "csrf": secrets.token_urlsafe(24)}
    return tok

def get_session(handler):
    cookie = handler.headers.get("Cookie", "")
    m = re.search(r"sess=([A-Za-z0-9_-]+)", cookie)
    if not m:
        return None, None
    tok = m.group(1)
    s = sessions.get(tok)
    if not s or s["exp"] < time.time():
        sessions.pop(tok, None)
        return None, None
    return tok, s

# ---------------- HTTP handler ----------------

class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def send_body(self, code, body, ctype="text/html; charset=utf-8", extra=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def send_json(self, code, obj):
        self.send_body(code, json.dumps(obj), "application/json")

    def read_json(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(n) if n else b"{}"
        try:
            return json.loads(raw.decode() or "{}")
        except Exception:
            return {}

    def do_GET(self):
        p = urlparse(self.path).path
        if p == "/health":
            return self.send_body(200, "ok", "text/plain")
        if p == "/login":
            _, s = get_session(self)
            if s:
                return self.redirect("/dashboard")
            return self.send_body(200, login_page())
        if p == "/logout":
            tok, _ = get_session(self)
            if tok:
                sessions.pop(tok, None)
            return self.redirect("/login", {"Set-Cookie": "sess=; Path=/; Max-Age=0"})
        if p == "/trial":
            return self.send_body(200, trial_page())
        if p in ("/", "/dashboard"):
            _, s = get_session(self)
            if not s:
                return self.redirect("/login")
            return self.send_body(200, dashboard_page(s["csrf"]))
        if p.startswith("/api/list/"):
            _, s = get_session(self)
            if not s:
                return self.send_json(401, {"ok": False, "error": "belum login"})
            proto = p.rsplit("/", 1)[-1]
            if proto not in PROTOS:
                return self.send_json(400, {"ok": False, "error": "protokol tidak dikenal"})
            try:
                return self.send_json(200, {"ok": True, "accounts": list_accounts(proto)})
            except Exception as e:
                return self.send_json(500, {"ok": False, "error": str(e)})
        return self.send_body(404, "not found", "text/plain")

    def redirect(self, loc, extra=None):
        h = {"Location": loc}
        if extra:
            h.update(extra)
        self.send_body(303, "", extra=h)

    def do_POST(self):
        p = urlparse(self.path).path
        if p == "/login":
            return self.handle_login()
        if p == "/api/public-trial":
            body = self.read_json()
            proto = body.get("proto", "")
            if proto not in PROTOS:
                return self.send_json(400, {"ok": False, "error": "protokol tidak dikenal"})
            try:
                res = make_trial(proto)
                if res.get("kind") == "ssh":
                    res["details"] = ssh_details(res["user"], res["password"], res["exp"])
                return self.send_json(200, {"ok": True, "result": res})
            except Exception as e:
                return self.send_json(400, {"ok": False, "error": str(e)})
        # semua API di bawah ini wajib login + csrf
        _, s = get_session(self)
        if not s:
            return self.send_json(401, {"ok": False, "error": "belum login"})
        body = self.read_json()
        if body.get("csrf") != s["csrf"] and self.headers.get("X-CSRF") != s["csrf"]:
            return self.send_json(403, {"ok": False, "error": "csrf tidak valid"})
        try:
            if p == "/api/create":
                res = create_account(body.get("proto", ""), (body.get("user") or "").strip(),
                                     body.get("days", 30), body.get("password") or None)
                if res.get("kind") == "ssh":
                    res["details"] = ssh_details(res["user"], res["password"], res["exp"])
                return self.send_json(200, {"ok": True, "result": res})
            if p == "/api/trial":
                proto = body.get("proto", "")
                if proto not in PROTOS:
                    return self.send_json(400, {"ok": False, "error": "protokol tidak dikenal"})
                user = "trial-" + secrets.token_hex(3)
                res = create_account(proto, user, int(body.get("days", 1)))
                if res.get("kind") == "ssh":
                    res["details"] = ssh_details(res["user"], res["password"], res["exp"])
                return self.send_json(200, {"ok": True, "result": res})
            if p == "/api/renew":
                newexp = renew_account(body.get("proto", ""), (body.get("user") or "").strip(),
                                       body.get("days", 30))
                return self.send_json(200, {"ok": True, "exp": newexp})
            if p == "/api/delete":
                delete_account(body.get("proto", ""), (body.get("user") or "").strip())
                return self.send_json(200, {"ok": True})
            return self.send_json(404, {"ok": False, "error": "route tidak ada"})
        except Exception as e:
            return self.send_json(400, {"ok": False, "error": str(e)})

    def handle_login(self):
        ip = self.client_address[0]
        now = time.time()
        fails = [t for t in login_fails.get(ip, []) if now - t < 600]
        if len(fails) >= 8:
            return self.send_body(429, login_page("Terlalu banyak percobaan. Tunggu beberapa menit."))
        n = int(self.headers.get("Content-Length", 0) or 0)
        form = parse_qs(self.rfile.read(n).decode() if n else "")
        user = (form.get("user", [""])[0]).strip()
        pw = form.get("pass", [""])[0]
        time.sleep(1)
        if hmac.compare_digest(user, PANEL_USER) and hmac.compare_digest(pw, PANEL_PASS):
            login_fails.pop(ip, None)
            tok = new_session()
            return self.redirect("/dashboard", {"Set-Cookie": f"sess={tok}; Path=/; HttpOnly; Max-Age=43200"})
        fails.append(now)
        login_fails[ip] = fails
        return self.send_body(401, login_page("Username atau password salah."))

# ---------------- halaman ----------------

CSS = """
*{box-sizing:border-box;margin:0;padding:0}
body{background:#0b1020;color:#e8e4da;font-family:system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;min-height:100vh;touch-action:manipulation}
a{color:#d8b988}
.wrap{max-width:560px;margin:0 auto;padding:22px 16px 48px}
.card{background:#121a30;border:1px solid #26355e;border-radius:10px;padding:20px;margin-bottom:14px}
h1{font-size:20px;color:#f0d9ae;letter-spacing:.4px}
h2{font-size:16px;color:#f0d9ae;margin-bottom:10px}
.sub{color:#9aa7c7;font-size:13px;margin-top:4px}
label{display:block;font-size:13px;color:#b9c4de;margin:10px 0 5px}
input,select{width:100%;background:#0b1020;border:1px solid #33477c;border-radius:7px;color:#e8e4da;padding:11px 12px;font-size:15px}
input:focus,select:focus{outline:none;border-color:#d8b988}
button{background:#d8b988;color:#171106;border:0;border-radius:7px;padding:11px 16px;font-size:15px;font-weight:700;cursor:pointer;width:100%}
button.ghost{background:transparent;color:#d8b988;border:1px solid #d8b988}
button.danger{background:#b8433a;color:#fff}
button:disabled{opacity:.55}
.err{background:#3a1620;border:1px solid #b8433a;color:#ffb4ab;border-radius:7px;padding:10px 12px;font-size:14px;margin-bottom:12px}
.logo{display:block;width:64px;height:64px;border-radius:14px;margin:0 auto 10px}
.center{text-align:center}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin:6px 0 4px}
.chip{border:1px solid #33477c;background:#0b1020;color:#b9c4de;border-radius:999px;padding:8px 14px;font-size:14px;cursor:pointer;width:auto;font-weight:600}
.chip.on{background:#d8b988;color:#171106;border-color:#d8b988}
.tabs{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px}
.tab{flex:1;min-width:100px;text-align:center;border:1px solid #33477c;border-radius:8px;padding:10px 6px;cursor:pointer;color:#b9c4de;font-weight:600;font-size:14px;background:#121a30}
.tab.on{border-color:#d8b988;color:#f0d9ae}
table{width:100%;border-collapse:collapse;font-size:13px}
td,th{border-bottom:1px solid #26355e;padding:8px 6px;text-align:left;word-break:break-all}
th{color:#9aa7c7;font-weight:600}
.mini{width:auto;padding:5px 10px;font-size:12px;border-radius:6px}
.modal{position:fixed;inset:0;background:rgba(2,4,10,.72);display:none;align-items:flex-start;justify-content:center;padding:22px 12px;z-index:50;overflow:auto}
.modal.open{display:flex}
.modal .box{background:#121a30;border:1px solid #d8b988;border-radius:10px;max-width:560px;width:100%;padding:20px}
pre{background:#0b1020;border:1px solid #26355e;border-radius:7px;padding:10px;font-size:12px;white-space:pre-wrap;word-break:break-all;max-height:300px;overflow:auto}
.kv{font-size:14px;line-height:1.65}
.kv b{color:#f0d9ae}
.topbar{display:flex;justify-content:space-between;align-items:center;margin-bottom:14px}
.topbar a{font-size:13px}
"""

def head(title):
    return (f"<!DOCTYPE html><html lang='id'><head><meta charset='utf-8'>"
            f"<meta name='viewport' content='width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no'>"
            f"<title>{title}</title><link rel='icon' href='{LOGO}'><style>{CSS}</style></head><body>")

def login_page(err=""):
    e = f"<div class='err'>{err}</div>" if err else ""
    return (head("Login Panel — FStore") + f"""
<div class='wrap'><div class='card'>
<img class='logo' src='{LOGO}' alt='FStore'>
<h1 class='center'>FStore Panel</h1>
<p class='sub center'>ipv6.fstore.us.ci — kelola akun SSH &amp; Xray</p>
{e}
<form method='post' action='/login'>
<label>Username</label><input name='user' autocomplete='username' required>
<label>Password</label><input name='pass' type='password' autocomplete='current-password' required>
<div style='height:14px'></div><button type='submit'>Masuk</button>
</form>
<p class='center' style='margin-top:16px'><a href='/trial'>Buat Akun Trial Gratis</a></p>
</div></div></body></html>""")

def dashboard_page(csrf):
    return (head("Dashboard — FStore Panel") + f"""
<div class='wrap'>
<div class='topbar'><h1>FStore Panel</h1><a href='/logout'>Logout</a></div>
<div class='tabs' id='proto-tabs'></div>
<div class='tabs' id='action-tabs'></div>
<div class='card' id='panel'></div>
</div>
<div class='modal' id='modal'><div class='box'>
<h2 id='modal-title'>Hasil</h2>
<div id='modal-body' class='kv'></div>
<div style='height:14px'></div>
<button class='ghost' onclick='closeModal()'>Tutup</button>
</div></div>
<script>
const CSRF = "{csrf}";
const PROTOS = [["ssh","SSH"],["vmess","VMess"],["vless","VLess"],["trojan","Trojan"],["shadowsocks","Shadowsocks"]];
const ACTIONS = [["create","Buat Akun"],["list","Daftar"],["renew","Perpanjang"],["delete","Hapus"],["trial","Akun Trial"]];
let curProto = "ssh", curAction = "create";
const $ = id => document.getElementById(id);
function esc(s){{return String(s??"").replace(/[&<>"]/g, c=>({{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}}[c]))}}
function renderTabs(){{
  $("proto-tabs").innerHTML = PROTOS.map(p=>`<div class='tab ${{p[0]===curProto?"on":""}}' onclick='setProto("${{p[0]}}")'>${{p[1]}}</div>`).join("");
  $("action-tabs").innerHTML = ACTIONS.map(a=>`<div class='tab ${{a[0]===curAction?"on":""}}' onclick='setAction("${{a[0]}}")'>${{a[1]}}</div>`).join("");
}}
function setProto(p){{curProto=p;renderTabs();renderPanel();}}
function setAction(a){{curAction=a;renderTabs();renderPanel();}}
function openModal(t, html){{$("modal-title").textContent=t;$("modal-body").innerHTML=html;$("modal").classList.add("open");}}
function closeModal(){{$("modal").classList.remove("open");}}
async function api(path, body){{
  const r = await fetch(path, {{method:"POST", headers:{{"Content-Type":"application/json","X-CSRF":CSRF}}, body: JSON.stringify(body||{{}})}});
  return r.json();
}}
function resultHTML(r){{
  if(r.kind==="ssh"){{
    const d=r.details||{{}};
    return `<p><b>Username:</b> ${{esc(r.user)}}<br><b>Password:</b> ${{esc(r.password)}}<br><b>Host:</b> ${{esc(d.host)}}<br><b>Port:</b> 443 / 80<br><b>Kadaluarsa:</b> ${{esc(r.exp)}}</p><p style='margin-top:8px'><a href='${{esc(r.link)}}' target='_blank'>Download Detail (.txt)</a></p><label>Payload WS</label><pre>${{esc(d.payload_ws||"")}}</pre>`;
  }}
  const lk=r.links||{{}};
  let h=`<p><b>Username:</b> ${{esc(r.user)}}<br><b>UUID/Pass:</b> ${{esc(r.secret)}}<br><b>Kadaluarsa:</b> ${{esc(r.exp)}}</p>`;
  if(lk.ws) h+=`<label>Link WS</label><pre>${{esc(lk.ws)}}</pre>`;
  if(lk.grpc) h+=`<label>Link gRPC</label><pre>${{esc(lk.grpc)}}</pre>`;
  h+=`<p style='margin-top:8px'><a href='${{esc(r.link)}}' target='_blank'>Download Detail (.txt)</a></p>`;
  return h;
}}
function renderPanel(){{
  const P=$("panel");
  if(curAction==="create"){{
    P.innerHTML=`<h2>Buat Akun ${{curProto.toUpperCase()}}</h2>
    <label>Username</label><input id='f-user' placeholder='nama akun'>
    <label>Masa aktif (hari)</label><input id='f-days' type='number' value='30' min='1'>
    ${{curProto==="ssh"||curProto==="trojan"||curProto==="shadowsocks"?`<label>Password (kosongkan = acak)</label><input id='f-pass' placeholder='opsional'>`:""}}
    <div style='height:14px'></div><button onclick='doCreate(this)'>Buat Akun</button>`;
  }} else if(curAction==="list"){{
    P.innerHTML=`<h2>Daftar Akun ${{curProto.toUpperCase()}}</h2><div id='list-box'>Memuat...</div>`;
    loadList();
  }} else if(curAction==="renew"){{
    P.innerHTML=`<h2>Perpanjang ${{curProto.toUpperCase()}}</h2>
    <label>Username</label><input id='f-user' placeholder='nama akun'><div id='pick'></div>
    <label>Tambah (hari)</label><input id='f-days' type='number' value='30' min='1'>
    <div style='height:14px'></div><button onclick='doRenew(this)'>Perpanjang</button>`;
    loadPick("f-user");
  }} else if(curAction==="delete"){{
    P.innerHTML=`<h2>Hapus Akun ${{curProto.toUpperCase()}}</h2>
    <label>Username</label><input id='f-user' placeholder='nama akun'><div id='pick'></div>
    <div style='height:14px'></div><button class='danger' onclick='doDelete(this)'>Hapus Akun</button>`;
    loadPick("f-user");
  }} else if(curAction==="trial"){{
    P.innerHTML=`<h2>Akun Trial ${{curProto.toUpperCase()}}</h2>
    <label>Masa aktif (hari)</label><input id='f-days' type='number' value='1' min='1'>
    <div style='height:14px'></div><button onclick='doTrial(this)'>Buat Trial</button>`;
  }}
}}
async function loadList(){{
  const r = await fetch("/api/list/"+curProto).then(x=>x.json());
  const b = $("list-box"); if(!b) return;
  if(!r.ok){{b.innerHTML = "<p>"+esc(r.error||"gagal")+"</p>"; return;}}
  if(!r.accounts.length){{b.innerHTML="<p class='sub'>Belum ada akun.</p>";return;}}
  b.innerHTML = "<table><tr><th>User</th><th>Kadaluarsa</th><th>Sisa</th></tr>" +
    r.accounts.map(a=>`<tr><td>${{esc(a.user)}}</td><td>${{esc(a.exp)}}</td><td>${{esc(a.days_left)}} hari</td></tr>`).join("") + "</table>";
}}
async function loadPick(inputId){{
  const r = await fetch("/api/list/"+curProto).then(x=>x.json());
  const b = $("pick"); if(!b||!r.ok) return;
  b.innerHTML = `<div class='chips'>` + r.accounts.map(a=>`<button type='button' class='chip' onclick='document.getElementById("${{inputId}}").value="${{esc(a.user)}}"'>${{esc(a.user)}}</button>`).join("") + `</div>`;
}}
async function doCreate(btn){{
  btn.disabled=true;
  const body={{proto:curProto, user:$("f-user").value.trim(), days:+$("f-days").value||30}};
  const pf=$("f-pass"); if(pf&&pf.value) body.password=pf.value;
  const r=await api("/api/create", body); btn.disabled=false;
  if(r.ok) openModal("Akun Dibuat", resultHTML(r.result)); else openModal("Gagal", "<p>"+esc(r.error)+"</p>");
}}
async function doRenew(btn){{
  btn.disabled=true;
  const r=await api("/api/renew", {{proto:curProto, user:$("f-user").value.trim(), days:+$("f-days").value||30}}); btn.disabled=false;
  if(r.ok) openModal("Diperpanjang", `<p>Kadaluarsa baru: <b>${{esc(r.exp)}}</b></p>`); else openModal("Gagal", "<p>"+esc(r.error)+"</p>");
}}
async function doDelete(btn){{
  const u=$("f-user").value.trim(); if(!u) return;
  if(!confirm("Hapus akun "+u+"?")) return;
  btn.disabled=true;
  const r=await api("/api/delete", {{proto:curProto, user:u}}); btn.disabled=false;
  if(r.ok) openModal("Terhapus", `<p>Akun <b>${{esc(u)}}</b> sudah dihapus.</p>`); else openModal("Gagal", "<p>"+esc(r.error)+"</p>");
}}
async function doTrial(btn){{
  btn.disabled=true;
  const r=await api("/api/trial", {{proto:curProto, days:+$("f-days").value||1}}); btn.disabled=false;
  if(r.ok) openModal("Trial Dibuat", resultHTML(r.result)); else openModal("Gagal", "<p>"+esc(r.error)+"</p>");
}}
renderTabs(); renderPanel();
</script></body></html>""")

def trial_page():
    chips = "".join(f"<button type='button' class='chip' data-p='{p}'>{p.upper()}</button>" for p in PROTOS)
    return (head("Akun Trial Gratis — FStore") + f"""
<div class='wrap'><div class='card'>
<img class='logo' src='{LOGO}' alt='FStore'>
<h1 class='center'>Akun Trial Gratis</h1>
<p class='sub center'>Trial 1 hari untuk semua layanan. Pilih layanan lalu buat akun.</p>
<label>Pilih layanan</label>
<div class='chips' id='chips'>{chips}</div>
<div style='height:10px'></div>
<button id='btn' disabled>Buat Akun Trial</button>
<p class='center' style='margin-top:14px'><a href='/login'>Login Panel</a></p>
</div></div>
<div class='modal' id='modal'><div class='box'>
<h2>Akun Trial Kamu</h2><div id='modal-body' class='kv'></div>
<div style='height:14px'></div><button class='ghost' onclick='document.getElementById("modal").classList.remove("open")'>Tutup</button>
</div></div>
<script>
let proto="";
const $=id=>document.getElementById(id);
function esc(s){{return String(s??"").replace(/[&<>"]/g, c=>({{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}}[c]))}}
document.querySelectorAll(".chip").forEach(ch=>ch.onclick=()=>{{
  document.querySelectorAll(".chip").forEach(x=>x.classList.remove("on"));
  ch.classList.add("on"); proto=ch.dataset.p; $("btn").disabled=false;
}});
$("btn").onclick=async()=>{{
  $("btn").disabled=true; $("btn").textContent="Membuat...";
  try{{
    const r=await fetch("/api/public-trial",{{method:"POST",headers:{{"Content-Type":"application/json"}},body:JSON.stringify({{proto}})}}).then(x=>x.json());
    if(!r.ok) throw new Error(r.error||"gagal");
    const a=r.result; let h="";
    if(a.kind==="ssh"){{
      const d=a.details||{{}};
      h=`<p><b>Username:</b> ${{esc(a.user)}}<br><b>Password:</b> ${{esc(a.password)}}<br><b>Host:</b> ${{esc(d.host)}}<br><b>Port:</b> 443 / 80<br><b>Kadaluarsa:</b> ${{esc(a.exp)}}</p><label>Payload WS</label><pre>${{esc(d.payload_ws||"")}}</pre>`;
    }} else {{
      const lk=a.links||{{}};
      h=`<p><b>Username:</b> ${{esc(a.user)}}<br><b>UUID/Pass:</b> ${{esc(a.secret)}}<br><b>Kadaluarsa:</b> ${{esc(a.exp)}}</p>`;
      if(lk.ws) h+=`<label>Link WS</label><pre>${{esc(lk.ws)}}</pre>`;
      if(lk.grpc) h+=`<label>Link gRPC</label><pre>${{esc(lk.grpc)}}</pre>`;
    }}
    h+=`<p style='margin-top:8px'><a href='${{esc(a.link)}}' target='_blank'>Download Detail (.txt)</a></p>`;
    $("modal-body").innerHTML=h; $("modal").classList.add("open");
  }}catch(e){{ alert(e.message); }}
  $("btn").disabled=false; $("btn").textContent="Buat Akun Trial";
}};
</script></body></html>""")

# ---------------- main ----------------

if __name__ == "__main__":
    os.makedirs(BASE, exist_ok=True)
    db_load()
    srv = ThreadingHTTPServer(("127.0.0.1", PANEL_PORT), H)
    print(f"panel jalan di 127.0.0.1:{PANEL_PORT}", flush=True)
    srv.serve_forever()

#!/usr/bin/env python3
import socket, sys, threading, base64, hashlib
LISTEN_PORT = int(sys.argv[1]); TARGET_PORT = int(sys.argv[2])
GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
def pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d: break
            b.sendall(d)
    except OSError: pass
    finally:
        try: b.shutdown(socket.SHUT_WR)
        except OSError: pass
def handle(client):
    try:
        client.settimeout(15)
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = client.recv(4096)
            if not chunk: client.close(); return
            buf += chunk
        head, _, rest = buf.partition(b"\r\n\r\n")
        key = ""
        for line in head.decode("latin1").split("\r\n")[1:]:
            if line.lower().startswith("sec-websocket-key:"):
                key = line.split(":", 1)[1].strip()
        # toleran seperti ws.py: handshake tanpa Sec-WebSocket-Key tetap dilayani 101
        accept = base64.b64encode(hashlib.sha1((key + GUID).encode()).digest()).decode()
        client.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n").encode())
        upstream = socket.create_connection(("127.0.0.1", TARGET_PORT), timeout=10)
        if rest: upstream.sendall(rest)
        client.settimeout(None)
        t = threading.Thread(target=pipe, args=(client, upstream), daemon=True); t.start()
        pipe(upstream, client)
    except OSError:
        pass
    finally:
        try: client.close()
        except OSError: pass
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", LISTEN_PORT)); srv.listen(128)
print(f"sshws {LISTEN_PORT} -> {TARGET_PORT}", flush=True)
while True:
    c, _ = srv.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()

#!/usr/bin/env python3
"""UDP gateway protokol badvpn-udpgw (relay UDP untuk klien SSH tunnel).
Frame klien: flags(1B) [0x01=alamat IPv6 16B, else IPv4 4B] [0x02=ada alamat lokal]
             + alamat remote + port(2B BE) [+ alamat lokal + port] + payload
Frame balasan: flags + alamat remote + port + payload
"""
import selectors, socket, struct, sys, time

PORTS = [7100, 7200, 7300]
IDLE = 180

sel = selectors.DefaultSelector()
listeners = []
flows = {}  # (client_addr, remote_addr, remote_port) -> {"sock": s, "last": ts}
by_sock = {}  # upstream sock -> flow key

for p in PORTS:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", p))
    s.setblocking(False)
    listeners.append(s)
    sel.register(s, selectors.EVENT_READ, ("listen", None))
print("udpgw jalan di", PORTS, flush=True)

def parse_frame(data):
    if len(data) < 1:
        return None
    flags = data[0]
    off = 1
    alen = 16 if flags & 0x01 else 4
    if len(data) < off + alen + 2:
        return None
    raw = data[off:off + alen]; off += alen
    fam = socket.AF_INET6 if flags & 0x01 else socket.AF_INET
    addr = socket.inet_ntop(fam, raw)
    port = struct.unpack(">H", data[off:off + 2])[0]; off += 2
    if flags & 0x02:  # alamat lokal ikut dikirim: lewati
        if len(data) < off + alen + 2:
            return None
        off += alen + 2
    return (fam, addr, port, data[off:])

def make_frame(fam, addr, port, payload):
    flags = 0x01 if fam == socket.AF_INET6 else 0x00
    return bytes([flags]) + socket.inet_pton(fam, addr) + struct.pack(">H", port) + payload

while True:
    events = sel.select(timeout=5)
    now = time.time()
    for key, _ in events:
        sock = key.fileobj
        kind, _ = key.data
        if kind == "listen":
            try:
                data, client = sock.recvfrom(65536)
            except OSError:
                continue
            parsed = parse_frame(data)
            if not parsed:
                continue
            fam, raddr, rport, payload = parsed
            fkey = (client, raddr, rport, sock.getsockname()[1])
            fl = flows.get(fkey)
            if fl is None:
                try:
                    up = socket.socket(fam, socket.SOCK_DGRAM)
                    up.setblocking(False)
                    up.connect((raddr, rport))
                except OSError:
                    continue
                fl = {"sock": up, "last": now, "client": client, "remote": (fam, raddr, rport), "listen": sock}
                flows[fkey] = fl
                by_sock[up] = fkey
                sel.register(up, selectors.EVENT_READ, ("up", None))
            fl["last"] = now
            try:
                fl["sock"].send(payload)
            except OSError:
                pass
        else:  # upstream membalas
            fkey = by_sock.get(sock)
            if fkey is None:
                continue
            fl = flows.get(fkey)
            if fl is None:
                continue
            try:
                data = sock.recv(65536)
            except OSError:
                continue
            fl["last"] = now
            fam, raddr, rport = fl["remote"]
            try:
                fl["listen"].sendto(make_frame(fam, raddr, rport, data), fl["client"])
            except OSError:
                pass
    # bersihkan flow nganggur
    if int(now) % 5 == 0:
        dead = [k for k, v in flows.items() if now - v["last"] > IDLE]
        for k in dead:
            fl = flows.pop(k)
            by_sock.pop(fl["sock"], None)
            try:
                sel.unregister(fl["sock"]); fl["sock"].close()
            except Exception:
                pass

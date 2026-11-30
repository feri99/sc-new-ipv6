# sc-new — Port IPv6-only

Porting dari [feri99/sc-new](https://github.com/feri99/sc-new) untuk
VPS/container **IPv6-only** (tanpa IPv4 sama sekali). Berdasarkan build yang
sudah terbukti jalan di container Debian 13 (1 CPU, 512 MB RAM, ~5 GB disk)
dan diverifikasi end-to-end dari luar lewat Cloudflare.

## Layanan

- **HAProxy** di port 80/443 (TLS Let's Encrypt, auto-renew) → **Nginx** → **Xray**
- **Xray** satu instance, 4 protokol × 2 transport:
  VLESS / VMess / Trojan / Shadowsocks, masing-masing WebSocket + gRPC
- **SSH WebSocket**: path `/` dan `/ssh` → OpenSSH, `/dropbear` → Dropbear
- **Panel web** untuk kelola akun (buat/daftar/perpanjang/hapus/trial)
  SSH + keempat protokol Xray, lengkap dengan link dan file detail `.txt`
- **Trial publik** 1 hari semua layanan (batas global 500/hari, tanpa batas per-IP)
- **UDPGW** (protokol badvpn-udpgw) di 7100/7200/7300 untuk UDP call lewat tunnel SSH
- Reaper otomatis: akun kadaluarsa dihapus tiap hari pukul 00:05
- Yang menghadap publik hanya port **22/80/443**; semua backend di loopback

## Syarat

- Server IPv6-only dengan systemd (teruji di Debian 13 LXC, RAM 512 MB)
- Domain sudah dipasang di **Cloudflare** (oranye/proxied) dengan record
  AAAA menunjuk IPv6 server — sertifikat diterbitkan lewat proxy Cloudflare,
  dan klien IPv4 menjangkau server lewat edge Cloudflare

## Install

```bash
git clone <repo-ini> sc-new-ipv6
cd sc-new-ipv6
chmod +x install.sh
./install.sh domain.kamu.com
```

Setelah selesai, panel ada di `https://domain.kamu.com/` — user `fst`,
password dibuat otomatis dan tersimpan di `/root/panel-password.txt`
di server.

## Penyesuaian IPv6-only (beda dari sc-new asli)

1. **DNS dibetulkan paling awal** — resolver bawaan sebagian provider LXC
   mati; diganti resolver IPv6 publik + service boot yang menjaganya.
2. **Binary Xray dibundel di repo** (`bin/xray.zip`) — github.com dan
   api.github.com sama-sama tidak punya record AAAA sehingga mustahil
   diunduh dari server IPv6-only. File repo yang hilang diambil lewat
   CDN jsDelivr (punya AAAA). Clone git lewat HTTPS github.com juga
   tidak bisa dari server IPv6-only; unduh repo dari mesin lain dulu.
3. **Outbound Xray dipaksa IPv6** (`domainStrategy: UseIPv6`, DNS internal
   ke resolver IPv6).
4. **Proxy SSH WS toleran** — handshake WebSocket dengan atau tanpa
   `Sec-WebSocket-Key` sama-sama dijawab 101 (payload gaya HTTP Custom).
5. **UDPGW relay Python** — badvpn tidak tersedia di repo Debian baru.
6. **Nginx gRPC (1013) punya catch-all ke panel** — HAProxy mode tcp tidak
   bisa membaca path HTTP/2, jadi request browser yang datang sebagai h2
   tetap sampai ke panel, bukan halaman default Nginx.

## Tidak ikut dari sc-new asli

- **OpenVPN** — jalurnya UDP/IPv4, tidak bisa lewat Cloudflare.
- **Limit IP & limit kuota** — basis iptables IPv4; di balik Cloudflare
  memang setengah rusak.
- **udp-custom**.

## Struktur

- `install.sh` — installer utama (baca `fodder/` dan `panel/` secara relatif)
- `fodder/` — config & script layanan persis seperti build live
  (haproxy.cfg, nginx, sshws-proxy.py, udpgw.py, panel-exp.py)
- `panel/panel6.py` — panel web (Python stdlib, tanpa dependensi)
- `docs/PORT-PLAN.md` — peta porting lengkap dan alasan tiap keputusan

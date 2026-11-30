# Port plan: sc-new → IPv6-only

Disusun 2026-11-30 dari build live di ipv6.fstore.us.ci (container Debian 13,
512 MB RAM) dan dari isi repo sc-new lokal (`~/workspace/scnew_build/sc-new`,
juga `~/workspace/sc-new.zip`).

## Arsitektur live yang sudah terbukti (jangan diubah)

- HAProxy di :80/:443 (Let's Encrypt, auto-renew) → Nginx → Xray 26.11.9
- Nginx 1010: path WS `/vless /vmess /trojan-ws /ss-ws` → Xray;
  `/ssh` + `/` → SSH WS raw-pipe proxy :10080 → OpenSSH :22;
  `/dropbear` → :10081 → Dropbear :109
- Nginx 1013: gRPC → Xray 10005–10008, plus catch-all `/` → panel dan
  `.txt` → www (HAProxy tcp-mode tidak bisa path-route HTTP/2)
- Nginx 10020: file detail akun `.txt`
- Xray single instance, 8 inbound di 127.0.0.1 (WS 10001–10004 +
  gRPC 10005–10008), outbound `freedom` domainStrategy UseIPv6 +
  DNS internal ke resolver IPv6
  (2606:4700:4700::1111, 2001:4860:4860::8888, queryStrategy UseIPv6)
- Panel backend 127.0.0.1:10019, akun di `/etc/xray-panel/accounts.json`,
  reaper harian 00:05
- UDPGW: port 7300 (7100 dan 7200 juga nyala), isi di aplikasi
  `127.0.0.1:7300` — jalan lewat tunnel SSH; hanya ke tujuan IPv6
- Hanya port 22/80/443 yang publik; sisanya loopback. RAM idle ~175 MB.

## Ikut hampir utuh dari sc-new

HAProxy + Nginx routing 80/443, Xray 4 protokol (WS + gRPC), SSH WS +
Dropbear, panel akun + trial publik, reaper kadaluarsa, file detail `.txt`.
Model akunnya sama persis.

## Harus diubah demi IPv6-only (sudah terbukti di build live)

1. **DNS dulu, sebelum apa pun.** Resolver bawaan container mati
   (menunjuk DNS Tailscale host yang tidak ada) — ganti ke resolver
   IPv6 publik, plus oneshot saat boot yang menulis ulang resolv.conf
   (chattr +i tidak tersedia di LXC).
2. **Download binary tidak bisa dari GitHub langsung** — github.com DAN
   api.github.com sama-sama tidak punya AAAA (terverifikasi 2026-11-30:
   getent hanya mengembalikan alamat IPv4-mapped). Jalan keluarnya:
   binary Xray dibundel di repo (`bin/xray.zip`, 26.11.9) dan file repo
   diambil lewat CDN jsDelivr (cdn.jsdelivr.net punya AAAA) bila repo
   tidak di-clone lokal. raw.githubusercontent.com juga punya AAAA.
   Catatan: `git clone` lewat HTTPS github.com juga mustahil dari
   server IPv6-only — unduh repo dari mesin lain atau pakai jsDelivr.
3. **Outbound Xray dipaksa UseIPv6** + DNS internal IPv6 (di atas).
4. **SSH WS pakai proxy toleran** — handshake dengan atau tanpa
   `Sec-WebSocket-Key` sama-sama dijawab 101. Proxy ketat sempat
   bikin 400 Bad Request di build live (2026-11-30) dan sudah difix.
5. **UDPGW pakai relay Python**, bukan badvpn dari repo Debian baru
   (badvpn tidak ada di repo Debian baru).

## Gugur di versi IPv6

- OpenVPN — jalurnya UDP/IPv4, tidak bisa lewat Cloudflare.
- Limit IP & limit kuota — basisnya iptables IPv4, dan di balik
  Cloudflare memang setengah rusak.
- udp-custom.

## Pilihan panel (keputusan Melisa)

| | Panel ringkas (`panel/panel6.py`) | fst-api (Poland v19) |
|---|---|---|
| Status | Sudah ada di repo ini, live & terbukti di 512 MB | Ada di sc-new `fodder/fst-api.py`, belum di-port |
| Fitur | Inti sama: buat/daftar/perpanjang/hapus/trial, 5 protokol, file .txt | Sama persis + fitur kecil-kecil & tampilan midnight+champagne, gate popup pilih protokol, picker akun di Renew/Delete |
| Biaya port | Kecil — tinggal poles tampilan | Besar — nyambung ke banyak file layout script lama |
| Risiko | Rendah | Sedang — pelajaran v18: setelah refactor route, live-test create akun beneran, bukan cuma jsdom/stub |

Catatan fst-api: restart wipe session in-memory (semua logout);
scripted curl login gagal (mekanisme CSRF) — cek panel via browser.

## Installer (`install.sh`, belum ditulis)

Urutan: cek IPv6-only → perbaiki DNS → install HAProxy/Nginx/Xray/
Dropbear/OpenSSH → tulis config (template dari build live, bukan dari
server Poland — beda path/port) → SSH WS proxy toleran + UDPGW relay →
panel (sesuai pilihan) + reaper cron 00:05 → certbot/LE → verifikasi
dari luar lewat domain (VLESS WS, SSH WS banner, panel login, file .txt).

## Yang masih dibutuhkan dari Melisa

- Pilihan panel (ringkas / fst-api)
- Nama repo baru + username GitHub
- Setelah itu: uji install ulang di container bersih sebelum push.

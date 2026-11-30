# Catatan Porting — sc-new → sc-new-ipv6 (IPv6-only)

Repo ini adalah **port penuh** dari [feri99/sc-new](https://github.com/feri99/sc-new)
untuk server **IPv6-only** (tanpa IPv4 sama sekali, mis. container/VPS yang hanya
punya alamat IPv6 publik). **Semua layanan dipertahankan** — tidak ada fitur yang
dibuang: Xray (VMess/VLESS/Trojan/Shadowsocks, WS + gRPC), SSH + Dropbear + ws.py,
OpenVPN (TCP/UDP/SSL), BadVPN UDPGW, udp-custom, panel fst-api, menu & semua
perintah `project/`, limit IP/kuota, vnstat, fail2ban, HAProxy + Nginx.

Yang berubah hanya bagian yang memang tidak bisa jalan di jaringan IPv6-only:

## 1. Semua unduhan menunjuk repo ini sendiri
- Seluruh URL `raw.githubusercontent.com/feri99/sc-new/...` →
  `raw.githubusercontent.com/feri99/sc-new-ipv6/...`
  (setup.sh, upcloud.sh, menu.sh, package-gohide.sh, update.sh, project/*).
- `update.sh`: cek konektivitas `github.com` → `raw.githubusercontent.com`
  (github.com tidak punya record AAAA).

## 2. Xray dibundel di repo (`bin/xray.zip`)
- `github.com` **dan** `api.github.com` tidak punya AAAA → installer resmi XTLS
  dan unduhan release dari GitHub **mustahil** dari server IPv6-only.
- `install_xray_binary()` di setup.sh/upcloud.sh sekarang mengunduh
  `bin/xray.zip` (Xray-core 26.11.9 linux-64, lengkap dengan geoip/geosite)
  dari repo ini via **jsDelivr** (punya AAAA), cadangan
  raw.githubusercontent.com — dengan loop percobaan yang sama seperti aslinya.

## 3. DNS resolver diperbaiki di awal setup
- Resolver bawaan sebagian provider (terutama LXC) menunjuk DNS internal yang
  tidak terjangkau → apt & semua unduhan gagal total.
- setup.sh/upcloud.sh menulis `/etc/resolv.conf` ke resolver IPv6 publik
  (2606:4700:4700::1111, 2001:4860:4860::8888) sebelum proses jaringan apa pun;
  file lama disimpan sebagai `/etc/resolv.conf.bak-scnew6`.

## 4. Deteksi IP & interface sadar IPv6
- `vps_ip` / `ip`: diambil dari alamat global IPv6 interface lokal
  (fallback ipinfo.io seperti aslinya); cek domain membandingkan record AAAA.
- Interface default untuk vnstat & iptables diambil dari route IPv6 dulu.

## 5. vnstat terbundel (`fodder/vnstat-2.13.tar.gz`)
- Tarball vnstat 2.13 sekarang diambil dari repo ini sendiri, bukan humdi.net.

## 6. BadVPN dari repo sendiri
- `BadVPN-UDPWG/ins-badvpn` tidak lagi mengunduh dari repo FighterTunnel
  (GitHub tidak terjangkau); binary + service yang **sudah terbundel** di folder
  `BadVPN-UDPWG/` repo ini yang dipakai.

## 7. Xray: DNS + outbound IPv6
- Keempat template config (`VMess-VLESS-Trojan+Websocket+gRPC/*/config.json`)
  mendapat blok `dns` (server IPv6, `queryStrategy: UseIPv6`) dan outbound
  freedom `domainStrategy: UseIPv6`.

## 8. Nginx resolver IPv6
- `fodder/nginx/xray.conf`: `resolver 1.1.1.1;` →
  `resolver [2606:4700:4700::1111] valid=60s;` (5 tempat).

## 9. OpenVPN di atas IPv6
- Server (`fodder/openvpn/openvpn.zip`): `proto tcp` → `tcp6-server`,
  `proto udp` → `udp6`; ditambah pool tunnel IPv6
  (`server-ipv6 fddd:1194:1194::/64` untuk TCP, `fddd:2200:2200::/64` untuk UDP);
  DNS yang di-push ke klien diganti resolver IPv6; `redirect-gateway`
  ditambah flag `ipv6`.
- Client template di setup.sh/upcloud.sh: `proto tcp6-client` / `udp6`,
  `remote` memakai alamat IPv6 server.
- setup.sh menambahkan padanan **ip6tables** (redirect DNS + MASQUERADE pool
  IPv6) dan `net.ipv6.conf.all.forwarding=1`, disimpan ke `rules.v6`.
  Aturan iptables IPv4 aslinya tetap dipertahankan.

## 10. Pemeriksa login sadar IPv6
- Ekstraktor IP klien di `project/check*` (7 file) sekarang juga mengenali
  alamat IPv6 dari access.log Xray (bentuk `[2001:db8::1]:port` maupun polos),
  dan loopback `::1` dikecualikan sama seperti `127.0.0.1`.

## 11. Sertifikat: acme.sh standalone harus mendengar di IPv6
- `--issue ... --standalone` ditambah flag `--listen-v6` (setup.sh/upcloud.sh).
  Tanpa flag ini server standalone acme.sh (socat) hanya bind IPv4, sehingga
  validasi HTTP-01 Let's Encrypt tidak pernah sampai di server IPv6-only dan
  sertifikat gagal terbit (xray.crt kosong → nginx & HAProxy gagal start).
  *Ditemukan dari uji install pertama di server IPv6-only, 2026-11-30.*

## 12. HAProxy: bind publik harus `:::`
- `fodder/Haproxy/haproxy.cfg`: `bind *:80`, `bind *:443`, `bind *:8080`
  diganti `bind :::80`, `bind :::443`, `bind :::8080`. Di HAProxy, `*` berarti
  IPv4 saja (0.0.0.0) — di server IPv6-only HAProxy terlihat "jalan" tapi
  tidak ada trafik IPv6 yang bisa masuk (Cloudflare membalas 521).
  Bind `:::` bersifat dual-stack, jadi tetap aman di server yang punya IPv4.
  *Ditemukan dari uji install pertama di server IPv6-only, 2026-11-30.*

## 13. Bagian sertifikat di setup.sh diperkeras
- Setelah `--installcert`, setup.sh sekarang **memverifikasi** `xray.crt`
  benar-benar berisi sertifikat; kalau kosong, dicoba sekali lagi, dan kalau
  tetap gagal muncul peringatan keras (dulu kegagalan ini diam saja dan baru
  ketahuan saat nginx/HAProxy tidak bisa start). `yha.pem` hanya ditulis
  setelah sertifikat valid (dan private key tidak lagi ikut tercetak ke log
  instalasi).

## 14. Fitur Ganti Domain diperbaiki + menu Cert Ulang (project/features)
- `change_domain`: cek IP tidak lagi memakai `ipv4.icanhazip.com` (selalu
  kosong di server IPv6-only → fitur ini selalu gagal diam-diam). Sekarang IP
  server diambil dari alamat global IPv6 lokal, IP domain dari record AAAA,
  dan pesan error ketidakcocokan ditampilkan jelas. Penerbitan sertifikatnya
  memakai `--listen-v6` + verifikasi sebelum menimpa `yha.pem`, dan ada
  `reset-failed` sebelum restart (HAProxy bisa kena batas restart systemd).
- Menu baru **[15] Perbarui Sertifikat SSL (Cert Ulang)**: menerbitkan ulang
  sertifikat domain saat ini secara paksa (`--force` + `--listen-v6`),
  memasang ulang ke `/etc/xray/xray.crt` + `/etc/haproxy/yha.pem`, lalu
  me-restart nginx & HAProxy dan menampilkan masa berlaku sertifikat baru.

## 15. DNS Xray: queryStrategy UseIP
- Blok `dns` di keempat template: `queryStrategy` diganti `UseIPv6` → `UseIP`
  agar jawaban DNS berisi A **dan** AAAA. Ini diperlukan aturan routing
  berbasis IP (mis. membelokkan tujuan IPv4 ke jalur lain) — dengan UseIPv6
  record A tidak pernah didapat sehingga domain khusus-IPv4 tidak bisa
  dicocokkan. Perilaku keluar bawaan tidak berubah karena outbound freedom
  tetap `domainStrategy: UseIPv6` (koneksi langsung tetap mengutamakan IPv6).

## Yang sengaja TIDAK diubah
- `bbr.sh` (sysctl `net.ipv4.tcp_*` tetap berlaku untuk stack TCP kedua famili).
- `fodder/route.sh` (helper routing NIC provider UpCloud).
- Semua port, path, nama service, struktur menu, dan perilaku panel — sama
  persis dengan repo aslinya.

## Kebutuhan server
- IPv6 publik + domain yang record AAAA-nya menunjuk ke server
  (disarankan lewat Cloudflare agar klien IPv4 tetap bisa menjangkau
  layanan WS/gRPC/SSH-WS di port 80/443).
- OS: Debian 12/13 atau Ubuntu 22.04/24.04 (sama seperti aslinya).

# Tutorial STB B866V2FA Farhan — PRA-TRIAL v1.6 - audit ulang Gemini tiga file masih WAJIB, JANGAN klaim aman (dual boot eksperimen)

## Alat (tugas Farhan cuma ini)
- STB B866V2FA + adaptor, kabel LAN colok ke Ruijie, HDMI monitor/TV, keyboard USB
- Flashdisk 16GB kosong (isinya terhapus), laptop/PC buat burn, tusuk gigi reset
- HP buat foto layar boot/error

## Urutan, jangan ada yang ke-skip
1. Nyalakan STB, pastikan Android TV normal. Cek versi Android + root. Kerjakan SESUDAH B866F terbukti boot.
2. Burn image `b866v2fa-server-v16-debian-trixie-6.18.64.img.xz` ke flashdisk pakai Rufus (mode DD Image). Pilih disk yang BENAR.
3. Colok flashdisk port USB 1 + LAN + HDMI + keyboard.
4. Boot: tahan reset ±7 detik sambil colok adaptor, atau ADB `reboot update`.
5. Tunggu 60-120 detik (boot pertama bisa resize/reboot sendiri). Login `root` / `tvbox`, LANGSUNG ganti password sendiri, jangan kirim ke chat.
6. Salin script dari partisi boot ke /root, jalankan check/info/health. Ethernet wajib link 100Mbps Full.
7. Gagal boot / LAN mati: cabut USB = balik Android TV. Jangan utak-atik env sendiri, lapor Aji + foto layar.
8. Aji setting dari jauh: SSH+Tailscale (approve HP), AdGuard, bot monitor @stb_farhan_b866v2fa_bot.
9. Tes wajib: reboot, cabut listrik, suhu, uptime 12 jam lalu beberapa hari.

## Larangan keras
- DILARANG pakai `b866f-install.py` Didik di box ini (hook khusus B866F). Guard model sudah ditambah, tapi jangan coba-coba.
- eMMC jangan di-flash/wipe. CasaOS TIDAK wajib. Bot produksi tetap AWS.
- Boot fisik BELUM terverifikasi. Stable hanya sesudah trial + uptime lolos.

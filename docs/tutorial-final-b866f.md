# Tutorial STB B866F Farhan — FINAL PRA-TRIAL (dual boot)

## Alat (tugas Farhan cuma ini)
- STB B866F + adaptor, kabel LAN colok ke Ruijie, HDMI monitor/TV, keyboard USB
- Flashdisk 16GB kosong (isinya terhapus), laptop/PC buat burn + ADB
- HP buat foto layar boot/error

## Urutan, jangan ada yang ke-skip
1. Nyalakan STB, pastikan Android TV normal. Cek versi Android + root.
2. Burn image `b866f-server-final-armbian-didik.img.xz` ke flashdisk pakai Rufus (mode DD Image) / balenaEtcher. Pilih disk yang BENAR.
3. Aktifkan ADB over network di Android, kasih IP STB ke Aji.
4. Aji dari jauh: backup env U-Boot asli (disimpan), pasang hook boot USB sekali pakai `b866f-install.py` (sudah ada guard model B866F), verifikasi status.
5. Colok flashdisk + LAN + HDMI (HDMI harus sudah nyambung sebelum nyala), reboot dari Magisk / `adb reboot` / cabut-colok adaptor.
6. Boot pertama ±1 menit, rootfs membesar sendiri. Login SSH `root@<IP>` password awal `1234`, LANGSUNG ganti password sendiri, jangan kirim ke chat.
7. Salin script dari partisi boot ke /root: swadaya_server.py, swadaya_config.py, swadaya_extras.py, stb_farhan_bot.py. Jalankan check/info/health.
8. Aji setting dari jauh: IP tetap, SSH+Tailscale (Farhan approve di HP), AdGuard DNS manual 1 perangkat tes, bot monitor @stb_farhan_b866f_bot.
9. Tes wajib: reboot bersih, cabut listrik nyala lagi, LAN 100Mbps, suhu, uptime 12 jam lalu beberapa hari.

## Dual boot / rollback
- Flashdisk colok = boot Armbian. Cabut flashdisk + reboot = balik Android TV. eMMC tidak dihapus.
- Gagal boot 2x berturut-turut = watchdog otomatis balik Android.
- Permanen hapus hook: restore env backup (Aji yang atur).

## Larangan
- eMMC jangan di-flash/wipe. CasaOS TIDAK wajib (berat RAM 2GB), dashboard ringan saja.
- Jangan `do-release-upgrade`. Bot produksi tetap AWS sampai STB terbukti stabil.
- Boot fisik image final ini BELUM terverifikasi. Stable hanya sesudah trial + uptime lolos.

# Langkah Trial Home Server B866F v1.1 — Siapa Ngapain

Status: ditunda sampai Farhan bilang gas. Tanpa keluar duit. EBS Project/root di eMMC tidak disentuh.

## Wireless atau LAN?
**Wajib LAN untuk trial dan server benerannya.**
- Di Android EBS Wi-Fi memang jalan, tapi di Debian generic DTB S905Y4 chip Wi-Fi B866F belum tentu terdeteksi, driver/firmware-nya belum terbukti.
- Server ini bakal jadi AdGuard DNS rumah. Kalau Wi-Fi putus-putus/IP berubah, internet perangkat yang pakai DNS itu ikut mati.
- LAN B866F 100 Mbps sudah lebih dari cukup buat AdGuard + bot + Tailscale.
- Wi-Fi hanya boleh jadi eksperimen belakangan setelah LAN terbukti stabil, bukan jalur utama.

## Monitor laptop rusak
Bukan blocker. Farhan punya 2 monitor di rumah.
- Monitor eksternal 1: colok ke B866F via HDMI buat lihat boot pertama.
- Monitor eksternal 2: colok ke laptop IdeaPad/laptop pinjaman buat burn image + SSH.
- Setelah SSH/Tailscale jalan, STB headless dekat Ruijie, monitor bisa dicabut.

## Tugas Farhan, fisik saja
1. Siapkan B866F v1.1 + adaptor, kabel LAN ke sisa port Ruijie, HDMI ke monitor eksternal, keyboard USB.
2. Siapkan laptop yang bisa dipakai + monitor eksternal, flashdisk/microSD trial yang boleh dihapus total.
3. Nyalakan B866F ke EBS dulu, pastikan normal, foto label/model kalau diminta.
4. Burn image Debian ke USB mengikuti panduan Aji saat itu, jangan asal pilih disk.
5. Colok USB trial + LAN, boot sambil tahan reset atau jalur ADB root yang Aji pandu.
6. Foto layar boot/error, login console pertama, ganti password root sendiri. Jangan kirim password ke chat.
7. Approve login Tailscale di HP dan buat akun admin AdGuard sendiri.
8. Tes cabut listrik, reboot, dan biarkan nyala minimal 12 jam lalu beberapa hari.

## Tugas Aji, remote
1. Kasih link image Debian devmfc terbaru + verifikasi nama `box=` S905Y4 di `boot.config` saat trial.
2. Pandu cek EBS/root read-only dan burn USB langkah demi langkah.
3. Baca output `swadaya_server.py check` / script `--check-only`: ethernet, RAM, storage, suhu, uptime.
4. Setelah Tailscale + SSH jalan, install/atur AdGuard, bot tes, backup, dashboard dari jauh.
5. Nilai hasil tes stabilitas sebelum bahas CasaOS, bot produksi, atau eMMC.

## Urutan eksekusi nanti
1. Cek EBS/root read-only, catat IP LAN + identitas hardware.
2. Burn Debian Trixie devmfc ke USB/microSD trial, aktifkan generic S905Y4 di `boot.config`.
3. Boot USB dengan LAN tercolok. Gagal boot = cabut USB, balik EBS, tidak ada yang rusak.
4. Login, ganti password, jalankan check. Ethernet harus link 100 Mbps.
5. Install SSH + Tailscale, Farhan approve login.
6. Aji masuk via Tailscale SSH, install AdGuard, set DNS manual di satu perangkat tes dulu.
7. Bot salinan tes saja, token produksi tetap di AWS, jangan jalan dobel.
8. Tes reboot, cabut listrik, suhu, `dmesg`, uptime 12 jam lalu beberapa hari.
9. CasaOS/Docker terakhir kalau RAM dan stabilitas lolos. eMMC hanya kalau Farhan eksplisit setuju mengorbankan EBS.

# Source GitHub buat STB Farhan Lebih Berguna dari Android TV

Dicek Aji 16 Des 2026. Gemini diminta menilai hasil search, lalu Aji koreksi bagian yang melenceng dari rencana Farhan.

## Koreksi penting
Recode sebelumnya itu dari bahan kita sendiri, bukan source GitHub kemarin. File ini hasil tarik source GitHub beneran.

## Source yang ketemu
- `devmfc/debian-on-amlogic` — 1.076 stars, update 15 Des 2026. Debian Trixie kernel 6.18.64, T95 W2 S905Y4 dites, generic DTB Meson S4. **Jalur utama B866F v1.1, boot USB, EBS/eMMC aman.** B866F belum dites spesifik.
- `ophub/amlogic-s9xxx-armbian` — 10.455 stars, daftar tidak memuat S905Y4/B866. **Jangan dipaksakan.**
- `mirko-geno/b866v2-debian` — 1 star. Debian patch devmfc buat B866V2, Wi-Fi/Bluetooth MediaTek MT7661LSN jalan dari USB. **Eksperimen unit kedua saja.** Syarat: pastikan chip B866V2FA-V3 Farhan memang MT7661LSN, audit/checksum image, boot USB saja, jangan jalankan multiboot/eMMC, jangan percaya binary 1-star buat produksi.
- `eryzxsd/B866F-GTV-Project` — 1 star. Kustomisasi B866F V1.1 EBS Android 14 + Samba di Android. Menarik kalau B866F tetap Android TV, bukan jalur server Linux utama.
- `warpme/miniarch` — 240 stars, ArchLinux ARM TV box, repo sangat besar/kompleks. **Lewati.**
- Layanan: CasaOS, AdGuardHome, Tailscale, Syncthing, Jellyfin, qBittorrent, Uptime Kuma, Vaultwarden, Home Assistant, Pi-hole. Pilih yang ringan saja.

## Fungsi berguna, urutan realistis RAM 2GB LAN 100Mbps
1. Tailscale + SSH, fondasi remote Aji.
2. AdGuard Home, DNS blokir iklan rumah, set manual per perangkat.
3. Bot Telegram salinan tes, produksi tetap AWS sampai STB lolos beberapa hari.
4. Syncthing/Samba backup file + foto HP ke flashdisk 64GB.
5. Uptime Kuma, pantau internet/router/bot.
6. Download ringan yt-dlp/qBittorrent terjadwal, jangan gaspol 24 jam.
7. Jellyfin direct-play saja, tanpa transcoding.
8. CasaOS dashboard terakhir setelah dasar stabil.
Tunda: Nextcloud berat, Home Assistant full, Vaultwarden produksi, transcoding 4K, desktop Linux.

## Pembagian unit, koreksi atas saran Gemini
- B866F v1.1 tetap kandidat server utama: internal 32GB, root EBS, trial Debian USB tidak menyentuh EBS.
- B866V2FA-V3 jadi unit eksperimen kedua, terutama tes image Wi-Fi MT7661LSN dari USB saja.
- Gemini sempat menyarankan B866F jangan disentuh dan V2 jadi unit utama, itu tidak dipakai karena melenceng dari keputusan Farhan dan storage/root V2 belum terverifikasi.

## Fase tanpa keluar duit
0. Persiapan: alat-bahan, monitor eksternal, LAN Ruijie, USB trial boleh hapus.
1. Boot Debian devmfc di B866F via USB, cek ethernet/suhu/RAM/storage.
2. SSH + Tailscale, Farhan approve login, Aji remote.
3. AdGuard + bot tes + backup/Syncthing, tes reboot/cabut listrik/uptime.
4. CasaOS dan layanan tambahan hanya setelah stabil. eMMC/multiboot tetap dilarang sampai Farhan eksplisit setuju.

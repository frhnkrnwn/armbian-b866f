# Swadaya Config — pengganti armbian-config
Dibuat Gemini via API, direview/dites Aji. Menu: info, network, hostname, timezone, ssh, update, install docker/casaos/adguard/tailscale/samba/syncthing/jellyfin, services, kernel-check devmfc, backup, reboot.
Aman: dry-run default, eksekusi asli hanya root arm64 + --yes, eMMC tidak disentuh.
Jalan: python3 /boot/swadaya_config.py  (menu) atau subcommand, contoh info/self-test.

## v1.1.0 (16 Des 2026, audit Aji sebelum trial fisik)
Perbaikan dari v1.0 yang ikut image v0.2:
- Menu interaktif hostname/timezone/SSH sekarang eksekusi beneran (v1.0 diam-diam dry-run).
- Menu Network bisa set IP statis / kembali DHCP langsung dari menu.
- Set IP statis: validasi DNS + gateway wajib se-subnet, backup konfigurasi lama ke
  `10-eth0.network.bak-swadaya`, revert pakai `network --dhcp --yes`.
- kernel-check menembak repo yang benar (devmfc/debian-on-amlogic; v1.0 repo 404).
- Installer lapor GAGAL kalau perintah gagal (v1.0 selalu ngaku sukses), apt update
  dulu sebelum install, DEBIAN_FRONTEND=noninteractive.
- `--help` ada. Backup hanya mengarsip path yang ada dan lapor jujur.
- Guard arsitektur/root tidak lagi membunuh menu.

Contoh IP statis buat LAN Ruijie Farhan (cek dulu .50 bebas):
`python3 /boot/swadaya_config.py network --static 192.168.100.50/24 192.168.100.1 192.168.100.1 --yes`

## Swadaya Extras (Gemini+Aji)
motd, governor CPU, zram, expand-rootfs USB, fail2ban, unattended-upgrades, health, speedtest-lan, install-extra portainer/uptime-kuma/filebrowser/qbittorrent/yt-dlp/nginx/mariadb/nodejs, schedule-reboot, self-test. Dry-run default, --yes root arm64.

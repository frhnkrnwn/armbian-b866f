# Spesifikasi STB Farhan — ZTE B866F v1.1

Dicek dari listing B866F v1.1 EBS/unlock-root dan spek SoC S905Y4, 16 Des 2026. Ini spek model, bukan hasil cek fisik unit Farhan. Android persis unit Farhan, versi Bluetooth, dan chip Wi-Fi belum terverifikasi dari unitnya.

## Hardware
- SoC: Amlogic S905Y4, quad-core Cortex-A35, 12nm
- GPU: Mali-G31 MP2
- RAM: 2GB DDR4
- Internal: 32GB
- Video: 4K HDR, AV1, VP9, H.264, H.265/HEVC
- Wi-Fi: dual-band 2,4GHz + 5GHz
- Bluetooth: ada, versi persis belum terverifikasi
- LAN: RJ45 Fast Ethernet 100Mbps
- USB: 2x USB 2.0
- Slot microSD
- HDMI, AV/RCA, S/PDIF optical
- Remote voice, Chromecast/Google Assistant pada varian EBS/Google TV
- Widevine L1 pada listing EBS

## Software unit Farhan
- Sudah unlock + root
- Firmware EBS Project
- Sudah jadi Android TV dan bisa dipakai nonton
- Unit cadangan, TV utama Farhan unit lain

## Dibanding kebutuhan HG680P listing
- RAM sama: 2GB
- Storage B866F lebih besar: 32GB vs HG680P 8GB
- LAN sama: 100Mbps
- USB sama: 2x USB 2.0
- B866F unggul AV1 dan GPU lebih baru
- HG680P unggul dukungan Armbian ophub karena S905X
- B866F unggul sudah unlock/root dan hidup sebagai Android TV, jadi fallback nonton tetap ada kalau Debian USB dicabut
- Kebutuhan server Farhan sama persis: AdGuard, bot, Tailscale, backup, dashboard ringan. Spek B866F cukup, bottleneck-nya dukungan DTB/driver Linux, bukan RAM/storage.

## Yang masih wajib dicek dari unit fisik
- Android/EBS versi persis
- Chip Wi-Fi/Bluetooth
- DTB stock, ethernet PHY, thermal, GPIO
- IP LAN dan ADB network aktif atau tidak
- Adaptor, HDMI, keyboard USB siap atau tidak

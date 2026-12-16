# Test Matrix - ZTE B866F v1.1 Porting (Farhan Server)

| No | Komponen / Fitur | Status Target | Metode Pengujian | Kriteria Lolos | Keterangan / Catatan |
|---|---|---|---|---|---|
| 1 | Boot USB Debian/Armbian | Unverified -> Test | Colok USB bootable ke port USB 2.0, nyalakan STB | STB booting ke kernel Linux tanpa kernel panic | Unit EBS stock tetap aman di eMMC |
| 2 | Ethernet LAN 100Mbps | Unverified -> Test | Cek `ip a`, tes `ping 8.8.8.8` | Interface `eth0` UP, mendapat IP DHCP, stabil | Mengandalkan driver EPHY meson-s4 |
| 3 | Storage microSD / USB | Unverified -> Test | Jalankan `lsblk` | Partisi terbaca dengan baik | Penting untuk database AdGuard & Tailscale |
| 4 | Suhu & Thermal | Unverified -> Test | Pantau `/sys/class/thermal/thermal_zone*/temp` | Suhu idle normal (< 60°C) | S905Y4 12nm relatif hemat daya |
| 5 | Reboot & Power Cycle | Unverified -> Test | Perintah `reboot`, lalu cabut-pasang adaptor | STB sukses restart dan mati-hidup normal | Mencegah bootloop di porting awal |
| 6 | Wi-Fi / Bluetooth | Unverified / TODO | `iwconfig` / `bluetoothctl` | Chip terdeteksi (opsional untuk server) | Belum diverifikasi dari fisik unit Farhan |

# Porting Plan: ZTE B866F v1.1 (S905Y4 2GB/32GB) for Armbian/Debian (EBS Project)

## Fase Porting
1. **Fase 0: Ekstraksi Data Read-Only (Wajib via EBS Root)**
   - Jalankan `collect-hardware.sh` di sistem Android bawaan untuk mendaur ulang informasi hardware tanpa merusak sistem.
   - Ambil dump DTB dari `/sys/firmware/fdt` jika tersedia.
2. **Fase 1: Preparasi Kernel & DTB Skeleton**
   - Menggunakan basis *generic* Meson S4 (`devmfc/debian-on-amlogic`).
   - Menyesuaikan `meson-s4-s905y4-b866f.dts` berdasarkan hasil *dump* Fase 0.
3. **Fase 2: Uji Coba Boot USB (Blind Test via Multi-boot / toothpick method)**
   - Menyiapkan image Armbian dengan dtb skeleton.
   - Memastikan port USB yang aktif untuk boot (biasanya port terdekat dengan HDMI atau port tertentu pada S905Y4).
   - Fokus utama: **LAN wajib nyala** agar SSH dapat diakses untuk *debugging* lanjutan karena tidak ada UART.
4. **Fase 3: Verifikasi Hardware & Resolusi Bug**
   - Verifikasi Ethernet PHY, stabilitas RAM, dan suhu (Thermal).
   - Identifikasi chip Wi-Fi/BT (jika USB/SDIO terdeteksi di dmesg Debian).

## Data Hardware yang Wajib Diambil dari EBS Root
- `/proc/device-tree/compatible`
- `/proc/cpuinfo` & `/proc/meminfo`
- `lsusb` & `lspci` (jika ada)
- `dmesg` (untuk melacak driver PMIC, Ethernet, dan Storage eMMC/NAND)
- `ip a` / `ifconfig` (untuk MAC address bawaan)
- Lokasi thermal zone di sysfs.

## Risiko Utama
- **Hard-brick / Bootloop:** Minimal karena metode boot via USB eksternal (multiboot/SD/USB) tidak menimpa eMMC *bl1/bootloader* utama, selama tidak salah flash partisi u-boot.
- **Ethernet Mati:** Jika PHY ID tidak cocok dengan driver kernel default Meson S4, LAN tidak akan menyala dan menyulitkan *headless debug* tanpa UART.
- **Wi-Fi Tidak Terdeteksi:** Varian B866F bisa memakai chip berbeda dari B866V2.

## Koreksi Aji atas hasil Gemini
- Skeleton ini belum bisa di-flash jadi Armbian non-bug. Board config dan DTS masih TODO, GPIO/PHY/Wi-Fi/PMIC belum terverifikasi.
- Kata multiboot di fase uji tidak dipakai: trial hanya boot USB devmfc, tanpa ubah environment bootloader/eMMC.
- Kabel USB male-to-male (A-to-A, sering disebut USB B to B) tidak perlu untuk trial USB. Kabel itu hanya untuk USB Burning Tool/flash eMMC/unbrick, yang memang kita hindari dan Farhan tidak punya.
- Porting beneran butuh dump DTB stock + dmesg dari EBS root, lalu iterasi boot fisik. Tanpa UART, debug kernel panic awal sangat terbatas.

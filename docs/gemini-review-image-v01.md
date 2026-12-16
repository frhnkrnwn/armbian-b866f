Berikut adalah review kritis terhadap hasil recode Aji untuk ZTE B866F v1.1 S905Y4:

### 1. Bug Coding & Risiko Boot
* **Pilihan DTB Kontradiktif:** Di `board/box-b866f.config`, Aji menggunakan DTB generic `meson-s4-s905w2-ap201.dtb`. Namun, di file terpisah ia membuat `meson-s4-s905y4-b866f.dts` yang **tidak dipakai** dalam script 
* **Risiko Boot (Fatal):** Script `build-image.sh` tidak mengompilasi atau menyalin custom `.dts` buatan Aji ke dalam image. Sistem akan mem-boot DTB `ap201` bawaan `devmfc`. Jika konfigurasi pin/regulator `ap201` berbeda dengan B866F, akibatnya bisa *kernel panic* atau port LAN/USB tidak menyala.
* **Inkonsistensi USB Node:** Pada file `.dts`, Aji mencatat bahwa label `&usb` tidak ada di `meson-s4.dtsi` mainline dan memperingatkan "jangan mengarang label". Ini langkah yang benar secara teoretis, tetapi membuat `.dts` tersebut tidak lengkap (incomplete) jika dipaksa compile.

### 2. Evaluasi DTB: Ap201 vs T95W2
* Berdasarkan fakta verifikasi, image asli `devmfc` menyediakan dua config: `ap201` (s905w2) dan `t95w2` (s905y4).
* ZTE B866F menggunakan SoC **S905Y4**, secara arsitektur dan lini lebih dekat ke `t95w2` (`meson-s4-s905y4-t95w2.dtb`) ketimbang `ap201` yang berbasis S905W2. Pilihan Aji memakai `ap201` kurang tepat dan berisiko kompatibilitas hardware (terutama manajemen daya/clock SoC).

### 3. Yang Kurang
* **Integrasi Custom DTS:** File `meson-s4-s905y4-b866f.dts` mubazir karena tidak dimasukkan ke dalam tahapan `build-image.sh` (tidak di-*compile* jadi `.dtb` lalu disalin ke partisi BOOT).
* **Validasi Target LAN:** Karena target utama hanya Ruijie LAN (tanpa Wi-Fi), pastikan driver PHY 100M (`CONFIG_AMLOGIC_GXL_PHY` / internal EPHY) aktif dan sesuai dengan jalur di DTB yang dipakai.

### 4. Vonis: Layak Trial atau Tidak?
**LAYAK TRIAL DENGAN CATATAN (Kondisional).**

Image **bisa di-flash via Rufus** ke USB karena struktur partisi FAT dan modifikasi `boot.config` sudah benar secara sintaks script. Namun, **kemungkinan besar gagal boot normal pada percobaan pertama** karena salah pilih DTB (`ap201` alih-alih `t95w2`) dan custom DTS buatan Aji tidak ikut di-build ke dalam image.

**Saran Perbaikan Cepat:**
Ganti `dtb_img` di `box-b866f.config` menjadi `dtb-${release}/amlogic/meson-s4-s905y4-t95w2.dtb` agar sesuai dengan basis S905Y4 aslinya.

## Koreksi Aji atas review Gemini
- DTB ap201 bukan karangan Aji: config resmi devmfc `box-s905y4_generic.config` di image asli memang memakai `meson-s4-s905w2-ap201.dtb`. Itu jalur generic maintainer untuk box S905Y4 tak dikenal, jadi tetap pilihan utama.
- DTB t95w2 adalah fallback board spesifik S905Y4 yang sudah dites devmfc di T95 W2. Config `board/box-b866f_t95.config` ditambahkan; ganti `box=b866f` jadi `box=b866f_t95` di boot.config partisi BOOT jika generic gagal boot/LAN.
- DTS custom repo memang belum di-compile ke image v0.1, statusnya skeleton porting. Image v0.1 memakai DTB devmfc yang sudah ada, bukan DTS karangan.

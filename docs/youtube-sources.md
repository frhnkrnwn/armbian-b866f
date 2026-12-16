# Analisis Sumber YouTube & Adaptasi untuk ZTE B866F v1.1 (S905Y4)

Dokumen ini merangkum dan mengadaptasi materi dari tautan YouTube yang dikirimkan Farhan (`l5awgjz-vRA`, playlist `PLlS9oG_L3Z_8pZu6ywgaJH5r60fabatqs`, dan `17u-J7ysT-w`) untuk diterapkan pada **ZTE B866F v1.1 (Amlogic S905Y4, RAM 2GB/32GB)** dengan kondisi: sudah unlock root EBS Android TV, wajib LAN Ruijie, tanpa Wi-Fi, tanpa kabel USB male-to-male, zero-budget, boot via USB saja, dan eMMC internal tidak boleh disentuh.

*Catatan Kejujuran: Panduan adaptasi ini disusun berdasarkan logika arsitektur Amlogic dan isi repository `frhnkrnwn/armbian-b866f`. Karena belum diverifikasi melalui uji coba boot fisik langsung, tidak ada jaminan 100% berhasil.*

---

## 1. Ringkasan Sumber YouTube

1. **Andi Elyudistira (`l5awgjz-vRA`)**: 
   * Fokus pada instalasi Armbian dasar di STB Fiberhome HG680P (Amlogic S905X). Detail isi video pertama belum terverifikasi Aji selain judulnya; pola umum tutorial HG680P adalah burn image ophub S905X ke USB/microSD dan boot eksternal. Jalur eMMC apa pun tidak dipakai Farhan.
2. **Playlist STB HG680P (31 Video - `PLlS9oG_L3Z_8pZu6ywgaJH5r60fabatqs`)**:
   * Kumpulan skenario penggunaan STB murah sebagai server alternatif (Linux/Armbian/Manjaro/DietPi/OpenWrt), penerapan Pi-hole, Docker/Portainer, desktop environment, mining, hingga game ringan.
3. **TimposuLabs (`17u-J7ysT-w`)**:
   * Membahas pemanfaatan "Mini PC 100 Ribuan" (STB HG680P) yang diinstal Armbian. Sumber pendukung mencakup *firmware unlock* via MediaFire, Amlogic USB Burning Tool, Rufus, Armbian ophub GitHub, dan artikel blog. Fungsi yang disorot meliputi server web/database, Pi-hole, Home Assistant, Docker, AI agent/n8n, NAS, dan bot Telegram 24/7.

---

## 2. Tabel Adaptasi: Langkah HG680P vs Padanan ZTE B866F v1.1

| Tahapan di Video (HG680P / S905X) | Padanan untuk ZTE B866F v1.1 (S905Y4) | Catatan Khusus |
| :--- | :--- | :--- |
| **Burning Image** (Rufus / balenaEtcher) | Sama (Gunakan Rufus / balenaEtcher ke Flashdisk USB) | Media target adalah Flashdisk, bukan eMMC. |
| **Amlogic USB Burning Tool** | **TIDAK DIPAKAI** | Menghindari flashing NAND/eMMC, tidak butuh kabel USB A-to-A. |
| **Firmware Unlock via MediaFire** | **TIDAK DIPAKAI** | Perangkat sudah *unlock root* EBS dari Android TV bawaan. |
| **DTB Ophub Generic (`gxbb_p200`, dll)** | Menggunakan DTS/board spesifik dari **repo `frhnkrnwn/armbian-b866f`** | S905Y4 membutuhkan DTS khusus (`s905y4` / board config terkait). |
| **Eksekusi `install-to-emmc.sh`** | **TIDAK DIPAKAI** | Sesuai aturan: eMMC jangan disentuh, jalankan *Pure USB Boot*. |
| **Masuk Recovery / Factory Reset via Jarum** | Perintah ADB / Termux via Root EBS: `reboot update` atau `reboot sideload` | Memanfaatkan akses root Android TV yang sudah ada untuk memicu eksekusi *u-boot* eksternal dari USB. |

---

## 3. Komponen yang Tidak Bisa Dipakai & Penggantinya

* **Tidak Bisa Dipakai:**
  1. *Amlogic USB Burning Tool & Kabel USB Male-to-Male:* Karena aturan zero-budget dan tidak menyentuh eMMC.
  2. *Firmware Unlock & File Image Bawaan HG680P:* Arsitektur S905X (HG680P) berbeda dengan S905Y4 (B866F). Bootloader dan struktur chip tidak kompatibel.
  3. *Armbian build ophub standar untuk S905X:* Walaupun sama-sama keluarga Amlogic, S905Y4 memerlukan *device tree* (DTS) dan kernel tersendiri.
  4. *Skrip `install-to-emmc.sh`:* Bertentangan dengan syarat mutlak (eMMC bersih, hanya boot dari USB).

* **Penggantinya:**
  1. *Repo lokal `frhnkrnwn/armbian-b866f`:* Sumber kustomisasi DTS, skrip, dan kernel khusus S905Y4.
  2. *Root EBS & ADB Android TV:* Jalur masuk untuk memicu eksekusi *bootloader* eksternal tanpa tombol fisik/kabel khusus (`reboot update`).
  3. *Flashdisk USB:* Berfungsi sebagai media sistem operasi utama (RootFS + Kernel + DTS khusus S905Y4).

---

## 4. Evaluasi Fungsi Playlist: Realistis vs Tidak (RAM 2GB / LAN 100Mbps)

Mengingat spesifikasi ZTE B866F v1.1 dibatasi oleh **RAM 2GB** dan **LAN 100Mbps**, berikut pemetaan fungsi yang realistis dan tidak:

* **Realistis (Layak Diterapkan):**
  * **Pi-hole / AdGuard Home:** Sangat ringan, optimal untuk blokir iklan tingkat jaringan rumah.
  * **Docker & Portainer (Lightweight Containers):** Cocok untuk menjalankan layanan kecil seperti uptime-kuma, file server lokal sederhana, atau bot Telegram ringan.
  * **Bot Telegram 24/7 / n8n (Skala Kecil):** Konsumsi resource rendah, sangat ideal dijalankan di latar belakang.
  * **Home Assistant (Basic):** Berjalan cukup baik asalkan tidak menggunakan database berukuran masif atau integrasi kamera CCTV masif.

* **Tidak Realistis (Terlalu Berat / Gagal):**
  * **Desktop Environment (Gnome/KDE yang berat):** RAM 2GB akan cepat habis. Jika butuh GUI, gunakan mode headless atau CLI murni; jika terpaksa, gunakan *lightweight window manager* (misal: XFCE/LXDE) dengan catatan performa terbatas.
  * **Mining Kripto:** S905Y4 tidak memiliki daya komputasi atau arsitektur yang relevan untuk mining modern; hanya membebani daya dan panas perangkat.
  * **NAS Berkecepatan Tinggi (Plex Transcoding / Heavy File Server):** Terbatas oleh port LAN 100Mbps dan spesifikasi bus USB pada STB entry-level. Transcoding video berat akan langsung mengalami *out-of-memory* (OOM) atau *buffering* parah.

---

## 5. Urutan Recode / Install Server (Pure USB Boot)

1. **Persiapan Media (Di PC):**
   * Unduh base image Debian devmfc/debian-on-amlogic S905Y4 generic. Image Armbian/DietPi HG680P S905X jangan dipakai.
   * Aktifkan generic S905Y4 di `boot.config` image devmfc sesuai isi image saat trial. DTS repo ini bahan porting lanjutan, bukan asal timpa `dtb.img`/`uEnv.txt` ophub.
   * Gunakan **Rufus** atau **balenaEtcher** untuk membakar image ke Flashdisk USB.
2. **Koneksi Jaringan:**
   * Pastikan kabel LAN dari **Router Ruijie** sudah tertancap pada port LAN ZTE B866F (karena Wi-Fi diabaikan).
3. **Eksekusi Boot via Android TV (Root EBS):**
   * Colokkan flashdisk yang telah diisi Armbian ke port USB ZTE B866F.
   * Hubungkan perangkat ke Android TV yang sudah berstatus root EBS.
   * Akses terminal via ADB (atau aplikasi terminal lokal di STB) dengan hak akses root (`su`).
   * Eksekusi perintah pemicu pembaruan sistem/boot eksternal, contoh:
     ```bash
     su
     reboot update
     ```
   * *Catatan:* Perintah ini menginstruksikan bootloader bawaan Android TV untuk mencari skrip/image eksternal di media penyimpanan eksternal (USB).
4. **Verifikasi & Setup Awal:**
   * Pantau alamat IP yang diberikan oleh router Ruijie via DHCP, lalu lakukan SSH ke perangkat Armbian.
   * Lakukan konfigurasi dasar (ubah password, update repository, install Docker/Pi-hole sesuai kapasitas RAM 2GB). Ingat, **jangan pernah menjalankan skrip instalasi ke eMMC** agar memori internal Android TV tetap aman.

## Koreksi Aji
- Sumber video semuanya HG680P S905X, bukan B866F S905Y4.
- Yang diambil: pola burn USB, boot eksternal, SSH, Pi-hole/AdGuard, Docker ringan, bot 24/7.
- Yang dibuang: ophub S905X, USB Burning Tool, firmware unlock, install eMMC, desktop berat, mining.
- Pengganti: devmfc Debian generic S905Y4 + DTS repo ini, root EBS/ADB `reboot update` atau tahan reset, LAN Ruijie.

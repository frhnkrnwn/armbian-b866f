# Armbian untuk ZTE B866F (EBS Root) - *Experimental*

Repo ini berisi eksperimen pribadi untuk mem-porting Armbian/Debian *headless server* ke **ZTE B866F v1.1** (Amlogic S905Y4, 2GB/32GB). 

> **⚠️ PERINGATAN KERAS:** Ini adalah proyek coba-coba yang **belum pernah diverifikasi untuk *boot* secara fisik** di perangkat ZTE B866F. Risiko ditanggung sendiri.

---

## Status Proyek
* **Status:** 🔴 **Eksperimental / Belum Terverifikasi**
* **Target Perangkat:** ZTE B866F v1.1 (Amlogic S905Y4, RAM 2GB, Storage 32GB)
* **Metode Boot:** USB Flash Drive saja (Tanpa *flash* eMMC, tanpa *multiboot*)
* **Kabel USB Male-to-Male:** **Tidak diperlukan** (mengandalkan metode *multiboot/update* standar via USB atau skrip *u-boot* jika memungkinkan).

---

## Spesifikasi Target & Kebutuhan Sistem
* **SoC:** Amlogic S905Y4 (Quad-core ARM Cortex-A35)
* **RAM:** 2GB LPDDR4
* **Storage:** 32GB eMMC (Digunakan hanya untuk sistem bawaan Android TV / *root EBS*)
* **Jaringan:** Port LAN Ruijie (**Wajib aktif dan stabil** untuk akses SSH)
* **Wi-Fi:** **Tidak dibutuhkan** (tidak masuk dalam prioritas *driver*)
* **OS Target:** Armbian / Debian *Headless Server* (Tanpa GUI)

---

## Kenapa Melakukan Porting Ini?
ZTE B866F adalah STB (Set Top Box) yang bertenaga dengan SoC S905Y4 yang hemat daya. Tujuan dari repo ini adalah mengubah fungsi STB Android TV pasaran menjadi *headless server* mini (untuk Docker, Pi-hole, Home Assistant, atau *file server*) yang berjalan langsung dari USB tanpa merusak sistem operasi bawaan (*root EBS* di eMMC tetap aman).

---

## Struktur Repo
```text
armbian-b866f/
├── board/       # config board
├── dts/         # Device Tree B866F
├── kernel/      # kernel config fragment
├── scripts/     # build dry-run, collect hardware, manager server
├── docs/        # spek, langkah trial, test matrix, source GitHub
└── README.md
```

---

## Rencana Cara Trial (Eksperimen Mendatang)
Karena belum diuji pada unit fisik, berikut adalah rencana alur pengujian saat perangkat siap:
1. Menyiapkan Armbian *base image* untuk Amlogic (menggunakan *dtb* yang mendekati S905Y4, misal `gxl_p212` atau *custom dtb* S905Y4).
2. Memasukkan skrip *u-boot* dan *extlinux.conf* ke partisi *boot* pada Flashdisk USB.
3. Colokkan Flashdisk USB ke port USB ZTE B866F.
4. Masuk ke mode *recovery* / *update* bawaan ZTE B866F (biasanya via tombol *reset* di dalam AV jack atau *reboot app*) agar perangkat membaca *bootloader* dari USB.
5. Pantau apakah port LAN Ruijie mendapatkan IP dari router untuk melakukan SSH.

---

## Kriteria Lolos (Definisi Berhasil)
Eksperimen ini dikatakan berhasil jika:
1. Perangkat **tidak *brick*** (Android TV di eMMC tetap aman dan bisa boot normal jika USB dicabut).
2. Perangkat bisa *boot* sampai ke *login* prompt Linux via USB.
3. **LAN Ruijie terdeteksi** dan mendapatkan IP DHCP.
4. Bisa diakses via SSH dari komputer lain dalam satu jaringan.

---

## TODO List
- [ ] Mencari dan mencocokkan *Device Tree Blob* (.dtb) yang paling akurat untuk S905Y4 di B866F.
- [ ] Menyiapkan konfigurasi *u-boot* (`u-boot.ext` / `boot.scr`).
- [ ] Menguji coba rakitan *image* ke Flashdisk USB.
- [ ] Uji coba *booting* fisik pertama pada ZTE B866F v1.1.
- [ ] Verifikasi kestabilan LAN Ruijie dan penyimpanan USB.

---

## Kredit & Terima Kasih
Proyek ini tidak akan ada tanpa fondasi dan kerja keras dari para pengembang sebelumnya di ekosistem Amlogic STB:
* **@devmfc** – Kontribusi besar pada porting Linux/Armbian untuk STB Amlogic.
* **@ophub** – Pemelihara skrip *amlogic-s9xx-armbian* yang sangat membantu merakit *image*.
* **Tim Armbian** – Penyedia sistem operasi dasar yang stabil untuk ARM.
* **@vim1s** – Referensi dan diskusi terkait perangkat keras sejenis.
* **Gemini (Google)** – Asisten AI untuk membantu merumuskan logika skrip dan dokumentasi.
* **Aji** – Teman diskusi dan *partner* dalam eksperimen ini.

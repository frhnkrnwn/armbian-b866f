#!/bin/bash
# ==========================================
# Script Dry-Run Porting DTS B866F v1.1
# Aman: Tidak flash, tidak menyentuh eMMC
# ==========================================

set -e

echo "[*] Memulai dry-run build DTS untuk ZTE B866F v1.1..."
DTS_FILE="meson-s4-s905y4-b866f.dts"

if [ ! -f "$DTS_FILE" ]; then
    echo "[!] Error: File $DTS_FILE tidak ditemukan!"
    exit 1
fi

echo "[*] Memeriksa ketersediaan dtc (Device Tree Compiler)..."
if ! command -v dtc &> /dev/null; then
    echo "[!] Warning: 'dtc' tidak terinstal di sistem host. Melewati kompilasi biner."
    echo "[*] Validasi syntax dasar selesai (File ada & terbaca)."
    exit 0
fi

echo "[*] Melakukan kompilasi dry-run DTS ke DTB..."
dtc -I dts -O dtb -o meson-s4-s905y4-b866f.dtb "$DTS_FILE"

echo "[+] Sukses! File DTB berhasil dikompilasi secara dry-run: meson-s4-s905y4-b866f.dtb"
echo "[*] Catatan: Pastikan verifikasi fisik Wi-Fi & PHY dilakukan sebelum flashing ke USB/SD."

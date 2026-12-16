#!/usr/bin/env bash
# ==============================================================================
# Script: collect-hardware.sh
# Target: EBS Root (Android System bawaan ZTE B866F v1.1)
# Fungsi: Ekstraksi data hardware SECARA READ-ONLY tanpa mengubah sistem.
# Author: EBS Project Porting Bot
# ==============================================================================

OUT_DIR="./b866f_hardware_dump"
mkdir -p "$OUT_DIR"

echo "[*] Memulai ekstraksi data hardware ZTE B866F..."

# 1. Informasi Sistem & Kernel
echo "[+] Mengambil info sistem..."
uname -a > "$OUT_DIR/uname.txt"
cat /proc/version > "$OUT_DIR/proc_version.txt"
cat /proc/cpuinfo > "$OUT_DIR/proc_cpuinfo.txt"
cat /proc/meminfo > "$OUT_DIR/proc_meminfo.txt"

# 2. Informasi Board & Device Tree (jika ada di sysfs)
echo "[+] Mengambil info Device Tree / Compatible..."
if [ -f /proc/device-tree/compatible ]; then
    cat /proc/device-tree/compatible > "$OUT_DIR/dt_compatible.txt"
elif [ -f /sys/firmware/devicetree/base/compatible ]; then
    cat /sys/firmware/devicetree/base/compatible > "$OUT_DIR/dt_compatible.txt"
else
    echo "Device tree compatible not found in sysfs" > "$OUT_DIR/dt_compatible.txt"
fi

if [ -d /proc/device-tree ]; then
    # Dump beberapa node penting jika terbaca
    strings /proc/device-tree/model > "$OUT_DIR/dt_model.txt" 2>/dev/null
fi

# 3. Kernel Log (dmesg) untuk deteksi driver, PHY, Wi-Fi, PMIC
echo "[+] Mengambil kernel dmesg..."
dmesg > "$OUT_DIR/dmesg_full.txt"

# 4. USB & PCI Devices
echo "[+] Memeriksa perangkat USB..."
lsusb > "$OUT_DIR/lsusb.txt" 2>/dev/null || true
lsusb -v > "$OUT_DIR/lsusb_verbose.txt" 2>/dev/null || true

# 5. Partisi & Penyimpanan
echo "[+] Memeriksa partisi storage..."
cat /proc/partitions > "$OUT_DIR/proc_partitions.txt"
mount > "$OUT_DIR/mounts.txt"
df -h > "$OUT_DIR/df.txt"

# 6. Jaringan & MAC Address
echo "[+] Memeriksa jaringan..."
ifconfig -a > "$OUT_DIR/ifconfig_a.txt" 2>/dev/null || ip a > "$OUT_DIR/ip_a.txt" 2>/dev/null
cat /proc/net/arp > "$OUT_DIR/proc_net_arp.txt"

# 7. Thermal & Sensor
echo "[+] Memeriksa thermal zone..."
if [ -d /sys/class/thermal ]; then
    cat /sys/class/thermal/thermal_zone*/temp > "$OUT_DIR/thermal_temps.txt" 2>/dev/null
    cat /sys/class/thermal/thermal_zone*/type > "$OUT_DIR/thermal_types.txt" 2>/dev/null
fi

echo "[*] Selesai! Arsipkan folder '$OUT_DIR' dan amankan datanya untuk proses porting DTS."

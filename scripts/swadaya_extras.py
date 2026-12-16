#!/usr/bin/env python3
import os
import sys
import subprocess
import shutil
import urllib.request
import json
import glob
import time
import re

def run_cmd(cmd, check=True, capture=False):
    if capture:
        try:
            res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=check)
            return res.stdout.strip()
        except subprocess.CalledProcessError as e:
            return e.stdout.strip() + "\n" + e.stderr.strip()
    else:
        env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
        try:
            return subprocess.run(cmd, check=check, env=env).returncode
        except subprocess.CalledProcessError as e:
            print(f"[ERROR] Perintah gagal ({e.returncode}): {' '.join(cmd)}")
            return e.returncode
        except FileNotFoundError:
            print(f"[ERROR] Perintah tidak ditemukan: {cmd[0]}")
            return 127

def check_root():
    if os.geteuid() != 0:
        print("Error: Harus dijalankan sebagai root (sudo).")
        sys.exit(1)

def is_arm64():
    return os.uname().machine == "aarch64"

def banner():
    print("=" * 60)
    print(" ZT-B866F Swadaya Extras (Debian 13, ARM64, RAM 2GB, USB Boot)")
    print("=" * 60)

def cmd_motd(args):
    print("[*] Menyiapkan MOTD kustom untuk ZT-B866F...")
    motd_content = """#!/bin/sh
echo "============================================================"
echo " ZT-B866F | Debian 13 | RAM 2GB | USB Boot | LAN 100Mbps"
echo "============================================================"
echo " Uptime     : $(uptime -p)"
echo " Load Avg   : $(cat /proc/loadavg | awk '{print $1, $2, $3}')"
echo " RAM Usage  : $(free -m | awk 'NR==2{printf \"%.2f%% (%s/%s MB)\", $3*100/$2, $3, $2}')"
echo " Disk Root  : $(df -h / | awk 'NR==2{print $5 \" used (\" $3 \"/\" $2 \")\"}')"
if [ -f /sys/class/thermal/thermal_zone0/temp ]; then
  echo " Suhu CPU   : $(cat /sys/class/thermal/thermal_zone0/temp | awk '{printf \"%.1f C\\n\", $1/1000}')"
fi
echo "============================================================"
"""
    if "--yes" not in args:
        print("[Dry-Run] Akan menulis MOTD ke /etc/update-motd.d/99-swadaya")
        return
    
    motd_path = "/etc/update-motd.d/99-swadaya"
    os.makedirs(os.path.dirname(motd_path), exist_ok=True)
    with open(motd_path, "w") as f:
        f.write(motd_content)
    os.chmod(motd_path, 0o755)
    print("[OK] MOTD berhasil dipasang.")

def cmd_governor(args):
    gov_path = "/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor"
    available_path = "/sys/devices/system/cpu/cpu0/cpufreq/scaling_available_governors"
    
    if os.path.exists(gov_path):
        with open(gov_path, "r") as f:
            current = f.read().strip()
        avail = ""
        if os.path.exists(available_path):
            with open(available_path, "r") as f:
                avail = f.read().strip()
        print(f"Current CPU Governor: {current}")
        print(f"Available Governors : {avail}")
    else:
        print("CPUFreq governor tidak ditemukan (mungkin driver tidak aktif).")
        return

    # Cari argumen baru (selain --yes)
    target_gov = None
    for arg in args:
        if arg != "--yes":
            target_gov = arg
            break

    if target_gov:
        if "--yes" not in args:
            print(f"[Dry-Run] Akan mengubah governor ke: {target_gov}")
            return
        
        if avail and target_gov not in avail.split():
            print(f"[ERROR] Governor '{target_gov}' tidak tersedia. Pilihan: {avail}")
            return
        print(f"Mengubah governor ke {target_gov} untuk semua core...")
        for g_path in glob.glob("/sys/devices/system/cpu/cpu*/cpufreq/scaling_governor"):
            try:
                with open(g_path, "w") as f:
                    f.write(target_gov)
            except Exception as e:
                print(f"Gagal menulis ke {g_path}: {e}")
        print("[OK] Governor diubah (berlaku sampai reboot, tidak persisten).")

def cmd_zram(args):
    if "status" in args or not any(a in ["install", "--yes"] for a in args):
        print("Status ZRAM:")
        run_cmd(["zramctl"], check=False)
        return

    if "install" in args:
        if "--yes" not in args:
            print("[Dry-Run] Akan menginstal dan mengonfigurasi zram-tools.")
            return
        print("[*] Menginstal zram-tools...")
        run_cmd(["apt-get", "update"])
        run_cmd(["apt-get", "install", "-y", "zram-tools"])
        
        cfg = "ALGO=lz4\nPERCENT=50\n"
        with open("/etc/default/zramswap", "w") as f:
            f.write(cfg)
        run_cmd(["systemctl", "restart", "zramswap"])
        print("[OK] zram-tools terpasang dan dikonfigurasi (50% RAM, lz4).")

def cmd_expand_rootfs(args):
    print("--- Expand Rootfs Info ---")
    print("Hanya buat root di flashdisk USB (/dev/sdXN). eMMC/microSD (mmcblk) ditolak demi keamanan.")
    root_dev = ""
    try:
        with open("/proc/mounts", "r") as f:
            for line in f:
                parts = line.split()
                if parts[1] == "/":
                    root_dev = parts[0]
                    break
    except Exception:
        pass
    print(f"Mount root saat ini : {root_dev}")
    m = re.fullmatch(r"(/dev/sd[a-z]+)(\d+)", root_dev or "")
    if not m:
        print("[PERINGATAN] Root bukan partisi USB /dev/sdXN. Batalkan demi keamanan eMMC.")
        print("Catatan: image devmfc biasanya sudah expand rootfs otomatis pas first boot.")
        return
    disk, part_no = m.group(1), m.group(2)
    print(f"Rencana: besarkan partisi {part_no} di {disk} sampai penuh, lalu resize2fs {root_dev}.")
    if "--yes" not in args:
        print("[Dry-Run] Tambahkan --yes untuk mengeksekusi.")
        return
    before = shutil.disk_usage("/").total
    if shutil.which("growpart"):
        rc = run_cmd(["growpart", disk, part_no], check=False)
        if rc not in (0, 1):  # growpart rc=1 bisa berarti sudah penuh (NOCHANGE)
            print("[ERROR] growpart gagal, resize2fs tidak dijalankan.")
            return
    elif shutil.which("parted"):
        rc = run_cmd(["parted", "-s", disk, "resizepart", part_no, "100%"], check=False)
        if rc != 0:
            print("[ERROR] parted resizepart gagal, resize2fs tidak dijalankan.")
            return
    else:
        print("[ERROR] growpart/parted tidak ada. Install dulu: apt-get install -y cloud-guest-utils")
        return
    run_cmd(["partprobe", disk], check=False)
    if run_cmd(["resize2fs", root_dev], check=False) != 0:
        print("[ERROR] resize2fs gagal.")
        return
    after = shutil.disk_usage("/").total
    print(f"[OK] Rootfs: {before // 2**30}GB -> {after // 2**30}GB"
          + (" (sudah penuh dari awal, kemungkinan first-boot devmfc sudah expand)" if after <= before else ""))

def cmd_fail2ban(args):
    if "--yes" not in args:
        print("[Dry-Run] Akan menginstal dan mengaktifkan fail2ban.")
        return
    print("[*] Menginstal fail2ban...")
    run_cmd(["apt-get", "update"])
    run_cmd(["apt-get", "install", "-y", "fail2ban"])
    run_cmd(["systemctl", "enable", "--now", "fail2ban"])
    print("[OK] Fail2ban aktif.")

def cmd_unattended_upgrades(args):
    if "--yes" not in args:
        print("[Dry-Run] Akan menginstal unattended-upgrades.")
        return
    print("[*] Menginstal unattended-upgrades...")
    run_cmd(["apt-get", "update"])
    run_cmd(["apt-get", "install", "-y", "unattended-upgrades"])
    run_cmd(["dpkg-reconfigure", "-f", "noninteractive", "unattended-upgrades"])
    print("[OK] Unattended-upgrades dikonfigurasi.")

def cmd_health(args):
    print("=== ZT-B866F Health Check ===")
    
    print("\n[1] Suhu CPU:")
    if os.path.exists("/sys/class/thermal/thermal_zone0/temp"):
        with open("/sys/class/thermal/thermal_zone0/temp", "r") as f:
            temp = float(f.read().strip()) / 1000.0
            print(f"Suhu: {temp}°C")
    else:
        print("Sensor suhu tidak tersedia.")

    print("\n[2] Penggunaan Disk:")
    run_cmd(["df", "-h", "/"], check=False)

    print("\n[3] Service Gagal (Failed Units):")
    run_cmd(["systemctl", "--failed", "--no-legend"], check=False)

    print("\n[4] Ringkasan Dmesg Error:")
    dmesg_out = run_cmd(["dmesg", "--level=err,crit,alert,emerg"], check=False, capture=True)
    lines = dmesg_out.splitlines()
    if not lines or lines[0] == "":
        print("Tidak ada error kritis di dmesg.")
    else:
        for l in lines[-10:]: # Tampilkan 10 baris terakhir error
            print(f"  {l}")

def cmd_speedtest_lan(args):
    print("=== Info iperf3 (LAN Test) ===")
    if not shutil.which("iperf3"):
        print("iperf3 belum terpasang.")
        if "--yes" in args:
            print("Menginstal iperf3...")
            run_cmd(["apt-get", "update"])
            run_cmd(["apt-get", "install", "-y", "iperf3"])
        else:
            print("Jalankan dengan --yes untuk menginstal iperf3.")
            return
    print("Untuk test kecepatan LAN 100Mbps:")
    print("  Server (di perangkat lain): iperf3 -s")
    print("  Client (di B866F)         : iperf3 -c <IP_SERVER>")

def cmd_install_extra(args):
    if not args:
        print("Pilih app: portainer, uptime-kuma, filebrowser, qbittorrent, yt-dlp, nginx, mariadb, nodejs")
        return
    
    app = args[0]
    has_yes = "--yes" in args

    if app == "nodejs":
        print("[PERINGATAN] RAM 2GB. NodeJS/NPM bisa boros memori saat build.")

    if app in ["portainer", "uptime-kuma", "filebrowser", "qbittorrent"]:
        if not shutil.which("docker"):
            print("Error: Docker tidak ditemukan. Instal Docker terlebih dahulu jika ingin menjalankan app container.")
            return
        
        if not has_yes:
            print(f"[Dry-Run] Akan menjalankan container Docker untuk {app}")
            return

        if app == "portainer":
            run_cmd(["docker", "volume", "create", "portainer_data"])
            run_cmd(["docker", "run", "-d", "-p", "8000:8000", "-p", "9443:9443", "--name", "portainer", "--restart=always", "-v", "/var/run/docker.sock:/var/run/docker.sock", "-v", "portainer_data:/data", "portainer/portainer-ce:latest"])
        elif app == "uptime-kuma":
            run_cmd(["docker", "volume", "create", "uptime-kuma"])
            run_cmd(["docker", "run", "-d", "-p", "3001:3001", "--name", "uptime-kuma", "--restart=always", "-v", "uptime-kuma:/app/data", "louislam/uptime-kuma:1"])
        elif app == "filebrowser":
            run_cmd(["docker", "run", "-d", "-p", "8081:80", "--name", "filebrowser", "--restart=always", "-v", "/srv:/srv", "-v", "/srv/filebrowser/database:/database", "-v", "/srv/filebrowser/config:/config", "filebrowser/filebrowser:s6"])
        elif app == "qbittorrent":
            run_cmd(["docker", "run", "-d", "-p", "8080:8080", "-p", "6881:6881", "-p", "6881:6881/udp", "--name", "qbittorrent", "--restart=always", "--memory=512m", "-e", "PUID=1000", "-e", "PGID=1000", "-e", "TZ=Asia/Jakarta", "-v", "/srv/qbittorrent:/config", "-v", "/srv/downloads:/downloads", "linuxserver/qbittorrent:latest"])
        ports = {"portainer": "9443 (https)", "uptime-kuma": "3001", "filebrowser": "8081", "qbittorrent": "8080"}
        print(f"[OK] {app} jalan via Docker, buka http://<IP-STB>:{ports.get(app, '')}")

    elif app in ["nginx", "mariadb", "nodejs", "yt-dlp"]:
        if not has_yes:
            print(f"[Dry-Run] Akan menginstal {app} via apt.")
            return
        
        run_cmd(["apt-get", "update"])
        if app == "nginx":
            run_cmd(["apt-get", "install", "-y", "nginx"])
            run_cmd(["systemctl", "enable", "--now", "nginx"])
        elif app == "mariadb":
            run_cmd(["apt-get", "install", "-y", "mariadb-server"])
            run_cmd(["systemctl", "enable", "--now", "mariadb"])
        elif app == "nodejs":
            run_cmd(["apt-get", "install", "-y", "nodejs", "npm"])
        elif app == "yt-dlp":
            if shutil.which("pip3"):
                run_cmd(["pip3", "install", "--break-system-packages", "yt-dlp"])
            else:
                run_cmd(["apt-get", "install", "-y", "yt-dlp"])
        print(f"[OK] {app} terpasang.")
    else:
        print(f"App tidak dikenal: {app}")

def cmd_schedule_reboot(args):
    if "--yes" not in args:
        print("[Dry-Run] Akan membuat systemd timer untuk reboot mingguan (setiap Minggu jam 03:00).")
        return

    service_content = """[Unit]
Description=Weekly Reboot Timer
[Service]
Type=oneshot
ExecStart=/sbin/reboot
"""
    timer_content = """[Unit]
Description=Timer for Weekly Reboot
[Timer]
OnCalendar=Sun *-*-* 03:00:00
Persistent=true
[Install]
WantedBy=timers.target
"""
    with open("/etc/systemd/system/weekly-reboot.service", "w") as f:
        f.write(service_content)
    with open("/etc/systemd/system/weekly-reboot.timer", "w") as f:
        f.write(timer_content)

    run_cmd(["systemctl", "daemon-reload"])
    run_cmd(["systemctl", "enable", "--now", "weekly-reboot.timer"])
    print("[OK] Jadwal reboot mingguan aktif.")

def cmd_self_test(args):
    print("=== Self-Test Swadaya Extras ===")
    print(f"Python Version : {sys.version.split()[0]}")
    print(f"Architecture   : {os.uname().machine} (ARM64 expected: {is_arm64()})")
    print(f"Root User      : {os.geteuid() == 0}")
    print(f"OS Release     :")
    if os.path.exists("/etc/os-release"):
        with open("/etc/os-release") as f:
            for line in f:
                if line.startswith("PRETTY_NAME="):
                    print("  ", line.strip())
    print(f"RAM Total      :")
    if os.path.exists("/proc/meminfo"):
        with open("/proc/meminfo") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    print("  ", line.strip())
    print("[OK] Self-test selesai.")

def main():
    banner()
    if len(sys.argv) < 2:
        print("Penggunaan: python3 swadaya_extras.py <subcommand> [opsi] [--yes]")
        print("Subcommand: motd, governor, zram, expand-rootfs, fail2ban, unattended-upgrades, health, speedtest-lan, install-extra, schedule-reboot, self-test")
        sys.exit(1)

    subcmd = sys.argv[1]
    args = sys.argv[2:]

    # Cek root untuk perintah yang butuh modifikasi sistem
    if subcmd not in ["health", "self-test", "speedtest-lan"] and "--yes" in args:
        check_root()

    commands = {
        "motd": cmd_motd,
        "governor": cmd_governor,
        "zram": cmd_zram,
        "expand-rootfs": cmd_expand_rootfs,
        "fail2ban": cmd_fail2ban,
        "unattended-upgrades": cmd_unattended_upgrades,
        "health": cmd_health,
        "speedtest-lan": cmd_speedtest_lan,
        "install-extra": cmd_install_extra,
        "schedule-reboot": cmd_schedule_reboot,
        "self-test": cmd_self_test,
    }

    if subcmd in commands:
        commands[subcmd](args)
    else:
        print(f"Subcommand tidak dikenal: {subcmd}")
        sys.exit(1)

if __name__ == "__main__":
    main()

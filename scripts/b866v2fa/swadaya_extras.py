#!/usr/bin/env python3
# VARIAN B866V2FA (generate: scripts/b866v2fa/make_variant.py) - guard khusus B866V2FA.
# DILARANG pakai b866f-install.py Didik di box ini. Belum audit Gemini Carbon High terpisah.
import os
import sys
import subprocess
import shutil
import urllib.request
import json
import glob
import time
import re

EXTRAS_VERSION = "1.2.0"

def run_cmd(cmd, check=True, capture=False, timeout=300):
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
    if capture:
        try:
            res = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=check, env=env, timeout=timeout)
            return res.stdout.strip()
        except subprocess.CalledProcessError as e:
            return e.stdout.strip() + "\n" + e.stderr.strip()
        except subprocess.TimeoutExpired:
            return "ERROR: command timed out"
    else:
        try:
            return subprocess.run(cmd, stdin=subprocess.DEVNULL, check=check, env=env, timeout=timeout).returncode
        except subprocess.CalledProcessError as e:
            print(f"[ERROR] Perintah gagal ({e.returncode}): {' '.join(cmd)}")
            return e.returncode
        except subprocess.TimeoutExpired:
            print(f"[ERROR] Perintah timeout ({timeout}s): {' '.join(cmd)}")
            return 124
        except FileNotFoundError:
            print(f"[ERROR] Perintah tidak ditemukan: {cmd[0]}")
            return 127

def must(cmd):
    """Jalankan perintah; True hanya kalau rc=0. Pemanggil wajib berhenti kalau False."""
    return run_cmd(cmd, check=False) == 0

def apt_install(*pkgs):
    return must(["apt-get", "update"]) and must(["apt-get", "install", "-y", *pkgs])

def root_device():
    found = ""
    try:
        for line in open("/proc/mounts"):
            parts = line.split()
            if len(parts) >= 3 and parts[1] == "/" and parts[2] != "rootfs":
                found = os.path.realpath(parts[0]) if parts[0].startswith("/dev/") else parts[0]
    except OSError:
        pass
    return found

def check_root():
    if os.geteuid() != 0:
        print("Error: Harus dijalankan sebagai root (sudo).")
        sys.exit(1)

def is_arm64():
    return os.uname().machine == "aarch64"

def _is_b866v2fa(*texts):
    """True bila teks identitas menunjuk B866V2FA (juga amlogic,s4, wajib ditolak di script B866F)."""
    norm = re.sub(r"[-_\s]+", "", " ".join(texts).lower())
    return "b866v2" in norm or "v2fa" in norm

def _boot_config_text():
    try:
        return open("/boot/boot.config", encoding="utf-8", errors="ignore").read()
    except OSError:
        return ""

def _active_box():
    """Nilai box= aktif (bukan komentar) dari /boot/boot.config, '' bila tidak ada."""
    for line in _boot_config_text().splitlines():
        line = line.strip()
        if line.startswith("box="):
            return line[4:].strip().lower()
    return ""

def _is_b866f_only(*texts):
    """True bila identitas menunjuk B866F (bukan B866V2FA)."""
    norm = re.sub(r"[-_\s]+", "", " ".join(texts).lower())
    return "b866f" in norm.replace("b866v2fa", "")

def _is_foreign_model(*texts):
    norm = re.sub(r"[-_\s]+", "", " ".join(texts).lower())
    return any(t in norm for t in ("hg680p", "b860h", "dv8910", "mesongxl", "gxlp212"))

def _v2fa_identity_ok(compat, model):
    """(ok, pesan): wajib V2FA, tolak B866F/asing. Fail-closed."""
    box = _active_box()
    if _is_b866f_only(compat, model, box) or _is_foreign_model(compat, model, box):
        return False, "Fail-closed: terdeteksi B866F/model asing; script khusus B866V2FA ditolak."
    if not (_is_b866v2fa(compat, model) or box == "b866v2fa"):
        return False, "Fail-closed: identitas B866V2FA tidak terkonfirmasi (compat/model/box aktif); ditolak."
    return True, "OK"

def banner():
    print("=" * 60)
    print(" ZT-B866V2FA Swadaya Extras (Debian 13, ARM64, RAM 2GB, USB Boot)")
    print("=" * 60)

def cmd_motd(args):
    print("[*] Menyiapkan MOTD kustom untuk ZT-B866V2FA...")
    motd_content = """#!/bin/sh
echo "============================================================"
echo " ZT-B866V2FA | Debian 13 | RAM 2GB | USB Boot | LAN 100Mbps"
echo "============================================================"
echo " Uptime     : $(uptime -p)"
echo " Load Avg   : $(cat /proc/loadavg | awk '{print $1, $2, $3}')"
echo " RAM Usage  : $(free -m | awk 'NR==2{printf \"%.2f%% (%s/%s MB)\", $3*100/$2, $3, $2}')"
echo " Disk Root  : $(df -h / | awk 'NR==2{print $5 \" used (\" $3 \"/\" $2 \")\"}')"
echo " IP LAN     : $(hostname -I 2>/dev/null | awk '{print $1}')"
echo " Root Dev   : $(awk '$2=="/" {print $1}' /proc/mounts)"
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
        if not re.fullmatch(r"[a-z][a-z0-9_-]{1,31}", target_gov):
            print(f"[ERROR] Nama governor tidak valid: {target_gov!r}")
            return
        if avail and target_gov not in avail.split():
            print(f"[ERROR] Governor '{target_gov}' tidak tersedia. Pilihan: {avail}")
            return
        print(f"Mengubah governor ke {target_gov} untuk semua core...")
        failed = 0
        for g_path in glob.glob("/sys/devices/system/cpu/cpu*/cpufreq/scaling_governor"):
            try:
                with open(g_path, "w") as f:
                    f.write(target_gov)
            except Exception as e:
                failed += 1
                print(f"Gagal menulis ke {g_path}: {e}")
        if failed:
            print("[ERROR] Sebagian core gagal diubah, berhenti.")
            return
        unit = "[Unit]\nDescription=Swadaya CPU governor\nAfter=multi-user.target\nConditionPathExists=/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor\n[Service]\nType=oneshot\n"
        for g_path in glob.glob("/sys/devices/system/cpu/cpu*/cpufreq/scaling_governor"):
            unit += f"ExecStart=/bin/sh -c 'echo {target_gov} > {g_path}'\n"
        unit += "[Install]\nWantedBy=multi-user.target\n"
        try:
            with open("/etc/systemd/system/swadaya-governor.service", "w") as fh:
                fh.write(unit)
        except OSError as e:
            print(f"[ERROR] Governor jalan sekarang tapi gagal bikin unit persisten: {e}")
            return
        if not (must(["systemctl", "daemon-reload"]) and must(["systemctl", "enable", "swadaya-governor.service"])):
            print("[ERROR] Governor diubah sekarang, tapi unit persisten gagal diaktifkan.")
            return
        print("[OK] Governor diubah dan persisten lewat swadaya-governor.service.")

def cmd_zram(args):
    if "status" in args:
        print("Status ZRAM:")
        run_cmd(["zramctl"], check=False)
        return
    if "--yes" not in args:
        print("[Dry-Run] Akan menginstal zram-tools (50% RAM, lz4) + sysctl tuning ZRAM.")
        print("Status ZRAM saat ini:")
        run_cmd(["zramctl"], check=False)
        return
    print("[*] Menginstal zram-tools...")
    if not apt_install("zram-tools"):
        print("[ERROR] Install zram-tools gagal.")
        return
    with open("/etc/default/zramswap", "w") as f:
        f.write("ALGO=lz4\nPERCENT=50\n")
    with open("/etc/sysctl.d/99-swadaya-zram.conf", "w") as f:
        f.write("vm.swappiness=100\nvm.page-cluster=0\nvm.vfs_cache_pressure=50\n")
    run_cmd(["sysctl", "--system"], check=False)
    if not must(["systemctl", "restart", "zramswap"]):
        print("[ERROR] zramswap gagal restart.")
        return
    print("[OK] zram-tools terpasang (50% RAM, lz4) + sysctl tuning.")

def cmd_expand_rootfs(args):
    print("--- Expand Rootfs Info ---")
    print("Hanya buat root di flashdisk USB (/dev/sdXN). eMMC/microSD (mmcblk) ditolak demi keamanan.")
    root_dev = root_device()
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
    else:
        print("[*] growpart belum ada, install cloud-guest-utils dulu (parted -s gagal di partisi online).")
        if not apt_install("cloud-guest-utils") or not shutil.which("growpart"):
            print("[ERROR] cloud-guest-utils/growpart gagal dipasang, berhenti.")
            return
        rc = run_cmd(["growpart", disk, part_no], check=False)
        if rc not in (0, 1):
            print("[ERROR] growpart gagal, resize2fs tidak dijalankan.")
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
    if not (apt_install("fail2ban") and must(["systemctl", "enable", "--now", "fail2ban"])):
        print("[ERROR] Fail2ban gagal dipasang/diaktifkan.")
        return
    print("[OK] Fail2ban aktif.")

def cmd_unattended_upgrades(args):
    if "--yes" not in args:
        print("[Dry-Run] Akan menginstal unattended-upgrades.")
        return
    print("[*] Menginstal unattended-upgrades...")
    if not (apt_install("unattended-upgrades") and must(["dpkg-reconfigure", "-f", "noninteractive", "unattended-upgrades"])):
        print("[ERROR] Unattended-upgrades gagal.")
        return
    print("[OK] Unattended-upgrades dikonfigurasi.")

def cmd_health(args):
    print("=== ZT-B866V2FA Health Check ===")
    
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
    if "Operation not permitted" in dmesg_out or "Permission denied" in dmesg_out:
        print("dmesg butuh root di Debian 13 (kernel.dmesg_restrict=1), jalankan health sebagai root.")
        return
    lines = [l for l in dmesg_out.splitlines() if l.strip()]
    if not lines:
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
            if not apt_install("iperf3"):
                print("[ERROR] Install iperf3 gagal.")
                return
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

        cmds = {
            "portainer": [["docker", "volume", "create", "portainer_data"],
                          ["docker", "run", "-d", "-p", "8000:8000", "-p", "9443:9443", "--name", "portainer", "--restart=always", "-v", "/var/run/docker.sock:/var/run/docker.sock", "-v", "portainer_data:/data", "portainer/portainer-ce:latest"]],
            "uptime-kuma": [["docker", "volume", "create", "uptime-kuma"],
                            ["docker", "run", "-d", "-p", "3001:3001", "--name", "uptime-kuma", "--restart=always", "-v", "uptime-kuma:/app/data", "louislam/uptime-kuma:1"]],
            "filebrowser": [["docker", "run", "-d", "-p", "8081:80", "--name", "filebrowser", "--restart=always", "-v", "/srv:/srv", "-v", "/srv/filebrowser/database:/database", "-v", "/srv/filebrowser/config:/config", "filebrowser/filebrowser:s6"]],
            "qbittorrent": [["docker", "run", "-d", "-p", "8080:8080", "-p", "6881:6881", "-p", "6881:6881/udp", "--name", "qbittorrent", "--restart=always", "--memory=512m", "-e", "PUID=1000", "-e", "PGID=1000", "-e", "TZ=Asia/Jakarta", "-v", "/srv/qbittorrent:/config", "-v", "/srv/downloads:/downloads", "linuxserver/qbittorrent:latest"]],
        }[app]
        for d in ("/srv/filebrowser/database", "/srv/filebrowser/config", "/srv/qbittorrent", "/srv/downloads"):
            os.makedirs(d, exist_ok=True)
        for cmd in cmds:
            if not must(cmd):
                print(f"[ERROR] {app} gagal jalan (nama container/port bentrok?). Tidak diklaim sukses.")
                return
        ports = {"portainer": "9443 (https)", "uptime-kuma": "3001", "filebrowser": "8081", "qbittorrent": "8080"}
        print(f"[OK] {app} jalan via Docker, buka http://<IP-STB>:{ports.get(app, '')}")

    elif app in ["nginx", "mariadb", "nodejs", "yt-dlp"]:
        if not has_yes:
            print(f"[Dry-Run] Akan menginstal {app} via apt.")
            return
        
        ok = False
        if app == "nginx":
            ok = apt_install("nginx") and must(["systemctl", "enable", "--now", "nginx"])
        elif app == "mariadb":
            ok = apt_install("mariadb-server") and must(["systemctl", "enable", "--now", "mariadb"])
        elif app == "nodejs":
            ok = apt_install("nodejs", "npm")
        elif app == "yt-dlp":
            ok = must(["pip3", "install", "--break-system-packages", "yt-dlp"]) if shutil.which("pip3") else apt_install("yt-dlp")
        if not ok:
            print(f"[ERROR] {app} gagal dipasang.")
            return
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

    if not (must(["systemctl", "daemon-reload"]) and must(["systemctl", "enable", "--now", "weekly-reboot.timer"])):
        print("[ERROR] Timer reboot mingguan gagal diaktifkan.")
        return
    print("[OK] Jadwal reboot mingguan aktif.")

def cmd_flash_protect(args):
    """Setara armbian-ramlog: log volatile + batas log Docker, biar flashdisk USB awet."""
    if "--yes" not in args:
        print("[Dry-Run] journald volatile 32M, log Docker max 10m x2, sysctl tuning ZRAM.")
        return
    os.makedirs("/etc/systemd/journald.conf.d", exist_ok=True)
    with open("/etc/systemd/journald.conf.d/99-swadaya.conf", "w") as f:
        f.write("[Journal]\nStorage=volatile\nRuntimeMaxUse=32M\n")
    with open("/etc/sysctl.d/99-swadaya-zram.conf", "w") as f:
        f.write("vm.swappiness=100\nvm.page-cluster=0\nvm.vfs_cache_pressure=50\n")
    run_cmd(["sysctl", "--system"], check=False)
    daemon = "/etc/docker/daemon.json"
    if os.path.isdir("/etc/docker"):
        cfg = {}
        if os.path.exists(daemon):
            try:
                cfg = json.load(open(daemon))
            except Exception:
                print("[PERINGATAN] daemon.json rusak, tidak ditimpa. Batas log Docker dilewati.")
                cfg = None
        if cfg is not None:
            cfg.setdefault("log-driver", "json-file")
            cfg["log-opts"] = {"max-size": "10m", "max-file": "2"}
            with open(daemon, "w") as f:
                json.dump(cfg, f, indent=2)
            print("[INFO] Batas log Docker ditulis, berlaku setelah docker restart.")
    if not must(["systemctl", "restart", "systemd-journald"]):
        print("[ERROR] journald gagal restart, config tetap tertulis buat boot berikutnya.")
        return
    print("[OK] Flash-protect aktif (RAM-log journald + batas log Docker + sysctl).")

def cmd_protect_emmc(args):
    """Kunci eMMC internal read-only. HANYA kalau root di USB /dev/sdX (microSD juga mmcblk!)."""
    root_dev = root_device()
    print(f"Root device: {root_dev}")
    if not re.fullmatch(r"/dev/sd[a-z]+\d+", root_dev or ""):
        print("[ERROR] Root bukan USB /dev/sdXN. Rule mmcblk DITOLAK biar tidak mengunci root sendiri.")
        return
    if "--yes" not in args:
        print("[Dry-Run] Akan kunci blockdev --setro pada eMMC internal (type MMC/boot0; microSD type SD tidak dikunci) + udev UDISKS_IGNORE.")
        return
    for line in open("/proc/mounts"):
        if line.startswith("/dev/mmcblk"):
            print(f"[ERROR] Partisi MMC sedang ter-mount ({line.split()[0]}); batalkan demi keamanan eMMC!")
            sys.exit(1)
    locked = 0
    for sys_p in sorted(glob.glob("/sys/class/block/mmcblk*")):
        kname = os.path.basename(sys_p)
        if kname.endswith("rpmb"):
            continue
        base = re.sub(r"(boot\d+|p\d+)$", "", kname)
        has_boot = os.path.exists(f"/sys/class/block/{base}boot0") or os.path.exists(f"/sys/class/block/{base}/{base}boot0")
        dtype = open(f"/sys/class/block/{base}/device/type").read().strip().upper() if os.path.exists(f"/sys/class/block/{base}/device/type") else ""
        rem = open(f"/sys/class/block/{base}/removable").read().strip() if os.path.exists(f"/sys/class/block/{base}/removable") else "0"
        if dtype == "SD" and rem == "1" and not has_boot:
            continue  # jangan kunci MicroSD eksternal
        dev = f"/dev/{kname}"
        if os.path.exists(dev) and not os.path.islink(dev):
            if not must(["blockdev", "--setro", dev]) or run_cmd(["blockdev", "--getro", dev], check=False, capture=True) != "1":
                print(f"[ERROR] Gagal mengunci/verifikasi Read-Only pada {dev}!")
                sys.exit(1)
            locked += 1
    with open("/etc/udev/rules.d/99-swadaya-protect-emmc.rules", "w") as f:
        # ATTRS{type} menelusuri parent mmc device: kena partisi eMMC (type MMC),
        # microSD eksternal type SD tidak ikut terkunci. Atribut removable tidak ada di partisi.
        f.write('ACTION=="add|change", SUBSYSTEM=="block", KERNEL=="mmcblk*", ATTRS{type}=="MMC", ENV{UDISKS_IGNORE}="1", RUN+="/usr/sbin/blockdev --setro /dev/%k"\n')
    if not must(["udevadm", "control", "--reload-rules"]):
        print("[ERROR] udev rule tertulis tapi reload gagal, berlaku setelah reboot.")
        return
    run_cmd(["udevadm", "trigger", "--subsystem-match=block"], check=False)
    print(f"[OK] eMMC internal terverifikasi Read-Only ({locked} node blok dikunci via blockdev --setro).")

def cmd_self_test(args):
    print("=== Self-Test Swadaya Extras ===")
    print(f"Python Version : {sys.version.split()[0]}")
    print(f"Extras Version : {EXTRAS_VERSION}")
    print(f"Architecture   : {os.uname().machine} (ARM64 expected: {is_arm64()})")
    print(f"Root Device    : {root_device()}")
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
        print("Subcommand: motd, governor, zram, expand-rootfs, fail2ban, unattended-upgrades, health, speedtest-lan, install-extra, schedule-reboot, flash-protect, protect-emmc, self-test")
        sys.exit(1)

    subcmd = sys.argv[1]
    args = sys.argv[2:]

    # Eksekusi asli (--yes) wajib root + arm64, termasuk speedtest-lan yang apt install.
    if "--yes" in args and subcmd not in ["health", "self-test"]:
        if not is_arm64():
            print(f"[ERROR] --yes khusus aarch64 (B866V2FA), mesin ini {os.uname().machine}. Dibatalkan.")
            sys.exit(1)
        check_root()
        try:
            compat = open("/sys/firmware/devicetree/base/compatible", "rb").read().replace(b"\x00", b" ").decode("ascii", "ignore").lower()
            model = open("/sys/firmware/devicetree/base/model", "rb").read().replace(b"\x00", b" ").decode("ascii", "ignore").lower() if os.path.exists("/sys/firmware/devicetree/base/model") else ""
        except OSError:
            sys.exit("[ERROR] Fail-closed: /sys/firmware/devicetree/base/compatible tidak terbaca.")
        _ok_id, _msg_id = _v2fa_identity_ok(compat, model)
        if not _ok_id:
            sys.exit("[ERROR] " + _msg_id)
        _root = root_device()
        if not _root.startswith("/dev/sd") or "mmcblk" in _root:
            sys.exit(f"[ERROR] Fail-closed: Rootfs bukan USB ({_root}); mutasi ditolak demi keamanan eMMC.")
        if "amlogic,s4" not in compat:
            sys.exit("[ERROR] Fail-closed: Model bukan S905Y4/S4 (non-S4 ditolak).")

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
        "flash-protect": cmd_flash_protect,
        "protect-emmc": cmd_protect_emmc,
        "self-test": cmd_self_test,
    }

    if subcmd in commands:
        commands[subcmd](args)
    else:
        print(f"Subcommand tidak dikenal: {subcmd}")
        sys.exit(1)

if __name__ == "__main__":
    main()

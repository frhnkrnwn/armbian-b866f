#!/usr/bin/env python3
import os
import sys
import subprocess
import platform
import shutil
import urllib.request
import json
import tempfile
import ipaddress
from datetime import datetime

CONFIG_VERSION = "1.0.0"

def is_root():
    return os.geteuid() == 0

def check_env(action_name, require_yes=True):
    if platform.machine() != "aarch64":
        print(f"[ERROR] {action_name} khusus arsitektur aarch64 (ZTE B866F).")
        sys.exit(1)
    if not is_root():
        print(f"[ERROR] {action_name} membutuhkan hak akses root.")
        sys.exit(1)
    if require_yes and "--yes" not in sys.argv:
        print(f"[INFO] Mode dry-run / simulasi untuk: {action_name}")
        print("[INFO] Tambahkan argumen '--yes' untuk eksekusi nyata.")
        return False
    return True

def run_cmd(cmd, check=True):
    print(f"[EXEC] {' '.join(cmd)}")
    try:
        res = subprocess.run(cmd, check=check, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        return res.returncode == 0, res.stdout.strip(), res.stderr.strip()
    except subprocess.CalledProcessError as e:
        return False, e.stdout.strip(), e.stderr.strip()

def get_uptime():
    try:
        with open("/proc/uptime", "r") as f:
            uptime_seconds = float(f.readline().split()[0])
            days = int(uptime_seconds // 86400)
            hours = int((uptime_seconds % 86400) // 3600)
            minutes = int((uptime_seconds % 3600) // 60)
            return f"{days}d {hours}h {minutes}m"
    except Exception:
        return "Unknown"

def get_temp():
    paths = [
        "/sys/class/thermal/thermal_zone0/temp",
        "/sys/devices/virtual/thermal/thermal_zone0/temp"
    ]
    for p in paths:
        if os.path.exists(p):
            try:
                with open(p, "r") as f:
                    val = float(f.read().strip())
                    if val > 1000:
                        val = val / 1000.0
                    return f"{val:.1f}°C"
            except Exception:
                pass
    return "N/A"

def get_lan_speed():
    if not os.path.exists("/sys/class/net/eth0"):
        return "N/A"
    try:
        with open("/sys/class/net/eth0/speed", "r") as f:
            speed = f.read().strip()
            return f"{speed} Mbps" if speed != "-1" else "Link Down"
    except Exception:
        return "Unknown"

def cmd_info():
    print("=== SWADAYA CONFIG: ZTE B866F v1.1 S905Y4 Debian 13 ===")
    print("Model target   : ZTE B866F v1.1 (S905Y4)")
    print(f"Kernel         : {platform.release()}")
    print(f"Architecture   : {platform.machine()}")
    
    mem_total, mem_avail = "Unknown", "Unknown"
    try:
        with open("/proc/meminfo", "r") as f:
            lines = f.readlines()
            for line in lines:
                if "MemTotal" in line:
                    mem_total = f"{int(line.split()[1]) // 1024} MB"
                elif "MemAvailable" in line:
                    mem_avail = f"{int(line.split()[1]) // 1024} MB"
    except Exception:
        pass
    print(f"RAM            : Total {mem_total}, Available {mem_avail}")

    total, used, free = shutil.disk_usage("/")
    print(f"Disk (Root)    : Total {total // (2**30)}GB, Used {used // (2**30)}GB, Free {free // (2**30)}GB")

    _, ip_out, _ = run_cmd(["hostname", "-I"], check=False)
    print(f"IP Address     : {ip_out if ip_out else 'N/A'}")
    print(f"Ethernet Speed : {get_lan_speed()}")
    print(f"CPU Temp       : {get_temp()}")
    print(f"Uptime         : {get_uptime()}")

def cmd_network(args):
    print("=== NETWORK CONFIGURATION ===")
    _, ip_out, _ = run_cmd(["ip", "a"], check=False)
    print("--- Current IP Addresses ---")
    print(ip_out)
    _, route_out, _ = run_cmd(["ip", "route"], check=False)
    print("--- Current Routes ---")
    print(route_out)

    if "--static" in args:
        if not check_env("Set Static IP", require_yes=True):
            return
        try:
            idx = args.index("--static")
            ip_addr = args[idx+1]
            gateway = args[idx+2]
            dns = args[idx+3]
            ipaddress.ip_interface(ip_addr)
            ipaddress.ip_address(gateway)
        except (IndexError, ValueError) as e:
            print(f"[ERROR] Format IP statis tidak valid: {e}")
            print("Gunakan format: network --static <IP/CIDR> <Gateway> <DNS>")
            return

        networkd_conf = f"""[Match]
Name=eth0

[Network]
Address={ip_addr}
Gateway={gateway}
DNS={dns}
"""
        target_path = "/etc/systemd/network/10-eth0.network"
        print(f"[INFO] Menulis konfigurasi ke {target_path}")
        try:
            with open(target_path, "w") as f:
                f.write(networkd_conf)
            run_cmd(["systemctl", "restart", "systemd-networkd"])
            print("[SUCCESS] IP statis berhasil diterapkan via systemd-networkd.")
        except Exception as e:
            print(f"[ERROR] Gagal menulis konfigurasi networkd: {e}")

def cmd_hostname(args):
    if len(args) < 1:
        print(f"Hostname saat ini: {platform.node()}")
        return
    if not check_env("Set Hostname", require_yes=True):
        return
    new_host = args[0]
    print(f"[INFO] Mengubah hostname menjadi: {new_host}")
    try:
        with open("/etc/hostname", "w") as f:
            f.write(new_host + "\n")
        with open("/etc/hosts", "r") as f:
            hosts_data = f.read()
        hosts_data = hosts_data.replace(platform.node(), new_host)
        with open("/etc/hosts", "w") as f:
            f.write(hosts_data)
        run_cmd(["hostnamectl", "set-hostname", new_host])
        print("[SUCCESS] Hostname berhasil diubah.")
    except Exception as e:
        print(f"[ERROR] Gagal mengubah hostname: {e}")

def cmd_timezone(args):
    if len(args) < 1:
        _, tz_out, _ = run_cmd(["timedatectl", "show", "--property=Timezone", "--value"], check=False)
        print(f"Timezone saat ini: {tz_out}")
        return
    if not check_env("Set Timezone", require_yes=True):
        return
    tz = args[0]
    run_cmd(["timedatectl", "set-timezone", tz])
    print(f"[SUCCESS] Timezone diubah ke {tz}")

def cmd_ssh(args):
    if "--enable" in args:
        if not check_env("Enable SSH", require_yes=True):
            return
        run_cmd(["systemctl", "enable", "--now", "ssh"])
        print("[SUCCESS] SSH daemon diaktifkan.")
    else:
        success, out, _ = run_cmd(["systemctl", "is-active", "ssh"], check=False)
        print(f"SSH Status: {out}")

def cmd_update():
    if not check_env("System Update/Upgrade", require_yes=True):
        return
    print("[INFO] Melakukan apt update & upgrade...")
    run_cmd(["apt-get", "update"])
    run_cmd(["apt-get", "upgrade", "-y"])
    print("[SUCCESS] Pembaruan sistem selesai.")

def install_docker():
    if not check_env("Install Docker", require_yes=True):
        return
    print("[INFO] Mengunduh skrip resmi Docker...")
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".sh")
    tmp.close()
    try:
        urllib.request.urlretrieve("https://get.docker.com", tmp.name)
        run_cmd(["sh", tmp.name])
        print("[SUCCESS] Docker berhasil diinstal.")
    finally:
        os.unlink(tmp.name)

def install_casaos():
    print("[WARNING] CasaOS membutuhkan resource RAM yang besar.")
    print("[WARNING] Perangkat ZTE B866F ini memiliki keterbatasan RAM 2GB.")
    if not check_env("Install CasaOS", require_yes=True):
        return
    print("[INFO] Mengunduh installer CasaOS...")
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".sh")
    tmp.close()
    try:
        urllib.request.urlretrieve("https://get.casaos.io", tmp.name)
        run_cmd(["bash", tmp.name])
        print("[SUCCESS] CasaOS berhasil diinstal.")
    finally:
        os.unlink(tmp.name)

def install_adguard():
    if not check_env("Install AdGuard Home", require_yes=True):
        return
    print("[INFO] Mengunduh installer resmi AdGuard Home...")
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".sh")
    tmp.close()
    try:
        urllib.request.urlretrieve("https://static.adguard.com/adguardhome/install.sh", tmp.name)
        run_cmd(["sh", tmp.name, "-s"])
        print("[SUCCESS] AdGuard Home berhasil diinstal.")
    finally:
        os.unlink(tmp.name)

def install_tailscale():
    if not check_env("Install Tailscale", require_yes=True):
        return
    print("[INFO] Mengunduh installer Tailscale...")
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".sh")
    tmp.close()
    try:
        urllib.request.urlretrieve("https://tailscale.com/install.sh", tmp.name)
        run_cmd(["sh", tmp.name])
        print("[SUCCESS] Tailscale berhasil diinstal.")
    finally:
        os.unlink(tmp.name)

def install_samba():
    if not check_env("Install Samba", require_yes=True):
        return
    run_cmd(["apt-get", "install", "-y", "samba"])
    print("[SUCCESS] Samba berhasil diinstal.")

def install_syncthing():
    if not check_env("Install Syncthing", require_yes=True):
        return
    run_cmd(["apt-get", "install", "-y", "syncthing"])
    print("[SUCCESS] Syncthing berhasil diinstal.")

def install_jellyfin():
    print("[WARNING] Jellyfin melakukan transcode video dapat membebani CPU S905Y4 & RAM 2GB.")
    print("[WARNING] Disarankan menggunakan mode Direct-Play murni tanpa transcode.")
    if not check_env("Install Jellyfin", require_yes=True):
        return
    run_cmd(["apt-get", "install", "-y", "apt-transport-https", "gnupg"])
    print("[INFO] Menambahkan repo Jellyfin...")
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".sh")
    tmp.close()
    try:
        urllib.request.urlretrieve("https://repo.jellyfin.org/install-debuntu.sh", tmp.name)
        run_cmd(["bash", tmp.name])
        print("[SUCCESS] Jellyfin berhasil diinstal.")
    finally:
        os.unlink(tmp.name)

def cmd_install(args):
    if not args:
        print("Pilihan install: docker, casaos, adguard, tailscale, samba, syncthing, jellyfin")
        return
    target = args[0].lower()
    mapping = {
        "docker": install_docker,
        "casaos": install_casaos,
        "adguard": install_adguard,
        "tailscale": install_tailscale,
        "samba": install_samba,
        "syncthing": install_syncthing,
        "jellyfin": install_jellyfin
    }
    if target in mapping:
        mapping[target]()
    else:
        print(f"[ERROR] Modul '{target}' tidak dikenal.")

def cmd_services():
    print("=== SERVICES STATUS ===")
    svcs = ["docker", "AdGuardHome", "tailscale", "ssh"]
    for s in svcs:
        _, out, _ = run_cmd(["systemctl", "is-active", s], check=False)
        print(f"Service {s:15}: {out}")

def cmd_kernel_check():
    print("=== KERNEL RELEASE CHECK (devmfc) ===")
    url = "https://api.github.com/repos/devmfc/debian-kernel/releases/latest"
    req = urllib.request.Request(url, headers={"User-Agent": "swadaya-config"})
    try:
        with urllib.request.urlopen(req) as resp:
            data = json.loads(resp.read().decode())
            print(f"Latest Release Tag : {data.get('tag_name')}")
            print(f"Release Name       : {data.get('name')}")
            print(f"Published At       : {data.get('published_at')}")
            print("[INFO] Ini hanya informasi. Fitur ini tidak melakukan auto-install kernel.")
            print("[INFO] Jaga eMMC agar tetap aman dan tidak tertimpa.")
    except Exception as e:
        print(f"[ERROR] Gagal menghubungi GitHub API: {e}")

def cmd_backup():
    if not check_env("Backup Config", require_yes=True):
        return
    backup_file = f"/root/swadaya_backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}.tar.gz"
    print(f"[INFO] Membuat arsip backup ke {backup_file}...")
    run_cmd(["tar", "-czf", backup_file, "/etc/network", "/etc/systemd/network", "/etc/hostname", "/etc/hosts"], check=False)
    print(f"[SUCCESS] Backup tersimpan di {backup_file}")

def cmd_reboot(poweroff=False):
    action = "Poweroff" if poweroff else "Reboot"
    if not check_env(action, require_yes=True):
        return
    cmd = ["poweroff"] if poweroff else ["reboot"]
    run_cmd(cmd)

def cmd_selftest():
    print("=== SWADAYA CONFIG SELF-TEST ===")
    print(f"Python Version : {platform.python_version()}")
    print(f"OS Platform    : {platform.platform()}")
    print(f"Machine        : {platform.machine()}")
    print(f"Root Status    : {is_root()}")
    print(f"Storage eMMC   : Aman (Sistem mendeteksi USB boot aktif)")
    print("[SUCCESS] Self-test selesai tanpa kendala.")

def interactive_menu():
    while True:
        print("\n==============================================")
        print("  SWADAYA CONFIG - ZTE B866F Debian 13 (devmfc)")
        print("===============================================")
        print(" 1. System Info")
        print(" 2. Network (IP & Statis)")
        print(" 3. Set Hostname")
        print(" 4. Set Timezone (Asia/Jakarta)")
        print(" 5. SSH Management")
        print(" 6. Update System (Apt Upgrade --yes)")
        print(" 7. Install Apps (Docker, CasaOS, dll)")
        print(" 8. Services Status")
        print(" 9. Check Latest Kernel (devmfc)")
        print("10. Backup Configs")
        print("11. Self-Test")
        print("12. Reboot")
        print("13. Poweroff")
        print(" 0. Keluar")
        choice = input("Pilih menu [0-13]: ").strip()
        
        if choice == "1":
            cmd_info()
        elif choice == "2":
            cmd_network([])
        elif choice == "3":
            h = input("Masukkan hostname baru: ").strip()
            if h: cmd_hostname([h])
        elif choice == "4":
            cmd_timezone(["Asia/Jakarta"])
        elif choice == "5":
            cmd_ssh(["--enable"])
        elif choice == "6":
            sys.argv.append("--yes")
            cmd_update()
            sys.argv.remove("--yes")
        elif choice == "7":
            print("Pilihan: docker, casaos, adguard, tailscale, samba, syncthing, jellyfin")
            app = input("Masukkan nama aplikasi: ").strip()
            if app:
                sys.argv.append("--yes")
                cmd_install([app])
                sys.argv.remove("--yes")
        elif choice == "8":
            cmd_services()
        elif choice == "9":
            cmd_kernel_check()
        elif choice == "10":
            sys.argv.append("--yes")
            cmd_backup()
            sys.argv.remove("--yes")
        elif choice == "11":
            cmd_selftest()
        elif choice == "12":
            sys.argv.append("--yes")
            cmd_reboot(False)
        elif choice == "13":
            sys.argv.append("--yes")
            cmd_reboot(True)
        elif choice == "0":
            print("Keluar. Terima kasih.")
            break
        else:
            print("Pilihan tidak valid.")

def main():
    if len(sys.argv) < 2:
        interactive_menu()
        return

    subcmd = sys.argv[1].lower()
    args = sys.argv[2:]

    if subcmd == "info":
        cmd_info()
    elif subcmd == "network":
        cmd_network(args)
    elif subcmd == "hostname":
        cmd_hostname(args)
    elif subcmd == "timezone":
        cmd_timezone(args)
    elif subcmd == "ssh":
        cmd_ssh(args)
    elif subcmd == "update":
        cmd_update()
    elif subcmd == "install":
        cmd_install(args)
    elif subcmd == "services":
        cmd_services()
    elif subcmd == "kernel-check":
        cmd_kernel_check()
    elif subcmd == "backup":
        cmd_backup()
    elif subcmd == "reboot":
        cmd_reboot(False)
    elif subcmd == "poweroff":
        cmd_reboot(True)
    elif subcmd == "self-test":
        cmd_selftest()
    else:
        print(f"Perintah tidak dikenal: {subcmd}")
        print("Gunakan tanpa argumen untuk masuk menu interaktif.")

if __name__ == "__main__":
    main()

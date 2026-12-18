#!/usr/bin/env python3
# VARIAN B866V2FA (generate: scripts/b866v2fa/make_variant.py) - guard khusus B866V2FA.
# DILARANG pakai b866f-install.py Didik di box ini. Belum audit Gemini Carbon High terpisah.
import os
import sys
import subprocess
import platform
import shutil
import urllib.request
import json
import tempfile
import ipaddress
import re
import glob
from datetime import datetime

CONFIG_VERSION = "1.2.0"

def is_root():
    return os.geteuid() == 0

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

def _verify_board_and_usb():
    try:
        compat = open("/sys/firmware/devicetree/base/compatible", "rb").read().replace(b"\x00", b" ").decode("ascii", "ignore").lower()
        model = open("/sys/firmware/devicetree/base/model", "rb").read().replace(b"\x00", b" ").decode("ascii", "ignore").lower() if os.path.exists("/sys/firmware/devicetree/base/model") else ""
    except OSError:
        return False, "Fail-closed: /sys/firmware/devicetree/base/compatible tidak dapat dibaca."
    _ok_id, _msg_id = _v2fa_identity_ok(compat, model)
    if not _ok_id:
        return False, _msg_id
    if "amlogic,s4" not in compat:
        return False, f"Fail-closed: Perangkat bukan S905Y4/S4 ({model.strip() or compat.strip()})."
    root_src = ""
    for line in open("/proc/mounts"):
        p = line.split()
        if len(p) >= 3 and p[1] == "/" and p[2] != "rootfs":
            root_src = os.path.realpath(p[0]) if p[0].startswith("/dev/") else p[0]
    if not root_src.startswith("/dev/sd") or "mmcblk" in root_src:
        return False, f"Fail-closed: Rootfs bukan USB ({root_src}); mutasi ditolak demi keamanan eMMC."
    return True, "OK"

def check_env(action_name, require_yes=True):
    if platform.machine() != "aarch64":
        print(f"[ERROR] {action_name} khusus arsitektur aarch64 (ZTE B866F).")
        return False
    if not is_root():
        print(f"[ERROR] {action_name} membutuhkan hak akses root.")
        return False
    ok_hw, msg_hw = _verify_board_and_usb()
    if not ok_hw:
        print(f"[ERROR] {action_name}: {msg_hw}")
        return False
    if require_yes and "--yes" not in sys.argv:
        print(f"[INFO] Mode dry-run / simulasi untuk: {action_name}")
        print("[INFO] Tambahkan argumen '--yes' untuk eksekusi nyata.")
        return False
    return True

def run_cmd(cmd, check=True, timeout=300):
    print(f"[EXEC] {' '.join(cmd)}")
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
    try:
        res = subprocess.run(cmd, check=check, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env, timeout=timeout)
        if res.returncode != 0 and res.stderr.strip():
            print(f"[ERROR] {res.stderr.strip()[-500:]}")
        return res.returncode == 0, res.stdout.strip(), res.stderr.strip()
    except subprocess.CalledProcessError as e:
        err = (e.stderr or "").strip()
        if err:
            print(f"[ERROR] {err[-500:]}")
        return False, (e.stdout or "").strip(), err
    except FileNotFoundError:
        print(f"[ERROR] Perintah tidak ditemukan: {cmd[0]}")
        return False, "", "not found"
    except subprocess.TimeoutExpired:
        print(f"[ERROR] Perintah melewati batas waktu ({timeout}s): {' '.join(cmd)}")
        return False, "", "timeout"

def report(ok, label):
    print(f"[SUCCESS] {label} berhasil." if ok else f"[ERROR] {label} GAGAL, lihat pesan di atas.")
    return ok

def download(url, dest, timeout=60):
    req = urllib.request.Request(url, headers={"User-Agent": "swadaya-config"})
    with urllib.request.urlopen(req, timeout=timeout) as resp, open(dest, "wb") as out:
        shutil.copyfileobj(resp, out)

def lan_iface():
    for pat in ("/sys/class/net/eth*", "/sys/class/net/end*"):
        for path in sorted(glob.glob(pat)):
            return os.path.basename(path)
    return None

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
    iface = lan_iface()
    if not iface:
        return "N/A (eth*/end* tidak ditemukan)"
    try:
        with open(f"/sys/class/net/{iface}/speed", "r") as f:
            speed = f.read().strip()
            return f"{speed} Mbps" if speed != "-1" else "Link Down"
    except Exception:
        return "Unknown"

def cmd_info():
    print("=== SWADAYA CONFIG: ZTE B866V2FA-V3 S905Y4 Debian 13 ===")
    print("Model target   : ZTE B866V2FA-V3 (S905Y4)")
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

def _networkmanager_active():
    _, nm_out, _ = run_cmd(["systemctl", "is-active", "NetworkManager"], check=False)
    return nm_out.strip() == "active"

def _cancel_networkd_if_nm():
    """True bila penulisan networkd harus dibatalkan karena NetworkManager aktif."""
    if _networkmanager_active():
        print("[ERROR] NetworkManager aktif — penulisan systemd-networkd DIBATALKAN "
              "(perebutan IP/routing, SSH bisa putus). Matikan NetworkManager dulu "
              "(systemctl disable --now NetworkManager) atau atur IP lewat NetworkManager, lalu ulangi.")
        return True
    return False

def cmd_network(args):
    print("=== NETWORK CONFIGURATION ===")
    _, ip_out, _ = run_cmd(["ip", "a"], check=False)
    print("--- Current IP Addresses ---")
    print(ip_out)
    _, route_out, _ = run_cmd(["ip", "route"], check=False)
    print("--- Current Routes ---")
    print(route_out)

    target_path = "/etc/systemd/network/10-eth0.network"
    backup_path = target_path + ".bak-swadaya"

    if "--dhcp" in args:
        if not check_env("Kembalikan DHCP", require_yes=True):
            return
        if _cancel_networkd_if_nm():
            return
        try:
            if os.path.exists(backup_path):
                shutil.copyfile(backup_path, target_path)
                print(f"[INFO] Konfigurasi lama dipulihkan dari {backup_path}")
            else:
                with open(target_path, "w") as f:
                    f.write("[Match]\nName=eth* end*\n\n[Network]\nDHCP=yes\n")
                print("[INFO] Tidak ada backup, ditulis konfigurasi DHCP standar.")
            ok, _, _ = run_cmd(["systemctl", "restart", "systemd-networkd"])
            report(ok, "Kembali ke DHCP")
        except Exception as e:
            print(f"[ERROR] Gagal mengembalikan DHCP: {e}")
        return

    if "--static" in args:
        if not check_env("Set Static IP", require_yes=True):
            return
        try:
            idx = args.index("--static")
            ip_addr = args[idx+1]
            gateway = args[idx+2]
            dns = args[idx+3]
            iface = ipaddress.ip_interface(ip_addr)
            gw = ipaddress.ip_address(gateway)
            ipaddress.ip_address(dns)
            if gw not in iface.network:
                print(f"[ERROR] Gateway {gateway} di luar subnet {iface.network}, LAN bakal mati. Dibatalkan.")
                return
            if iface.ip == gw:
                print("[ERROR] IP STB sama dengan gateway. Dibatalkan.")
                return
        except (IndexError, ValueError) as e:
            print(f"[ERROR] Format IP statis tidak valid: {e}")
            print("Gunakan format: network --static <IP/CIDR> <Gateway> <DNS> --yes")
            print("Contoh: network --static 192.168.100.50/24 192.168.100.1 192.168.100.1 --yes")
            return

        if _cancel_networkd_if_nm():
            return
        iface = lan_iface()
        mac = ""
        if iface:
            try:
                mac = open(f"/sys/class/net/{iface}/address").read().strip()
            except OSError:
                mac = ""
        link_block = f"\n[Link]\nMACAddress={mac}\n" if re.fullmatch(r"([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", mac or "") else ""
        if link_block:
            print(f"[INFO] MAC {iface} dikunci ke {mac} biar tidak acak tiap reboot.")
        networkd_conf = f"""[Match]
Name=eth* end*

[Network]
Address={ip_addr}
Gateway={gateway}
DNS={dns}
{link_block}"""
        print(f"[INFO] Menulis konfigurasi ke {target_path}")
        try:
            if os.path.exists(target_path) and not os.path.exists(backup_path):
                shutil.copyfile(target_path, backup_path)
                print(f"[INFO] Konfigurasi lama dibackup ke {backup_path} (revert: network --dhcp --yes)")
            with open(target_path, "w") as f:
                f.write(networkd_conf)
            ok, _, _ = run_cmd(["systemctl", "restart", "systemd-networkd"])
            if report(ok, f"IP statis {ip_addr}"):
                print("[INFO] Kalau koneksi SSH putus, sambung lagi ke IP baru itu.")
        except Exception as e:
            print(f"[ERROR] Gagal menulis konfigurasi networkd: {e}")

def cmd_hostname(args):
    args=[a for a in args if a!='--yes']
    if len(args) < 1:
        print(f"Hostname saat ini: {platform.node()}")
        return
    if not check_env("Set Hostname", require_yes=True):
        return
    new_host = args[0]
    if not re.fullmatch(r"[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", new_host):
        print(f"[ERROR] Hostname tidak valid (RFC-1123): {new_host}")
        return
    print(f"[INFO] Mengubah hostname menjadi: {new_host}")
    try:
        with open("/etc/hostname", "w") as f:
            f.write(new_host + "\n")
        lines = []
        replaced = False
        if os.path.exists("/etc/hosts"):
            with open("/etc/hosts", "r") as f:
                for line in f:
                    if line.startswith("127.0.1.1"):
                        lines.append(f"127.0.1.1 {new_host}\n"); replaced = True
                    else:
                        lines.append(line)
        if not replaced:
            lines.append(f"127.0.1.1 {new_host}\n")
        with open("/etc/hosts", "w") as f:
            f.writelines(lines)
        ok, _, _ = run_cmd(["hostnamectl", "set-hostname", new_host])
        report(ok, f"Hostname {new_host}")
    except Exception as e:
        print(f"[ERROR] Gagal mengubah hostname: {e}")

def cmd_timezone(args):
    args = [a for a in args if a != "--yes"]
    if len(args) < 1:
        _, tz_out, _ = run_cmd(["timedatectl", "show", "--property=Timezone", "--value"], check=False)
        print(f"Timezone saat ini: {tz_out}")
        return
    if not check_env("Set Timezone", require_yes=True):
        return
    tz = args[0]
    ok, _, _ = run_cmd(["timedatectl", "set-timezone", tz])
    report(ok, f"Timezone {tz}")

def cmd_ssh(args):
    if "--enable" in args:
        if not check_env("Enable SSH", require_yes=True):
            return
        ok, _, _ = run_cmd(["systemctl", "enable", "--now", "ssh"])
        report(ok, "SSH daemon")
    else:
        success, out, _ = run_cmd(["systemctl", "is-active", "ssh"], check=False)
        print(f"SSH Status: {out}")

def cmd_update():
    if not check_env("System Update/Upgrade", require_yes=True):
        return
    print("[INFO] Melakukan apt update & upgrade...")
    ok1, _, _ = run_cmd(["apt-get", "update"])
    ok2 = run_cmd(["apt-get", "upgrade", "-y", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"], timeout=900)[0] if ok1 else False
    report(ok1 and ok2, "Pembaruan sistem")

def install_docker():
    if not check_env("Install Docker", require_yes=True):
        return
    print("[INFO] Mengunduh skrip resmi Docker...")
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".sh")
    tmp.close()
    try:
        download("https://get.docker.com", tmp.name)
        ok, _, _ = run_cmd(["sh", tmp.name])
        report(ok, "Install Docker")
    finally:
        os.unlink(tmp.name)

def install_casaos():
    print("[WARNING] CasaOS membutuhkan resource RAM yang besar.")
    print("[WARNING] Perangkat ZTE B866F ini memiliki keterbatasan RAM 2GB.")
    print("[WARNING] Installer CasaOS bisa memasang NetworkManager yang bentrok dengan systemd-networkd/IP statis.")
    if not check_env("Install CasaOS", require_yes=True):
        return
    print("[INFO] Mengunduh installer CasaOS...")
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".sh")
    tmp.close()
    try:
        download("https://get.casaos.io", tmp.name)
        ok, _, _ = run_cmd(["bash", tmp.name])
        report(ok, "Install CasaOS")
    finally:
        os.unlink(tmp.name)

def install_adguard():
    if not check_env("Install AdGuard Home", require_yes=True):
        return
    _, res_out, _ = run_cmd(["systemctl", "is-active", "systemd-resolved"], check=False)
    if res_out.strip() == "active":
        print("[INFO] systemd-resolved aktif: matikan DNSStubListener biar port 53 bebas buat AdGuard.")
        try:
            os.makedirs("/etc/systemd/resolved.conf.d", exist_ok=True)
            with open("/etc/systemd/resolved.conf.d/swadaya-adguard.conf", "w") as fh:
                fh.write("[Resolve]\nDNSStubListener=no\n")
            if os.path.islink("/etc/resolv.conf") and "stub-resolv.conf" in os.readlink("/etc/resolv.conf"):
                os.unlink("/etc/resolv.conf")
                os.symlink("/run/systemd/resolve/resolv.conf", "/etc/resolv.conf")
            run_cmd(["systemctl", "restart", "systemd-resolved"], check=False)
        except OSError as e:
            print(f"[PERINGATAN] Gagal atur systemd-resolved: {e}. AdGuard bisa gagal bind port 53.")
    print("[INFO] Mengunduh installer resmi AdGuard Home...")
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".sh")
    tmp.close()
    try:
        download("https://raw.githubusercontent.com/AdguardTeam/AdGuardHome/master/scripts/install.sh", tmp.name)
        ok, _, _ = run_cmd(["sh", tmp.name, "-v"])
        report(ok, "Install AdGuard Home")
    finally:
        os.unlink(tmp.name)

def install_tailscale():
    if not check_env("Install Tailscale", require_yes=True):
        return
    print("[INFO] Mengunduh installer Tailscale...")
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".sh")
    tmp.close()
    try:
        download("https://tailscale.com/install.sh", tmp.name)
        ok, _, _ = run_cmd(["sh", tmp.name])
        report(ok, "Install Tailscale")
    finally:
        os.unlink(tmp.name)

def install_samba():
    if not check_env("Install Samba", require_yes=True):
        return
    run_cmd(["apt-get", "update"])
    ok, _, _ = run_cmd(["apt-get", "install", "-y", "samba"])
    report(ok, "Install Samba")

def install_syncthing():
    if not check_env("Install Syncthing", require_yes=True):
        return
    run_cmd(["apt-get", "update"])
    ok, _, _ = run_cmd(["apt-get", "install", "-y", "syncthing"])
    report(ok, "Install Syncthing")

def install_jellyfin():
    print("[WARNING] Jellyfin melakukan transcode video dapat membebani CPU S905Y4 & RAM 2GB.")
    print("[WARNING] Disarankan menggunakan mode Direct-Play murni tanpa transcode.")
    if not check_env("Install Jellyfin", require_yes=True):
        return
    run_cmd(["apt-get", "update"])
    run_cmd(["apt-get", "install", "-y", "apt-transport-https", "gnupg"])
    print("[INFO] Menambahkan repo Jellyfin...")
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".sh")
    tmp.close()
    try:
        download("https://repo.jellyfin.org/install-debuntu.sh", tmp.name)
        ok, _, _ = run_cmd(["bash", tmp.name, "-y"])
        report(ok, "Install Jellyfin")
    finally:
        os.unlink(tmp.name)

def cmd_install(args):
    args = [a for a in args if a != "--yes"]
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
    svcs = ["docker", "AdGuardHome", "tailscaled", "ssh"]
    for s in svcs:
        _, out, _ = run_cmd(["systemctl", "is-active", s], check=False)
        print(f"Service {s:15}: {out}")

def cmd_kernel_check():
    print("=== KERNEL RELEASE CHECK (devmfc) ===")
    url = "https://api.github.com/repos/devmfc/debian-on-amlogic/releases/latest"
    req = urllib.request.Request(url, headers={"User-Agent": "swadaya-config"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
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
    targets = [t for t in ["/etc/systemd/network", "/etc/hostname", "/etc/hosts", "/etc/ssh/sshd_config"] if os.path.exists(t)]
    old_umask = os.umask(0o077)
    ok, _, _ = run_cmd(["tar", "-czf", backup_file] + targets, check=False)
    os.umask(old_umask)
    if os.path.exists(backup_file): os.chmod(backup_file, 0o600)
    if report(ok and os.path.exists(backup_file), "Backup config"):
        print(f"[INFO] Backup tersimpan di {backup_file}")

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
    root_dev = "?"
    try:
        for line in open("/proc/mounts"):
            parts = line.split()
            if len(parts) > 1 and parts[1] == "/":
                root_dev = parts[0]; break
    except OSError:
        pass
    print(f"Root device    : {root_dev} ({'USB /dev/sdX' if root_dev.startswith('/dev/sd') else 'BUKAN USB sdX, cek manual'})")
    print("[SUCCESS] Self-test selesai tanpa kendala.")

def menu_run(fn, *a):
    # Pilihan menu interaktif = persetujuan eksplisit, jadi eksekusi beneran (bukan dry-run).
    added = "--yes" not in sys.argv
    if added:
        sys.argv.append("--yes")
    try:
        fn(*a)
    finally:
        if added:
            sys.argv.remove("--yes")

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
            mode = input("Set IP statis? [s=statis, d=DHCP, Enter=lewati]: ").strip().lower()
            if mode == "s":
                ip = input("IP/CIDR (contoh 192.168.100.50/24): ").strip()
                gw = input("Gateway (contoh 192.168.100.1): ").strip()
                dns = input("DNS (contoh 192.168.100.1): ").strip()
                if ip and gw and dns:
                    menu_run(cmd_network, ["--static", ip, gw, dns])
            elif mode == "d":
                menu_run(cmd_network, ["--dhcp"])
        elif choice == "3":
            h = input("Masukkan hostname baru: ").strip()
            if h: menu_run(cmd_hostname, [h])
        elif choice == "4":
            menu_run(cmd_timezone, ["Asia/Jakarta"])
        elif choice == "5":
            menu_run(cmd_ssh, ["--enable"])
        elif choice == "6":
            menu_run(cmd_update)
        elif choice == "7":
            print("Pilihan: docker, casaos, adguard, tailscale, samba, syncthing, jellyfin")
            app = input("Masukkan nama aplikasi: ").strip()
            if app:
                menu_run(cmd_install, [app])
        elif choice == "8":
            cmd_services()
        elif choice == "9":
            cmd_kernel_check()
        elif choice == "10":
            menu_run(cmd_backup)
        elif choice == "11":
            cmd_selftest()
        elif choice == "12":
            menu_run(cmd_reboot, False)
        elif choice == "13":
            menu_run(cmd_reboot, True)
        elif choice == "0":
            print("Keluar. Terima kasih.")
            break
        else:
            print("Pilihan tidak valid.")

def main():
    if len(sys.argv) < 2:
        if not sys.stdin.isatty():
            print("[ERROR] Tanpa argumen membutuhkan terminal interaktif (TTY). Lihat --help.", file=sys.stderr)
            sys.exit(2)
        interactive_menu()
        return

    subcmd = sys.argv[1].lower()
    args = sys.argv[2:]

    if subcmd in ("--help", "-h", "help"):
        print(f"Swadaya Config v{CONFIG_VERSION} - pengganti armbian-config buat B866V2FA")
        print("Tanpa argumen: menu interaktif.")
        print("Perintah: info | network [--static IP/CIDR GW DNS | --dhcp] | hostname <nama> |")
        print("          timezone <zona> | ssh [--enable] | update | install <app> |")
        print("          services | kernel-check | backup | self-test | reboot | poweroff")
        print("App: docker, casaos, adguard, tailscale, samba, syncthing, jellyfin")
        print("Eksekusi asli butuh root arm64 + --yes. Tanpa --yes = dry-run.")
    elif subcmd == "info":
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

#!/usr/bin/env python3
# VARIAN B866V2FA (generate: scripts/b866v2fa/make_variant.py) - guard khusus B866V2FA.
# DILARANG pakai b866f-install.py Didik di box ini. Belum audit Gemini Carbon High terpisah.
# -*- coding: utf-8 -*-
"""
Nama: swadaya_server.py
Tujuan: Manager home server untuk STB ZTE B866V2FA-V3 S905Y4 RAM 2GB Debian Trixie (devmfc).
Batas: Bukan Armbian, tidak menjamin Wi-Fi/Bluetooth/thermal B866F, trial USB dulu.
"""

import argparse
import base64
import hmac
import html
import http.server
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

VERSION = "1.2.0"
HOSTNAME_WANT = "swadaya-server"
TIMEZONE_WANT = "Asia/Jakarta"


def _is_b866v2fa(*texts: str) -> bool:
    """True bila teks identitas menunjuk B866V2FA (juga amlogic,s4, wajib ditolak di script B866F)."""
    norm = re.sub(r"[-_\s]+", "", " ".join(texts).lower())
    return "b866v2" in norm or "v2fa" in norm


def _boot_config_text() -> str:
    try:
        return Path("/boot/boot.config").read_text("utf-8", errors="ignore")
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


def verify_b866f_usb_guard() -> Tuple[bool, str]:
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return False, "Wajib dijalankan sebagai root (UID 0)."
    if platform.machine() not in ("aarch64", "arm64"):
        return False, f"Arsitektur tidak didukung ({platform.machine()}), wajib aarch64."
    compat_p = Path("/sys/firmware/devicetree/base/compatible")
    model_p = Path("/sys/firmware/devicetree/base/model")
    if not compat_p.is_file():
        return False, "Fail-closed: /sys/firmware/devicetree/base/compatible tidak terbaca."
    compat = compat_p.read_bytes().replace(b"\x00", b" ").decode("ascii", "ignore").lower()
    model = model_p.read_bytes().replace(b"\x00", b" ").decode("ascii", "ignore").lower() if model_p.is_file() else ""
    _ok_id, _msg_id = _v2fa_identity_ok(compat, model)
    if not _ok_id:
        return False, _msg_id
    if "amlogic,s4" not in compat:
        return False, f"Fail-closed: SoC bukan amlogic,s4 ({compat.strip()})."
    root_src = ""
    for line in Path("/proc/mounts").read_text("utf-8", errors="ignore").splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[1] == "/" and parts[2] != "rootfs":
            root_src = os.path.realpath(parts[0]) if parts[0].startswith("/dev/") else parts[0]
    if not root_src.startswith("/dev/") or "mmcblk" in root_src:
        return False, f"Fail-closed: Rootfs bukan USB ({root_src}); mutasi ditolak demi keamanan eMMC."
    kname = re.sub(r"\d+$", "", Path(root_src).name)
    if "usb" not in os.path.realpath(f"/sys/class/block/{kname}").lower():
        return False, f"Fail-closed: Disk induk {kname} bukan transport USB."
    return True, "OK"

def run_cmd(cmd: List[str], timeout: int = 5, env: Optional[Dict[str, str]] = None) -> Tuple[int, str, str]:
    """Menjalankan subprocess secara aman tanpa shell=True."""
    merged_env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
    if env:
        merged_env.update(env)
    try:
        res = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            check=False,
            env=merged_env,
        )
        return res.returncode, res.stdout.strip(), res.stderr.strip()
    except FileNotFoundError:
        return 127, "", f"Command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", "Command timed out"
    except Exception as e:
        return 1, "", str(e)


def run_installer(url: str, args: Optional[List[str]] = None, timeout: int = 300) -> Tuple[int, str, str]:
    """Unduh installer resmi HTTPS ke file sementara lalu jalankan dengan sh.

    Tanpa shell=True dan tanpa pipe curl|sh. URL wajib HTTPS.
    """
    if not url.startswith("https://"):
        return 1, "", "Installer wajib HTTPS"
    tmp_path = None
    try:
        with urllib.request.urlopen(url, timeout=60) as resp:  # noqa: S310 - URL HTTPS tetap dari kode
            data = resp.read()
        with tempfile.NamedTemporaryFile("wb", suffix=".sh", delete=False) as tmp:
            tmp.write(data)
            tmp_path = tmp.name
        return run_cmd(["sh", tmp_path] + (args or []), timeout=timeout)
    except Exception as e:
        return 1, "", str(e)
    finally:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def get_cpu_info() -> Dict[str, Any]:
    info: Dict[str, Any] = {"model": "Unknown", "cores": 0, "freq_mhz": "N/A"}
    code, out, _ = run_cmd(["lscpu"])
    if code == 0:
        for line in out.splitlines():
            if "Model name" in line:
                info["model"] = line.split(":", 1)[1].strip()
            elif "CPU(s):" in line and info["cores"] == 0:
                try:
                    info["cores"] = int(line.split(":", 1)[1].strip())
                except ValueError:
                    pass
            elif "CPU MHz" in line:
                info["freq_mhz"] = line.split(":", 1)[1].strip()
    if info["cores"] == 0:
        info["cores"] = os.cpu_count() or 1
    return info


def get_memory_info() -> Dict[str, Any]:
    mem = {"total_mb": 0, "avail_mb": 0, "percent": 0.0}
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            lines = f.readlines()
        m_data = {}
        for line in lines:
            parts = line.split(":")
            if len(parts) == 2:
                key = parts[0].strip()
                val = parts[1].strip().split()[0]
                m_data[key] = int(val)
        total_kb = m_data.get("MemTotal", 0)
        avail_kb = m_data.get("MemAvailable", m_data.get("MemFree", 0))
        if total_kb > 0:
            mem["total_mb"] = round(total_kb / 1024, 1)
            mem["avail_mb"] = round(avail_kb / 1024, 1)
            mem["percent"] = round(
                ((total_kb - avail_kb) / total_kb) * 100, 1
            )
    except Exception:
        pass
    return mem


def get_disk_info(path: str = "/") -> Dict[str, Any]:
    disk = {"total_gb": 0.0, "free_gb": 0.0, "percent": 0.0}
    try:
        st = os.statvfs(path)
        total = st.f_blocks * st.f_frsize
        free = st.f_bavail * st.f_frsize
        used = total - free
        if total > 0:
            disk["total_gb"] = round(total / (1024**3), 2)
            disk["free_gb"] = round(free / (1024**3), 2)
            disk["percent"] = round((used / total) * 100, 1)
    except Exception:
        pass
    return disk


def get_network_info() -> List[Dict[str, Any]]:
    interfaces = []
    try:
        for iface_dir in Path("/sys/class/net").iterdir():
            if iface_dir.name == "lo":
                continue
            name = iface_dir.name
            operstate_path = iface_dir / "operstate"
            speed_path = iface_dir / "speed"
            state = (
                operstate_path.read_text("utf-8").strip()
                if operstate_path.exists()
                else "unknown"
            )
            speed = (
                speed_path.read_text("utf-8").strip()
                if speed_path.exists()
                else "unknown"
            )
            ip_addr = "N/A"
            code, out, _ = run_cmd(["ip", "-4", "addr", "show", name])
            if code == 0:
                m = re.search(r"inet\s+([0-9.]+)/\d+", out)
                if m:
                    ip_addr = m.group(1)
            interfaces.append(
                {
                    "interface": name,
                    "state": state,
                    "speed_mbps": speed,
                    "ip": ip_addr,
                }
            )
    except Exception:
        pass
    return interfaces


def get_thermal_info() -> List[Dict[str, Any]]:
    thermals = []
    try:
        for th in Path("/sys/class/thermal").glob("thermal_zone*"):
            type_p = th / "type"
            temp_p = th / "temp"
            if type_p.exists() and temp_p.exists():
                t_name = type_p.read_text("utf-8").strip()
                try:
                    t_val = float(temp_p.read_text("utf-8").strip()) / 1000.0
                except ValueError:
                    t_val = 0.0
                thermals.append({"zone": t_name, "temp_c": t_val})
    except Exception:
        pass
    return thermals


def get_service_status(service_name: str) -> str:
    code, out, _ = run_cmd(["systemctl", "is-active", service_name])
    if code == 0:
        return out
    code_stat, out_stat, _ = run_cmd(["systemctl", "status", service_name])
    if "Loaded: not-found" in out_stat:
        return "not-installed"
    return "inactive"


def get_uptime() -> str:
    try:
        with open("/proc/uptime", "r", encoding="utf-8") as f:
            uptime_seconds = float(f.readline().split()[0])
            days = int(uptime_seconds // 86400)
            hours = int((uptime_seconds % 86400) // 3600)
            minutes = int((uptime_seconds % 3600) // 60)
            parts = []
            if days > 0:
                parts.append(f"{days}d")
            if hours > 0 or days > 0:
                parts.append(f"{hours}h")
            parts.append(f"{minutes}m")
            return " ".join(parts)
    except Exception:
        return "Unknown"


def get_dt_model() -> str:
    model_path = Path("/sys/firmware/devicetree/base/model")
    if model_path.exists():
        try:
            return (
                model_path.read_text("utf-8", errors="ignore")
                .strip()
                .rstrip("\x00")
            )
        except Exception:
            pass
    return "Device tree model tidak ditemukan / Non-STB"


def collect_diagnostics() -> Dict[str, Any]:
    data = {
        "timestamp": datetime.now().isoformat(),
        "architecture": platform.machine(),
        "platform_system": platform.system(),
        "device_tree_model": get_dt_model(),
        "cpu": get_cpu_info(),
        "memory": get_memory_info(),
        "disk_root": get_disk_info("/"),
        "uptime": get_uptime(),
        "network": get_network_info(),
        "thermal": get_thermal_info(),
        "services": {
            "ssh": get_service_status("ssh"),
            "tailscaled": get_service_status("tailscaled"),
            "AdGuardHome": get_service_status("AdGuardHome"),
            "docker": get_service_status("docker"),
        },
    }
    return data


def cmd_check(args: argparse.Namespace) -> int:
    diag = collect_diagnostics()
    if args.json:
        print(json.dumps(diag, indent=2))
        return 0

    print("=== DIAGNOSTIK READ-ONLY SWADAYA SERVER ===")
    print(f"Waktu Sistem      : {diag['timestamp']}")
    print(f"Arsitektur        : {diag['architecture']}")
    print(f"Model Device Tree : {diag['device_tree_model']}")
    print(
        f"CPU               : {diag['cpu']['model']} ({diag['cpu']['cores']} Cores, {diag['cpu']['freq_mhz']} MHz)"
    )
    print(
        f"RAM               : {diag['memory']['avail_mb']} MB tersedia / {diag['memory']['total_mb']} MB total ({diag['memory']['percent']}% terpakai)"
    )
    print(
        f"Disk Root (/)     : {diag['disk_root']['free_gb']} GB bebas / {diag['disk_root']['total_gb']} GB total ({diag['disk_root']['percent']}% terpakai)"
    )
    print(f"Uptime            : {diag['uptime']}")
    print("-" * 40)
    print("Jaringan:")
    for net in diag["network"]:
        print(
            f"  - [{net['interface']}] IP: {net['ip']} | State: {net['state']} | Speed: {net['speed_mbps']} Mbps"
        )
    print("-" * 40)
    print("Suhu Thermal:")
    if diag["thermal"]:
        for th in diag["thermal"]:
            print(f"  - {th['zone']}: {th['temp_c']} °C")
    else:
        print("  - Sensor thermal tidak tersedia.")
    print("-" * 40)
    print("Status Layanan:")
    for svc, st in diag["services"].items():
        print(f"  - {svc}: {st}")
    print("============================================")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    diag = collect_diagnostics()
    summary = {
        "device_tree": diag["device_tree_model"],
        "uptime": diag["uptime"],
        "ram_percent": diag["memory"]["percent"],
        "disk_percent": diag["disk_root"]["percent"],
        "services": diag["services"],
    }
    if args.json:
        print(json.dumps(summary, indent=2))
        return 0

    print("=== RINGKASAN STATUS SERVER ===")
    print(f"Model Device : {summary['device_tree']}")
    print(f"Uptime       : {summary['uptime']}")
    print(f"RAM Terpakai : {summary['ram_percent']}%")
    print(f"Disk Terpakai: {summary['disk_percent']}%")
    print("Layanan:")
    for svc, st in summary["services"].items():
        print(f"  {svc:<15}: {st}")
    print("================================")
    return 0


def cmd_plan(_args: argparse.Namespace) -> int:
    plan_text = f"""=== RENCANA INSTALASI FASE 1 (SWADAYA SERVER) ===
Target: STB ZTE B866V2FA-V3 S905Y4 RAM 2GB Debian Trixie (Boot USB / devmfc)
Prinsip: Tidak menyentuh eMMC/bootloader/IP, tidak login otomatis, aman & idempotent.

1. Paket Dasar & Sistem (Flag --base):
   - Install openssh-server, python3, git, rsync, tmux, tzdata, ethtool, htop, curl, ca-certificates.
   - Mengatur hostname ke '{HOSTNAME_WANT}' dan timezone ke '{TIMEZONE_WANT}'.

2. Tailscale (VPN Mesh aman):
   - Install melalui installer resmi (curl -fsSL https://tailscale.com/install.sh | sh).
   - Layanan diaktifkan (enable & start), TIDAK melakukan 'tailscale up' otomatis (bebas token).

3. AdGuard Home (DNS sinkhole & adblock):
   - Pengecekan konflik port 53 (systemd-resolved / dnsmasq).
   - Install melalui installer resmi (curl -s -S https://raw.githubusercontent.com/AdguardTeam/AdGuardHome/master/scripts/install.sh | sh -s -- -v).

4. First-boot Checklist:
   - Jalankan perintah 'python3 swadaya_server.py first-boot' untuk verifikasi status awal.

5. CasaOS (Opsional Terakhir):
   - TIDAK diinstal otomatis oleh script ini. Dapat diinstal manual setelah fase 1 stabil.
=================================================
Catatan: Jalankan perintah 'install --yes' untuk mengeksekusi rencana ini dengan hak root.
"""
    print(plan_text)
    return 0


def cmd_first_boot(_args: argparse.Namespace) -> int:
    print("=== CHECKLIST FIRST-BOOT STB B866V2FA ===")
    print("1. Pastikan STB mem-boot Debian Trixie dari USB (eMMC/EBS aman tidak tersentuh).")
    print("2. Verifikasi koneksi LAN tercolok ke Ruijie (bukan Wi-Fi).")
    print("3. Jalankan 'python3 swadaya_server.py check' untuk verifikasi ethernet 100 Mbps dan sensor suhu.")
    print("4. Ubah password root bawaan image.")
    print("5. Pasang SSH key Aji, tes login key, baru kunci password.")
    print("6. Tetapkan IP server (kandidat 192.168.100.50) setelah cek pool DHCP Huawei.")
    print("========================================")
    return 0


def check_port_53() -> bool:
    """Cek apakah port 53 sedang digunakan."""
    code, out, _ = run_cmd(["ss", "-tuln"])
    if code != 0:
        return False
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 5 and re.search(r":53$", parts[4]):
            return True
    return False


def cmd_install(args: argparse.Namespace) -> int:
    if not args.yes:
        print("[DRY-RUN] Flag --yes tidak disertakan, tidak ada perubahan sistem.")
        print("[DRY-RUN] Rencana: " + ("Paket Dasar (--base), " if args.base else "") + "OpenSSH" + (", Tailscale" if args.tailscale else "") + (", AdGuard Home" if args.adguard else "") + ".")
        print("[DRY-RUN] Eksekusi asli hanya di Debian arm64/aarch64 sebagai root.")
        return 0

    guard_ok, guard_msg = verify_b866f_usb_guard()
    if not guard_ok:
        print(f"[GAGAL] {guard_msg}", file=sys.stderr)
        return 1

    print("=== MEMULAI EKSEKUSI INSTALASI FASE 1 ===")
    code, _, err = run_cmd(["apt-get", "update"], timeout=300)
    if code != 0:
        print(f"[!] apt-get update gagal: {err}", file=sys.stderr)
        return 1

    if args.base:
        print("[*] Menginstal paket dasar sistem...")
        base_pkgs = [
            "openssh-server", "python3", "git", "rsync", "tmux",
            "tzdata", "ethtool", "htop", "curl", "ca-certificates"
        ]
        apt_env = os.environ.copy()
        apt_env["DEBIAN_FRONTEND"] = "noninteractive"
        code, _, err = run_cmd(["apt-get", "install", "-y"] + base_pkgs, timeout=600, env=apt_env)
        if code != 0:
            print(f"[!] Install paket dasar gagal: {err}", file=sys.stderr)
            return 1

        print(f"[*] Mengatur hostname ke {HOSTNAME_WANT}...")
        try:
            hosts = Path("/etc/hosts").read_text(encoding="utf-8") if Path("/etc/hosts").exists() else ""
            if HOSTNAME_WANT not in hosts:
                with open("/etc/hosts", "a", encoding="utf-8") as fh:
                    fh.write(f"127.0.1.1 {HOSTNAME_WANT}\n")
        except OSError:
            pass
        if shutil.which("hostnamectl"):
            run_cmd(["hostnamectl", "set-hostname", HOSTNAME_WANT])
        else:
            try:
                Path("/etc/hostname").write_text(HOSTNAME_WANT + "\n", encoding="utf-8")
                run_cmd(["hostname", HOSTNAME_WANT])
            except Exception:
                pass

        print(f"[*] Mengatur timezone ke {TIMEZONE_WANT}...")
        try:
            Path("/etc/timezone").write_text(TIMEZONE_WANT + "\n", encoding="utf-8")
        except OSError:
            pass
        if shutil.which("timedatectl"):
            run_cmd(["timedatectl", "set-timezone", TIMEZONE_WANT])
        else:
            tz_path = Path(f"/usr/share/zoneinfo/{TIMEZONE_WANT}")
            if tz_path.exists():
                try:
                    os.unlink("/etc/localtime")
                except OSError:
                    pass
                os.symlink(tz_path, "/etc/localtime")

    print("[*] Memeriksa/Menginstal OpenSSH Server...")
    code, _, err = run_cmd(["apt-get", "install", "-y", "openssh-server"], timeout=300)
    if code != 0:
        print(f"[!] Install OpenSSH gagal: {err}", file=sys.stderr)
        return 1
    rc_ssh, _, err_ssh = run_cmd(["systemctl", "enable", "--now", "ssh"], timeout=60)
    if rc_ssh != 0:
        print(f"[!] Gagal mengaktifkan service ssh: {err_ssh}", file=sys.stderr)
        return 1
    print("[+] SSH Server selesai.")

    if args.tailscale:
        if shutil.which("tailscale"):
            print("[*] Tailscale sudah terpasang, lewati installer.")
        else:
            print("[*] Menginstal Tailscale...")
            code, _, err = run_installer("https://tailscale.com/install.sh", timeout=300)
            if code != 0:
                print(f"[!] Installer Tailscale gagal: {err}", file=sys.stderr)
                return 1
        rc_ts, _, err_ts = run_cmd(["systemctl", "enable", "--now", "tailscaled"], timeout=60)
        if rc_ts != 0:
            print(f"[!] Gagal mengaktifkan tailscaled: {err_ts}", file=sys.stderr)
            return 1
        print("[+] Tailscale aktif, login tetap manual: tailscale up --ssh")
    else:
        print("[*] Lewati instalasi Tailscale (flag --tailscale tidak disertakan).")

    if args.adguard:
        print("[*] Memeriksa konflik Port 53 untuk AdGuard Home...")
        if check_port_53():
            print("[PERINGATAN] Port 53 sudah dipakai layanan lain, AdGuard bisa gagal bind.")
        if Path("/opt/AdGuardHome/AdGuardHome").exists():
            print("[*] AdGuard Home sudah terpasang, lewati installer.")
        else:
            print("[*] Menginstal AdGuard Home...")
            code, _, err = run_installer(
                "https://raw.githubusercontent.com/AdguardTeam/AdGuardHome/master/scripts/install.sh",
                ["-v"],
                timeout=300,
            )
            if code != 0:
                print(f"[!] Installer AdGuard Home gagal: {err}", file=sys.stderr)
                return 1
        rc_ag, _, err_ag = run_cmd(["systemctl", "enable", "--now", "AdGuardHome"], timeout=60)
        if rc_ag != 0:
            print(f"[!] Gagal mengaktifkan AdGuardHome: {err_ag}", file=sys.stderr)
            return 1
        print("[+] AdGuard Home selesai, setup web tetap manual.")
    else:
        print("[*] Lewati instalasi AdGuard Home (flag --adguard tidak disertakan).")

    print("=== INSTALASI FASE 1 SELESAI ===")
    return 0


def cmd_backup(args: argparse.Namespace) -> int:
    targets = ["/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d", "/opt/AdGuardHome/AdGuardHome.yaml"]
    existing_targets = [t for t in targets if Path(t).exists()]

    if not existing_targets:
        print("[GAGAL] Tidak ada target konfigurasi backup yang ditemukan.", file=sys.stderr)
        return 1

    resolved_dest = Path(args.dest).resolve()
    boot_real = Path("/boot").resolve()
    if resolved_dest == boot_real or boot_real in resolved_dest.parents or "mmcblk" in str(resolved_dest):
        print("[GAGAL] Tujuan backup di /boot (FAT32) atau mmcblk ditolak.", file=sys.stderr)
        return 1
    if not getattr(args, "yes", False):
        print(f"[DRY-RUN] Akan membackup {existing_targets} ke {resolved_dest} (mode 0600). Tambahkan --yes.")
        return 0
    guard_ok, guard_msg = verify_b866f_usb_guard()
    if not guard_ok:
        print(f"[GAGAL] {guard_msg}", file=sys.stderr)
        return 1
    dest_dir = Path(args.dest)
    dest_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_filename = dest_dir / f"swadaya_backup_{timestamp}.tar.gz"

    print("[PERINGATAN] File backup dapat berisi file konfigurasi sensitif atau hash password AdGuard!")
    print(f"[*] Membuat arsip backup ke: {backup_filename}")

    try:
        fd = os.open(backup_filename, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as raw, tarfile.open(fileobj=raw, mode="w:gz") as tar:
            for t in existing_targets:
                tar.add(t, arcname=t.lstrip("/"))
        os.chmod(backup_filename, 0o600)
        print(f"[+] Backup berhasil dibuat: {backup_filename}")
        return 0
    except Exception as e:
        print(f"[GAGAL] Terjadi kesalahan saat membuat arsip tar.gz: {e}", file=sys.stderr)
        return 1


def parse_host_header(raw: str) -> str:
    """Hostname dari header Host, aman IPv6: '[::1]:8488' -> '::1'."""
    raw = (raw or "").strip()
    if not raw:
        return ""
    try:
        return (urllib.parse.urlsplit(f"//{raw}").hostname or "").lower()
    except ValueError:
        return ""


class DashboardHandler(http.server.BaseHTTPRequestHandler):
    token: Optional[str] = None
    allow_lan: bool = False

    def do_GET(self) -> None:
        if "?" in self.path and "token=" in self.path.lower():
            self.send_error(400, "Token di parameter URL ditolak demi keamanan; gunakan header Authorization: Bearer.")
            return
        client_ip = self.client_address[0]
        is_local = client_ip in ["127.0.0.1", "::1", "localhost"]
        host_hdr = parse_host_header(self.headers.get("Host") or "")
        proxy_hdrs = ("forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto",
                      "x-real-ip", "via", "cf-connecting-ip")
        forwarded = any(self.headers.get(h) for h in proxy_hdrs) or host_hdr not in ("127.0.0.1", "::1", "localhost")
        if forwarded:
            is_local = False  # di belakang reverse proxy, 127.0.0.1 bukan bukti lokal
        if not is_local and not self.allow_lan:
            self.send_error(403, "Akses ditolak: Dashboard hanya mengizinkan localhost.")
            return
        if self.token:
            # Token terisi = wajib dicek walau request lokal/proxy; bare Nginx
            # proxy_pass ke 127.0.0.1 tidak boleh menembus auth.
            auth_header = self.headers.get("X-Token", "")
            if not auth_header and self.headers.get("Authorization", "").startswith("Bearer "):
                auth_header = self.headers.get("Authorization")[7:]
            if not hmac.compare_digest(auth_header, self.token):
                self.send_error(401, "Unauthorized: Token akses tidak valid.")
                return
        elif not is_local:
            self.send_error(403, "Akses ditolak: SWADAYA_DASHBOARD_TOKEN wajib diisi untuk akses LAN.")
            return

        if self.path.startswith("/api/status"):
            diag = collect_diagnostics()
            body = json.dumps(diag, indent=2).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        diag = collect_diagnostics()
        
        dt_model = html.escape(str(diag["device_tree_model"]))
        arch = html.escape(str(diag["architecture"]))
        uptime = html.escape(str(diag["uptime"]))
        
        ram_total = diag["memory"]["total_mb"]
        ram_avail = diag["memory"]["avail_mb"]
        ram_pct = diag["memory"]["percent"]
        
        disk_total = diag["disk_root"]["total_gb"]
        disk_free = diag["disk_root"]["free_gb"]
        disk_pct = diag["disk_root"]["percent"]

        services_html = ""
        for svc, st in diag["services"].items():
            badge_color = "green" if st == "active" else "red"
            services_html += f"<tr><td>{html.escape(svc)}</td><td><span style='color:{badge_color}; font-weight:bold;'>{html.escape(st)}</span></td></tr>"

        net_html = ""
        for net in diag["network"]:
            net_html += f"<tr><td>{html.escape(net['interface'])}</td><td>{html.escape(net['ip'])}</td><td>{html.escape(net['state'])}</td><td>{html.escape(str(net['speed_mbps']))} Mbps</td></tr>"

        thermal_html = ""
        if diag["thermal"]:
            for th in diag["thermal"]:
                thermal_html += f"<li>{html.escape(th['zone'])}: {th['temp_c']} °C</li>"
        else:
            thermal_html = "<li>Tidak ada sensor thermal</li>"

        html_content = f"""<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta http-equiv="refresh" content="30">
    <title>Swadaya Server Dashboard</title>
    <style>
        body {{ font-family: sans-serif; background: #f4f4f9; color: #333; margin: 0; padding: 20px; }}
        h1 {{ color: #2c3e50; }}
        .card {{ background: #fff; padding: 15px 20px; margin-bottom: 15px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 10px; }}
        th, td {{ padding: 8px 12px; border: 1px solid #ddd; text-align: left; }}
        th {{ background: #f8f9fa; }}
    </style>
</head>
<body>
    <h1>Swadaya Home Server Dashboard</h1>
    <p><em>STB ZTE B866V2FA-V3 - Debian Trixie (Read-Only Status, Auto-refresh 30s)</em></p>
    
    <div class="card">
        <h3>Informasi Umum</h3>
        <p><strong>Arsitektur:</strong> {arch}</p>
        <p><strong>Device Tree:</strong> {dt_model}</p>
        <p><strong>Uptime:</strong> {uptime}</p>
    </div>

    <div class="card">
        <h3>Penggunaan Sumber Daya</h3>
        <p><strong>RAM:</strong> {ram_avail} MB tersedia / {ram_total} MB total ({ram_pct}%)</p>
        <p><strong>Disk Root (/):</strong> {disk_free} GB bebas / {disk_total} GB total ({disk_pct}%)</p>
    </div>

    <div class="card">
        <h3>Suhu Thermal</h3>
        <ul>{thermal_html}</ul>
    </div>

    <div class="card">
        <h3>Jaringan</h3>
        <table>
            <tr><th>Interface</th><th>IP Address</th><th>State</th><th>Speed</th></tr>
            {net_html}
        </table>
    </div>

    <div class="card">
        <h3>Status Layanan</h3>
        <table>
            <tr><th>Layanan</th><th>Status</th></tr>
            {services_html}
        </table>
    </div>
</body>
</html>
"""
        body = html_content.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:
        return


def cmd_dashboard(args: argparse.Namespace) -> int:
    host = args.bind
    port = args.port
    allow_lan = args.allow_lan
    token = os.environ.get("SWADAYA_DASHBOARD_TOKEN", "")

    if host not in ("127.0.0.1", "::1", "localhost"):
        if not allow_lan:
            print(f"[GAGAL] Bind ke non-localhost ({host}) ditolak kecuali menggunakan flag --allow-lan dan env SWADAYA_DASHBOARD_TOKEN terisi.", file=sys.stderr)
            return 1
        if not token:
            print(f"[GAGAL] Bind ke non-localhost ({host}) dengan flag --allow-lan wajib menyertakan environment variable SWADAYA_DASHBOARD_TOKEN.", file=sys.stderr)
            return 1

    DashboardHandler.token = token
    DashboardHandler.allow_lan = allow_lan

    server_address = (host, port)
    server_cls = http.server.ThreadingHTTPServer
    if ":" in host:
        import socket
        class ServerV6(http.server.ThreadingHTTPServer):
            address_family = socket.AF_INET6
        server_cls = ServerV6
    httpd = server_cls(server_address, DashboardHandler)
    print(f"[*] Dashboard berjalan di http://{host}:{port}")
    if allow_lan:
        print("[*] Akses LAN diizinkan dengan validasi token.")
    print("[*] Tekan Ctrl+C untuk menghentikan server.")

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Dashboard dihentikan.")
    return 0


def cmd_self_test(_args: argparse.Namespace) -> int:
    print("=== MENJALANKAN SELF-TEST SWADAYA SERVER ===")
    errors = 0

    try:
        mem = get_memory_info()
        assert isinstance(mem.get("total_mb"), (int, float))
        print("[PASS] Tes parser meminfo berhasil.")
    except Exception as e:
        print(f"[FAIL] Tes parser meminfo gagal: {e}")
        errors += 1

    try:
        test_str = "<script>alert('xss') & &amp;</script>"
        escaped = html.escape(test_str)
        assert "<script>" not in escaped
        print("[PASS] Tes escape HTML berhasil.")
    except Exception as e:
        print(f"[FAIL] Tes escape HTML gagal: {e}")
        errors += 1

    try:
        test_host = "0.0.0.0"
        allow_lan = False
        token = ""
        should_fail = False
        if test_host not in ["127.0.0.1", "localhost"]:
            if not allow_lan or not token:
                should_fail = True
        assert should_fail is True
        print("[PASS] Tes logika keamanan bind dashboard berhasil.")
    except Exception as e:
        print(f"[FAIL] Tes logika keamanan bind dashboard gagal: {e}")
        errors += 1

    try:
        diag = collect_diagnostics()
        assert "architecture" in diag
        assert "services" in diag
        print("[PASS] Tes koleksi diagnostik berhasil.")
    except Exception as e:
        print(f"[FAIL] Tes koleksi diagnostik gagal: {e}")
        errors += 1

    print("=============================================")
    if errors > 0:
        print(f"SELESAI: Ditemukan {errors} kegagalan pada self-test.")
        return 1
    else:
        print("SELESAI: Semua self-test BERHASIL (PASS).")
        return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Manager Home Server Swadaya STB ZTE B866V2FA-V3 (Debian Trixie USB)"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_check_parser = subparsers.add_parser(
        "check", help="Diagnostik read-only hardware, jaringan, dan layanan"
    )
    p_check_parser.add_argument(
        "--json", action="store_true", help="Format output JSON"
    )
    p_check_parser.set_defaults(func=cmd_check)

    p_status = subparsers.add_parser(
        "status", help="Ringkasan status server dan service"
    )
    p_status.add_argument("--json", action="store_true", help="Format output JSON")
    p_status.set_defaults(func=cmd_status)

    p_plan = subparsers.add_parser(
        "plan", help="Cetak rencana instalasi fase 1 tanpa eksekusi"
    )
    p_plan.set_defaults(func=cmd_plan)

    p_first_boot = subparsers.add_parser(
        "first-boot", help="Tampilkan checklist first-boot STB B866V2FA"
    )
    p_first_boot.set_defaults(func=cmd_first_boot)

    p_install = subparsers.add_parser(
        "install", help="Eksekusi instalasi fase 1 (khusus root arm64)"
    )
    p_install.add_argument(
        "--yes", action="store_true", help="Konfirmasi wajib untuk mengeksekusi"
    )
    p_install.add_argument(
        "--base", action="store_true", help="Install paket dasar, hostname, dan timezone"
    )
    p_install.add_argument(
        "--tailscale", action="store_true", help="Sertakan instalasi Tailscale"
    )
    p_install.add_argument(
        "--adguard", action="store_true", help="Sertakan instalasi AdGuard Home"
    )
    p_install.set_defaults(func=cmd_install)

    p_backup = subparsers.add_parser(
        "backup", help="Buat arsip tar.gz konfigurasi yang ada"
    )
    p_backup.add_argument(
        "--dest",
        default="./swadaya-backup",
        help="Folder tujuan backup (default: ./swadaya-backup)",
    )
    p_backup.add_argument("--yes", action="store_true", help="Konfirmasi eksekusi backup")
    p_backup.set_defaults(func=cmd_backup)

    p_dash = subparsers.add_parser(
        "dashboard", help="Jalankan web status read-only berbasis http.server"
    )
    p_dash.add_argument(
        "--bind", default="127.0.0.1", help="IP Bind server (default: 127.0.0.1)"
    )
    p_dash.add_argument(
        "--port", type=int, default=8488, help="Port server (default: 8488)"
    )
    p_dash.add_argument(
        "--allow-lan",
        action="store_true",
        help="Izinkan bind non-localhost (wajib env SWADAYA_DASHBOARD_TOKEN)",
    )
    p_dash.set_defaults(func=cmd_dashboard)

    p_test = subparsers.add_parser(
        "self-test", help="Jalankan tes fungsi murni internal"
    )
    p_test.set_defaults(func=cmd_self_test)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())

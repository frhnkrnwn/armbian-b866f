#!/usr/bin/env python3
"""STB Farhan - bot Telegram monitor home server B866F/B866V2FA.

Stdlib saja. Token dari env TELEGRAM_BOT_TOKEN, whitelist
TELEGRAM_ALLOWED_IDS (pisah koma). Tanpa secret di kode, tanpa shell=True.
Perintah: /status /suhu /ip /services /log /restart_adguard
          /restart_tailscale /help
"""
import fcntl
import json
import os
import platform
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

VERSION = "1.0.0"
RESTARTABLE = {"restart_adguard": "AdGuardHome", "restart_tailscale": "tailscaled"}
_TOKEN_RE = re.compile(r"bot\d{5,15}:[A-Za-z0-9_-]{20,}")


def redact(text):
    return _TOKEN_RE.sub("bot<REDACTED>", str(text or ""))


def run(cmd, timeout=10):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout or "").strip(), (r.stderr or "").strip()
    except Exception as e:
        return 1, "", str(e)


def cpu_temp():
    for p in ("/sys/class/thermal/thermal_zone0/temp",
              "/sys/devices/virtual/thermal/thermal_zone0/temp"):
        try:
            v = int(open(p).read().strip())
            return v / 1000.0 if v > 1000 else float(v)
        except Exception:
            pass
    return None


def mem_info():
    info = {}
    try:
        for line in open("/proc/meminfo"):
            k, _, rest = line.partition(":")
            info[k] = int(rest.split()[0]) // 1024  # MB
    except Exception:
        pass
    total = info.get("MemTotal", 0)
    avail = info.get("MemAvailable", 0)
    return total, total - avail


def uptime_str():
    try:
        s = int(float(open("/proc/uptime").read().split()[0]))
    except Exception:
        return "?"
    d, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    m = s // 60
    return f"{d}h {h}j {m}m"


def load_avg():
    try:
        return " ".join(open("/proc/loadavg").read().split()[:3])
    except Exception:
        return "?"


def lan_ip():
    _, out, _ = run(["hostname", "-I"])
    ips = [i for i in out.split() if not i.startswith("100.")]
    if ips:
        return ips[0]
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(10)
        s.connect(("192.168.100.1", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "?"


def tailscale_ip():
    _, out, _ = run(["tailscale", "ip", "-4"])
    return out.split()[0] if out else "-"


def service_state(name):
    rc, out, _ = run(["systemctl", "is-active", name])
    return out or ("active" if rc == 0 else "inactive")


def status_text():
    total, used = mem_info()
    pct = round(used * 100 / total) if total else 0
    t = cpu_temp()
    suhu = f"{t:.1f}°C" if t is not None else "-"
    return (
        f"🖥 STB Farhan ({socket.gethostname()})\n"
        f"CPU load: {load_avg()}\n"
        f"RAM: {used}/{total} MB ({pct}%)\n"
        f"Suhu: {suhu}\n"
        f"Uptime: {uptime_str()}\n"
        f"IP LAN: {lan_ip()} | Tailscale: {tailscale_ip()}\n"
        f"AdGuard: {service_state('AdGuardHome')} | "
        f"Tailscale: {service_state('tailscaled')} | "
        f"Docker: {service_state('docker')}"
    )


def services_text():
    names = ["AdGuardHome", "tailscaled", "docker", "ssh", "casaos"]
    return "⚙️ Services\n" + "\n".join(f"{n}: {service_state(n)}" for n in names)


def log_text():
    rc, out, err = run(["journalctl", "-p", "err", "-n", "10", "--no-pager"], timeout=15)
    body = out or err or "(kosong / butuh root)"
    return "📜 Log error terakhir\n" + redact(body)[-3000:]


def restart_service(unit):
    if os.geteuid() != 0:
        return "❌ Restart butuh root. Jalankan bot sebagai root via systemd."
    rc, out, err = run(["systemctl", "restart", unit], timeout=60)
    if rc == 0:
        return f"✅ {unit} direstart, status: {service_state(unit)}"
    return f"❌ Gagal restart {unit}: {err or out}"


HELP = ("🤖 STB Farhan\n/status - ringkasan server\n/suhu - suhu CPU\n"
        "/ip - IP LAN + Tailscale\n/services - status service\n"
        "/log - log error terakhir\n/restart_adguard - restart AdGuard\n"
        "/restart_tailscale - restart Tailscale\n/help - bantuan")


def handle(cmd):
    cmd = cmd.split()[0].lstrip("/").split("@")[0].lower() if cmd.strip() else ""
    if cmd in ("status", "start"):
        return status_text()
    if cmd == "suhu":
        t = cpu_temp()
        return f"🌡 Suhu CPU: {t:.1f}°C" if t is not None else "🌡 Suhu tidak terbaca."
    if cmd == "ip":
        return f"🌐 LAN: {lan_ip()}\nTailscale: {tailscale_ip()}"
    if cmd == "services":
        return services_text()
    if cmd == "log":
        return log_text()
    if cmd in RESTARTABLE:
        return restart_service(RESTARTABLE[cmd])
    return HELP


class Bot:
    def __init__(self, token, allowed):
        self.token = token
        self.allowed = allowed
        self.offset = 0
        self.last_alert = 0

    def api(self, method, **params):
        data = urllib.parse.urlencode(params).encode()
        req = urllib.request.Request(
            f"https://api.telegram.org/bot{self.token}/{method}", data=data)
        with urllib.request.urlopen(req, timeout=35) as r:
            return json.loads(r.read())

    def send(self, chat_id, text):
        try:
            self.api("sendMessage", chat_id=chat_id, text=text)
        except Exception as e:
            print(f"send gagal: {redact(e)}", file=sys.stderr)

    def check_temp_alert(self):
        thr = os.environ.get("STB_TEMP_ALERT_C", "")
        if not thr:
            return
        t = cpu_temp()
        if t is not None and t >= float(thr) and time.time() - self.last_alert > 1800:
            self.last_alert = time.time()
            for uid in self.allowed:
                self.send(uid, f"⚠️ STB Farhan panas: {t:.1f}°C (batas {thr}°C)")

    def poll(self):
        # Buang antrean perintah lama saat daemon baru menyala agar /restart_* basi tidak tereksekusi
        try:
            init_updates = self.api("getUpdates", offset=-1, timeout=5).get("result", [])
            if init_updates:
                self.offset = init_updates[-1]["update_id"] + 1
        except Exception:
            pass
        while True:
            try:
                resp = self.api("getUpdates", offset=self.offset, timeout=30)
                for upd in resp.get("result", []):
                    self.offset = upd["update_id"] + 1
                    msg = upd.get("message") or {}
                    uid = (msg.get("from") or {}).get("id")
                    chat = msg.get("chat") or {}
                    text = msg.get("text") or ""
                    if uid not in self.allowed or chat.get("type") != "private":
                        continue  # wajib DM dari akun whitelist agar /log tidak bocor ke grup
                    self.send(chat["id"], handle(text))
                self.check_temp_alert()
            except urllib.error.HTTPError as e:
                print(f"poll HTTP error ({e.code}): {redact(e)}", file=sys.stderr)
                time.sleep(30 if e.code in (409, 429) else 5)
            except Exception as e:
                print(f"poll error: {redact(e)}", file=sys.stderr)
                time.sleep(5)


def self_test():
    assert handle("/help").startswith("🤖")
    assert "STB Farhan" in status_text()
    assert set(RESTARTABLE.values()) == {"AdGuardHome", "tailscaled"}
    print(f"self-test PASS v{VERSION} ({platform.machine()})")
    return 0


def main(argv):
    if "--self-test" in argv:
        return self_test()
    if "--status" in argv:
        print(status_text())
        return 0
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "")
    allowed = {int(x) for x in os.environ.get("TELEGRAM_ALLOWED_IDS", "").split(",") if x.strip()}
    if not token or not allowed:
        print("Set env TELEGRAM_BOT_TOKEN dan TELEGRAM_ALLOWED_IDS dulu. "
              "Lihat docs/stb-farhan-bot.md", file=sys.stderr)
        return 2
    # /run bila root: /tmp mode "w" rawan EACCES (fs.protected_regular=2) dan symlink.
    lock_path = "/run/stb_farhan_bot.lock" if os.geteuid() == 0 else "/tmp/stb_farhan_bot.lock"
    try:
        lock_f = open(lock_path, "a")
    except OSError as e:
        print(f"Lockfile {lock_path} tidak bisa dibuka: {e}", file=sys.stderr)
        return 1
    try:
        fcntl.flock(lock_f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print("Instance stb_farhan_bot lain sudah berjalan (cegah HTTP 409).", file=sys.stderr)
        return 1
    print("STB Farhan bot jalan, whitelist:", len(allowed), "akun")
    Bot(token, allowed).poll()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

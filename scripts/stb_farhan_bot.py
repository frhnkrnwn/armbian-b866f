#!/usr/bin/env python3
"""STB Farhan - bot Telegram monitor home server B866F/B866V2FA.

Stdlib saja. Token dari env TELEGRAM_BOT_TOKEN (divalidasi & dihapus dari
os.environ sesudah dibaca), whitelist TELEGRAM_ALLOWED_IDS (pisah koma).
Tanpa secret di kode, tanpa shell=True.
Perintah: /status /suhu /ip /services /log /restart_adguard
          /restart_tailscale /help
"""
import fcntl
import json
import math
import os
import platform
import pwd
import re
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

VERSION = "1.0.2"
_TRUSTED_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
RESTARTABLE = {"restart_adguard": "AdGuardHome", "restart_tailscale": "tailscaled"}
_TOKEN_FORMAT_RE = re.compile(r"\d{5,16}:[A-Za-z0-9_-]{20,}")
_BOT_TOKEN_RE = re.compile(r"(?i)(?:bot)?\d{5,16}(?::|%3a)[A-Za-z0-9_-]{20,}")
_BEARER_RE = re.compile(r"(?i)\b(Bearer\s+)[^\s\"']+")
_TSKEY_RE = re.compile(r"\btskey-[A-Za-z0-9_-]+")
_KV_SECRET_RE = re.compile(
    r"""(?i)(["']?\b[A-Za-z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|AUTH_KEY)\b["']?\s*[=:]\s*)(?:"[^"]*"|'[^']*'|[^\s"',;}]+)"""
)
_ACTIVE_SECRETS = set()


def redact(text):
    out = str(text or "")
    for sec in tuple(_ACTIVE_SECRETS):
        if sec and sec in out:
            out = out.replace(sec, "<REDACTED>")
    out = _BOT_TOKEN_RE.sub("bot<REDACTED>", out)
    out = _BEARER_RE.sub(r"\1<REDACTED>", out)
    out = _TSKEY_RE.sub("tskey-<REDACTED>", out)
    out = _KV_SECRET_RE.sub(r"\1<REDACTED>", out)
    return out


def _read_text_nofollow(path, max_bytes=65536):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"bukan file reguler: {path}")
        chunks = []
        total = 0
        while total <= max_bytes:
            ch = os.read(fd, min(16384, max_bytes + 1 - total))
            if not ch:
                break
            total += len(ch)
            chunks.append(ch)
        if total > max_bytes:
            raise OSError(f"file melebihi batas: {path}")
        return b"".join(chunks).decode("utf-8")
    finally:
        os.close(fd)


def _safe_home():
    try:
        pw_dir = pwd.getpwuid(os.geteuid()).pw_dir
        if pw_dir and pw_dir.startswith("/"):
            return pw_dir
    except KeyError:
        pass
    return "/root"


def run(cmd, timeout=10):
    """Subprocess env whitelist + kill seluruh process group saat timeout."""
    env = {
        "PATH": _TRUSTED_PATH,
        "HOME": _safe_home(),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }
    out_f = tempfile.TemporaryFile()
    err_f = tempfile.TemporaryFile()
    try:
        try:
            proc = subprocess.Popen(
                list(cmd), stdin=subprocess.DEVNULL,
                stdout=out_f, stderr=err_f, env=env, start_new_session=True,
            )
        except OSError as e:
            return 1, "", str(e)
        deadline = time.monotonic() + max(1, timeout)
        timed_out = False
        rc = 1
        while True:
            try:
                rc = proc.wait(timeout=min(0.5, max(0.01, deadline - time.monotonic())))
                break
            except subprocess.TimeoutExpired:
                if time.monotonic() >= deadline:
                    timed_out = True
                    break
        if timed_out:
            for sig in (signal.SIGTERM, signal.SIGKILL):
                try:
                    os.killpg(proc.pid, sig)
                except (ProcessLookupError, PermissionError, OSError):
                    pass
                g_end = time.monotonic() + 3.0
                while time.monotonic() < g_end:
                    try:
                        proc.wait(timeout=0.05)
                    except subprocess.TimeoutExpired:
                        pass
                    try:
                        os.killpg(proc.pid, 0)
                    except ProcessLookupError:
                        break
                    except OSError:
                        pass
                    time.sleep(0.02)
                try:
                    os.killpg(proc.pid, 0)
                except ProcessLookupError:
                    break
                except OSError:
                    continue
            rc = 124

        def _tail(fh):
            fh.seek(0, 2)
            sz = fh.tell()
            fh.seek(max(0, sz - 262144))
            return fh.read().decode("utf-8", "replace").strip()

        out, err = _tail(out_f), _tail(err_f)
        if timed_out and not err:
            err = "timeout, process group dimatikan"
        return rc, out, err
    finally:
        out_f.close()
        err_f.close()


def cpu_temp():
    for p in ("/sys/class/thermal/thermal_zone0/temp",
              "/sys/devices/virtual/thermal/thermal_zone0/temp"):
        try:
            v = int(_read_text_nofollow(p, 256).strip())
            return v / 1000.0 if v > 1000 else float(v)
        except Exception:
            pass
    return None


def mem_info():
    info = {}
    try:
        for line in _read_text_nofollow("/proc/meminfo", 65536).splitlines():
            k, _, rest = line.partition(":")
            if rest.strip():
                info[k] = int(rest.split()[0]) // 1024  # MB
    except Exception:
        pass
    total = info.get("MemTotal", 0)
    avail = info.get("MemAvailable", 0)
    return total, total - avail


def uptime_str():
    try:
        s = int(float(_read_text_nofollow("/proc/uptime", 256).split()[0]))
    except Exception:
        return "?"
    d, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    m = s // 60
    return f"{d}h {h}j {m}m"


def load_avg():
    try:
        return " ".join(_read_text_nofollow("/proc/loadavg", 256).split()[:3])
    except Exception:
        return "?"


def lan_ip():
    _, out, _ = run(["hostname", "-I"])
    ips = [i for i in out.split() if not i.startswith("100.")]
    if ips:
        return ips[0]
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.settimeout(10)
            s.connect(("192.168.100.1", 80))
            return s.getsockname()[0]
        finally:
            s.close()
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
    body = out or err or ("(kosong)" if rc == 0 else "(kosong / butuh root)")
    return "📜 Log error terakhir\n" + redact(body)[-3000:]


def restart_service(unit):
    if os.geteuid() != 0:
        return "❌ Restart butuh root. Jalankan bot sebagai root via systemd."
    rc, out, err = run(["systemctl", "restart", unit], timeout=60)
    if rc == 0 and service_state(unit) == "active":
        return f"✅ {unit} direstart, status: active"
    return f"❌ Gagal restart/verifikasi {unit} ({service_state(unit)}): {redact(err or out)}"


HELP = ("🤖 STB Farhan\n/status - ringkasan server\n/suhu - suhu CPU\n"
        "/ip - IP LAN + Tailscale\n/services - status service\n"
        "/log - log error terakhir\n/restart_adguard - restart AdGuard\n"
        "/restart_tailscale - restart Tailscale\n/help - bantuan")


def handle(raw_text):
    stripped = (raw_text or "").strip()
    if not stripped.startswith("/"):
        return HELP
    cmd = stripped.split()[0][1:].split("@")[0].lower()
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


def _open_dir_nofollow(dir_path, create_leaf_700=False):
    apath = os.path.abspath(dir_path)
    parts = [p for p in apath.split("/") if p]
    dfd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        for idx, part in enumerate(parts):
            is_last = idx == len(parts) - 1
            if create_leaf_700 and is_last:
                try:
                    os.mkdir(part, 0o700, dir_fd=dfd)
                except FileExistsError:
                    pass
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                          dir_fd=dfd)
            os.close(dfd)
            dfd = nxt
            if create_leaf_700 and is_last:
                st = os.fstat(dfd)
                if st.st_uid != os.geteuid() or (st.st_mode & 0o077) != 0:
                    raise OSError(f"direktori lock {apath} bukan milik UID {os.geteuid()} mode 0700")
        st_final = os.fstat(dfd)
        if st_final.st_uid != os.geteuid() and os.geteuid() != 0:
            raise OSError(f"direktori lock {apath} bukan milik UID {os.geteuid()}")
        if st_final.st_mode & 0o022:
            raise OSError(f"direktori lock {apath} group/other-writable")
        return dfd
    except BaseException:
        os.close(dfd)
        raise


def _acquire_singleton_lock():
    uid = os.geteuid()
    if uid == 0:
        dfd = _open_dir_nofollow("/run", create_leaf_700=False)
        lock_name = "stb_farhan_bot.lock"
    else:
        xdg = os.environ.get("XDG_RUNTIME_DIR", "").strip()
        dfd = None
        if xdg and xdg.startswith("/"):
            try:
                dfd = _open_dir_nofollow(xdg, create_leaf_700=False)
            except OSError:
                dfd = None
        if dfd is None:
            dfd = _open_dir_nofollow(f"/tmp/.stb_farhan_bot_{uid}", create_leaf_700=True)
        lock_name = "bot.lock"
    fd = None
    try:
        fd = os.open(lock_name, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=dfd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != uid:
            raise OSError("lockfile bukan file reguler milik user ini")
        os.fchmod(fd, 0o600)
        return os.fdopen(fd, "r+", encoding="utf-8")
    except BaseException:
        if fd is not None:
            os.close(fd)
        raise
    finally:
        os.close(dfd)


class Bot:
    MAX_API_BYTES = 2 * 1024 * 1024

    def __init__(self, token, allowed):
        self.token = token
        self.allowed = allowed
        self.offset = 0
        self.last_alert_mono = None

    def api(self, method, **params):
        data = urllib.parse.urlencode(params).encode("utf-8")
        req = urllib.request.Request(
            f"https://api.telegram.org/bot{self.token}/{method}", data=data)
        with urllib.request.urlopen(req, timeout=35) as r:
            raw = r.read(self.MAX_API_BYTES + 1)
        if len(raw) > self.MAX_API_BYTES:
            raise ValueError(f"respons Telegram {method} melebihi batas {self.MAX_API_BYTES} byte")
        return json.loads(raw.decode("utf-8"))

    def send(self, chat_id, text):
        try:
            self.api("sendMessage", chat_id=chat_id, text=str(text or "")[:4000])
        except Exception as e:
            print(f"send gagal: {redact(e)}", file=sys.stderr)

    def check_temp_alert(self):
        thr_raw = os.environ.get("STB_TEMP_ALERT_C", "").strip()
        if not thr_raw:
            return
        try:
            thr_val = float(thr_raw)
        except ValueError:
            return
        if not math.isfinite(thr_val) or not (20.0 <= thr_val <= 120.0):
            return
        t = cpu_temp()
        now_mono = time.monotonic()
        if (t is not None and t >= thr_val
                and (self.last_alert_mono is None or now_mono - self.last_alert_mono > 1800)):
            self.last_alert_mono = now_mono
            for uid in self.allowed:
                self.send(uid, f"⚠️ STB Farhan panas: {t:.1f}°C (batas {thr_val:.1f}°C)")

    def poll(self):
        allowed_upd = json.dumps(["message"])
        try:
            init_updates = self.api(
                "getUpdates", offset=-1, limit=1, timeout=5, allowed_updates=allowed_upd
            ).get("result", [])
            if init_updates:
                self.offset = init_updates[-1]["update_id"] + 1
        except Exception:
            pass
        while True:
            try:
                # limit=10 + allowed_updates=["message"] mencegah 100-update flood > 2 MiB
                resp = self.api(
                    "getUpdates", offset=self.offset, limit=10,
                    timeout=30, allowed_updates=allowed_upd,
                )
                for upd in resp.get("result", []):
                    self.offset = upd["update_id"] + 1
                    msg = upd.get("message") or {}
                    uid = (msg.get("from") or {}).get("id")
                    chat = msg.get("chat") or {}
                    text = msg.get("text") or ""
                    if uid not in self.allowed or chat.get("type") != "private":
                        continue
                    self.send(chat["id"], handle(text))
                self.check_temp_alert()
            except urllib.error.HTTPError as e:
                print(f"poll HTTP error ({e.code}): {redact(e)}", file=sys.stderr)
                time.sleep(30 if e.code in (409, 429) else 5)
            except Exception as e:
                print(f"poll error: {redact(e)}", file=sys.stderr)
                time.sleep(5)


def self_test():
    checks = [
        ("help diawali ikon bot", handle("/help").startswith("🤖")),
        ("teks biasa tanpa / tidak memicu restart", handle("restart_adguard") == HELP),
        ("daftar restartable tepat 2 service", set(RESTARTABLE.values()) == {"AdGuardHome", "tailscaled"}),
        ("redact URL bot token", "1234567" not in redact("https://api.telegram.org/bot1234567:ABCDEFGHIJKLMNOPQRSTUV/getMe")),
        ("redact raw token tanpa prefix bot", "1234567" not in redact("err: 1234567:ABCDEFGHIJKLMNOPQRSTUV")),
        ("redact Bearer & tskey", "rahasia123" not in redact("Authorization: Bearer rahasia123 tskey-auth-rahasia123")),
        ("mem_info & load_avg berjalan", isinstance(mem_info(), tuple) and isinstance(load_avg(), str)),
    ]
    bad = [label for label, ok in checks if not ok]
    if bad:
        print(f"self-test FAIL: {bad}", file=sys.stderr)
        return 1
    print(f"self-test PASS v{VERSION} ({platform.machine()})")
    return 0


def main(argv):
    if "--self-test" in argv:
        return self_test()
    if "--status" in argv:
        print(status_text())
        return 0
    token = os.environ.pop("TELEGRAM_BOT_TOKEN", "").strip()
    if token:
        _ACTIVE_SECRETS.add(token)
        _ACTIVE_SECRETS.add(urllib.parse.quote(token, safe=""))
    raw_ids = os.environ.get("TELEGRAM_ALLOWED_IDS", "")
    try:
        allowed = {int(x.strip()) for x in raw_ids.split(",") if x.strip()}
    except ValueError:
        print("TELEGRAM_ALLOWED_IDS harus berupa daftar integer ID akun Telegram dipisah koma.",
              file=sys.stderr)
        return 2
    if not token or not allowed:
        print("Set env TELEGRAM_BOT_TOKEN dan TELEGRAM_ALLOWED_IDS dulu. "
              "Lihat docs/stb-farhan-bot.md", file=sys.stderr)
        return 2
    if not _TOKEN_FORMAT_RE.fullmatch(token):
        print("Format TELEGRAM_BOT_TOKEN tidak valid (harus <bot_id>:<secret> tanpa kutip/spasi).",
              file=sys.stderr)
        return 2
    try:
        lock_f = _acquire_singleton_lock()
    except OSError as e:
        print(f"Lockfile tidak aman/tidak bisa dibuka: {e}", file=sys.stderr)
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

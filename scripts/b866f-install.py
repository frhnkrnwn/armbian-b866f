#!/usr/bin/env python3
"""
b866f-install.py : pasang hook "boot dari USB" di env U-Boot ZTE B866F lewat ADB.

Syarat:
  - Android di B866F sudah root (Magisk/su) dan ADB aktif (USB atau jaringan).
  - PC punya `adb` dan Python 3.

Pemakaian:
  python3 b866f-install.py [-s SERIAL] [--yes]                pasang hook (tanpa --yes = dry-run exit 3)
  python3 b866f-install.py [-s SERIAL] --restore BACKUP.img [--yes]  kembalikan env asli
  python3 b866f-install.py [-s SERIAL] --status               lihat apakah hook sudah terpasang

Setelah hook terpasang, setiap boot U-Boot mencari file `aml_autoscript` di
flashdisk (partisi 1, FAT32). Kalau ada -> boot Armbian. Kalau flashdisk
dicabut -> Android boot seperti biasa.
"""
import argparse
import hashlib
import os
import re
import secrets
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import time
import zlib

ENV_SIZE = 0x10000          # U-Boot B866F: 2 salinan env @0x0 dan @0x10000, masing-masing 64 KiB
DRY_RUN_EXIT = 3            # dry-run tidak menulis /dev/block/env != sukses (exit 0)
TMP = "/data/local/tmp"
USBTRY = ('setenv bootargs ${bootargs} b866f=pre; if usb start 0; then setenv bootargs ${bootargs} b866f=usb0; '
          'else if usb start 1; then setenv bootargs ${bootargs} b866f=usb1; fi; fi; usb info; '
          'if fatload usb 0 ${loadaddr_kernel} aml_autoscript; then setenv bootargs ${bootargs} b866f=fat; '
          'autoscr ${loadaddr_kernel}; else if fatload usb 0:1 ${loadaddr_kernel} aml_autoscript; then '
          'setenv bootargs ${bootargs} b866f=fat01; autoscr ${loadaddr_kernel}; fi; fi;')
HOOK = b"run b866f_usbtry;"

_FOREIGN_UNITS = (
    "hg680p", "b860h", "b860hv5", "dv8910", "s905x", "s905x2", "s905x3", "s905x4",
    "s905w", "s905d", "s905l", "s905l3", "s805x", "s805x2", "s912", "s922x",
    "a311d", "a311d2", "g12a", "g12b", "gxl", "gxlx", "gxm", "gxbb",
    "sm1", "sc2", "axg", "aq222", "ap222", "t95w2", "ah212", "ba400", "av400",
    "tanixw2", "tanix", "tanixtx3", "vontarw2", "vontarx2", "vontarx2slow",
    "vontarx4", "vontar", "h96maxw2", "h96maxw2slow", "h96maxx3",
    "h96proplus", "h96", "x96miniw2", "x96mini", "x96max", "x96air",
    "x96x4", "x96", "x88prox3", "khadas", "kvim1s", "vim1s", "vim2", "vim3", "vim3l",
    "vim4", "odroid", "radxa", "bananapi", "libretech", "ugoos", "ugoosx3pro",
    "beelink", "beelinkgtking", "gtking", "mecool", "nexbox", "wetek",
    "dreambox", "phicomm", "xiaomi", "vero4k", "km8pro", "tox1", "t96z",
    "a95x", "a95x1g", "a95xf2", "a95xf3", "hk1", "hk1x3", "sei510", "sei610",
)
_SUFFIX_UNITS = (
    "pro", "plus", "max", "ultra", "lite", "mini", "se",
    "v2", "v3", "v4", "slow", "rev2", "rev3", "gbit", "gigabit",
)
_ALLOWED_ANDROID_DT_COMPAT = frozenset({
    "zte,b866f", "b866f", "amlogic,s905y4", "amlogic,s905w2",
    "amlogic,ap201", "amlogic,s4", "s4_s905y4_kvim1s", "s4_s905y4_ap201",
})
_ALLOWED_ANDROID_DT_MODEL = frozenset({
    "zte", "b866f", "v1", "1", "stb", "s905y4", "s905w2",
    "amlogic", "meson", "s4", "ap201", "reference", "board",
})


def _has_malformed_identity_punct(text):
    if not isinstance(text, str):
        return True
    low = text.lower()
    if "+" in low or "--" in low or "__" in low or ".." in low:
        return True
    for seg in re.split(r"[\s,]+", low.strip()):
        if not seg:
            continue
        if seg[0] in "-_." or seg[-1] in "-_.":
            return True
        if ("b866" in seg or "v2fa" in seg) and not seg.isalnum():
            return True
    return False


def _identity_tokens(*texts):
    if any(not isinstance(t, str) for t in texts):
        return ["__invalid_type__"]
    raw = " ".join(texts).lower()
    out = re.findall(r"[a-z0-9]+(?:[-_][a-z0-9]+)*", raw)
    for dotted in re.findall(r"[a-z0-9]+(?:[-_.][a-z0-9]+)+", raw):
        if ("b866" in dotted or "v2fa" in dotted) and dotted not in out:
            out.append(dotted)
    return out


def _b866f_android_identity_ok(props_text, dt_compat, dt_model=None):
    """(ok, alasan): wajib B866F eksak dengan whitelist DT positif; tolak V2FA/ap222/t95w2/asing."""
    if not isinstance(props_text, str) or not isinstance(dt_compat, str):
        return False, "tipe identitas Android/DT tidak valid"
    if dt_model is None:
        # Kompatibel pemanggilan 2-argumen pada tes sintetis: baris pertama compat, sisanya model
        parts = [ln.strip() for ln in dt_compat.splitlines() if ln.strip()]
        compat_raw = parts[0] if parts else ""
        model_raw = " ".join(parts[1:]) if len(parts) > 1 else "ZTE B866F"
    else:
        if not isinstance(dt_model, str):
            return False, "tipe model DT tidak valid"
        compat_raw = dt_compat.strip()
        model_raw = dt_model.strip()
    if not props_text.strip() or not compat_raw or not model_raw:
        return False, "properti Android atau compatible/model /proc/device-tree kosong"
    for txt in (props_text, compat_raw, model_raw):
        if any((ord(c) < 32 and c not in "\t\n\r ") or ord(c) >= 127 for c in txt):
            return False, "identitas memuat byte non-ASCII/kontrol"
    if (_has_malformed_identity_punct(props_text)
            or _has_malformed_identity_punct(compat_raw)
            or _has_malformed_identity_punct(model_raw)):
        return False, "terdeteksi simbol suffix/pemisah gantung (+/-/._) pada identitas"
    # Normalisasi "amlogic, s4" vendor kernel lama -> "amlogic,s4"
    norm_compat = re.sub(r"amlogic,\s+([a-z0-9_]+)", r"amlogic,\1", compat_raw.lower())
    entries = norm_compat.split()
    entry_set = set(entries)
    soc_ok = ("amlogic,s4" in entry_set
              or ("zte,b866f" in entry_set and bool(entry_set & {"s4_s905y4_kvim1s", "s4_s905y4_ap201"})))
    if not soc_ok:
        return False, f"/proc/device-tree/compatible bukan SoC Amlogic S4 eksak ({compat_raw!r})"
    if not (entry_set <= _ALLOWED_ANDROID_DT_COMPAT):
        return False, f"compatible DT di luar whitelist B866F ({sorted(entry_set)!r})"
    model_toks = _identity_tokens(model_raw)
    if not model_toks or not (set(model_toks) <= _ALLOWED_ANDROID_DT_MODEL):
        return False, f"model DT di luar whitelist B866F ({model_raw!r})"
    prop_toks = _identity_tokens(props_text)
    all_toks = _identity_tokens(props_text, norm_compat, model_raw)
    for unit in all_toks:
        if unit == "b866f":
            continue
        if unit == "__invalid_type__" or unit in _SUFFIX_UNITS:
            return False, f"terdeteksi varian/suffix tidak didukung ({unit!r})"
        if "b866" in unit or "v2fa" in unit:
            return False, f"terdeteksi B866V2FA/varian berpemisah ({unit!r}); DILARANG di luar B866F"
        if any(unit == f or unit.startswith((f + "-", f + "_")) for f in _FOREIGN_UNITS):
            return False, f"terdeteksi board asing ({unit!r})"
    if "b866f" not in prop_toks:
        return False, f"properti Android tidak mengonfirmasi unit eksak B866F ({props_text!r})"
    return True, "OK"


def _open_local_parent_dirfd(path):
    if not isinstance(path, str) or not path or "\x00" in path:
        sys.exit(f"GAGAL: path lokal tidak valid: {path!r}")
    apath = os.path.abspath(path)
    parent, base = os.path.dirname(apath), os.path.basename(apath)
    if not base or base in (".", "..") or apath == "/":
        sys.exit(f"GAGAL: nama file lokal tidak valid: {path!r}")
    dfd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        for part in [p for p in parent.split("/") if p]:
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                          dir_fd=dfd)
            os.close(dfd)
            dfd = nxt
    except OSError as e:
        os.close(dfd)
        sys.exit(f"GAGAL: direktori induk {parent} tidak valid/berupa symlink: {e}")
    return dfd, base


def _read_local_nofollow(path, expected_size=None):
    dfd, base = _open_local_parent_dirfd(path)
    try:
        fd = os.open(base, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dfd)
    except OSError as e:
        os.close(dfd)
        sys.exit(f"GAGAL: tidak bisa membuka file reguler {path}: {e}")
    os.close(dfd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            sys.exit(f"GAGAL: bukan file reguler: {path}")
        if expected_size is not None and st.st_size != expected_size:
            sys.exit(f"GAGAL: ukuran file {path} {st.st_size} != {expected_size}")
        max_len = (expected_size or (4 * ENV_SIZE)) + 1
        chunks = []
        total = 0
        while total < max_len:
            ch = os.read(fd, min(65536, max_len - total))
            if not ch:
                break
            total += len(ch)
            chunks.append(ch)
        data = b"".join(chunks)
    finally:
        os.close(fd)
    if expected_size is not None and len(data) != expected_size:
        sys.exit(f"GAGAL: pembacaan {path} tidak utuh ({len(data)} byte)")
    return data


def _write_local_nofollow(path, data):
    dfd, base = _open_local_parent_dirfd(path)
    fd = None
    try:
        try:
            fd = os.open(base, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                         0o600, dir_fd=dfd)
        except OSError as e:
            sys.exit(f"GAGAL: tidak bisa membuat file baru anti-symlink {path}: {e}")
        with os.fdopen(fd, "wb") as fh:
            fd = None
            fh.write(data)
            fh.flush()
            os.fchmod(fh.fileno(), 0o600)
            os.fsync(fh.fileno())
        os.fsync(dfd)
    finally:
        if fd is not None:
            os.close(fd)
        os.close(dfd)


def adb(args, *cmd, check=True, binary=False):
    full = ["adb"] + (["-s", args.serial] if args.serial else []) + list(cmd)
    env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR")
           if k in os.environ}
    env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    try:
        proc = subprocess.Popen(
            full, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env=env, start_new_session=True,
        )
    except OSError as e:
        sys.exit(f"GAGAL menjalankan adb: {e}")
    try:
        out_b, err_b = proc.communicate(timeout=30)
    except subprocess.TimeoutExpired:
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
        sys.exit(f"GAGAL: adb timeout 30 detik: {' '.join(full)}")
    if check and proc.returncode != 0:
        sys.exit(f"GAGAL: {' '.join(full)}\n{err_b.decode(errors='replace')}")
    return out_b if binary else out_b.decode(errors="replace").replace("\r", "")


def su(args, cmd):
    if "'" in cmd:
        sys.exit("GAGAL internal: tanda kutip tunggal tidak diizinkan pada perintah su")
    out = adb(args, "shell", f"su -c '{cmd}; printf \"\\n__RC__%d\\n\" $?'")
    m = re.search(r"(?:^|\n)__RC__(\d+)\s*\Z", out)
    if not m or m.group(1) != "0":
        sys.exit(f"GAGAL perintah root: {cmd}\n{out}")
    return out[:m.start()]


def parse_env(blk):
    if len(blk) != ENV_SIZE:
        return None
    crc = struct.unpack("<I", blk[:4])[0]
    if zlib.crc32(blk[4:]) & 0xffffffff != crc:
        return None
    env_dict = {}
    for item in bytes(blk[4:]).split(b"\0"):
        if not item:
            break  # U-Boot env berakhir tepat pada double-NUL (\0\0) pertama
        if b"=" in item:
            k, v = item.split(b"=", 1)
            env_dict[k] = v
    return env_dict


def build_env(env):
    data = b"\0".join(k + b"=" + v for k, v in env.items()) + b"\0\0"
    if len(data) > ENV_SIZE - 4:
        sys.exit("GAGAL: env terlalu besar")
    data = data.ljust(ENV_SIZE - 4, b"\0")
    return struct.pack("<I", zlib.crc32(data) & 0xffffffff) + data


def _is_fully_hooked(envs):
    usbtry_b = USBTRY.encode("ascii")
    hook_re = re.compile(rb"(?:^|;)\s*" + re.escape(HOOK))
    return all(
        e is not None
        and hook_re.search(e.get(b"preboot", b"")) is not None
        and e.get(b"b866f_usbtry") == usbtry_b
        for e in envs
    )


def read_env_bytes(args):
    """Tarik 128 KiB /dev/block/env lewat subdirektori temp 0700 lokal & remote (tanpa nyentuh CWD)."""
    tok = secrets.token_hex(6)
    tmp_d = f"{TMP}/b866f_rd_{os.getpid()}_{tok}"
    tmp_f = f"{tmp_d}/env.img"
    local_stage_dir = tempfile.mkdtemp(prefix="b866f-stage-")
    os.chmod(local_stage_dir, 0o700)
    local_stage_f = os.path.join(local_stage_dir, "env.img")
    try:
        su(args, f"umask 077 && mkdir {tmp_d} && test ! -L {tmp_d} "
                 f"&& dd if=/dev/block/env of={tmp_f} bs=65536 count=2 "
                 f"&& chown -R 2000:2000 {tmp_d} && chmod 700 {tmp_d} && chmod 600 {tmp_f}")
        try:
            adb(args, "pull", tmp_f, local_stage_f)
        finally:
            su(args, f"rm -rf {tmp_d}")
        return _read_local_nofollow(local_stage_f, expected_size=2 * ENV_SIZE)
    finally:
        shutil.rmtree(local_stage_dir, ignore_errors=True)


def read_env(args, out):
    data = read_env_bytes(args)
    _write_local_nofollow(out, data)
    return data


def write_env_bytes(args, payload):
    if not isinstance(payload, (bytes, bytearray)) or len(payload) != 2 * ENV_SIZE:
        sys.exit(f"GAGAL: ukuran payload env tidak valid ({len(payload) if isinstance(payload, (bytes, bytearray)) else 'non-bytes'})")
    expected_len = 2 * ENV_SIZE
    expected_sha = hashlib.sha256(payload).hexdigest()
    local_stage_dir = tempfile.mkdtemp(prefix="b866f-push-")
    os.chmod(local_stage_dir, 0o700)
    local_stage_f = os.path.join(local_stage_dir, "env.img")
    tok = secrets.token_hex(6)
    tmp_d = f"{TMP}/b866f_wr_{os.getpid()}_{tok}"
    tmp_f = f"{tmp_d}/env.img"
    try:
        _write_local_nofollow(local_stage_f, bytes(payload))
        su(args, f"umask 077 && mkdir {tmp_d} && test ! -L {tmp_d} "
                 f"&& chown 2000:2000 {tmp_d} && chmod 700 {tmp_d}")
        try:
            adb(args, "push", local_stage_f, tmp_f)
            # Rebut kepemilikan ke root 0:0 SEBELUM verifikasi ukuran + SHA256 + dd
            # agar proses UID 2000 (shell) lain tidak bisa memodifikasi tmp_f (TOCTOU).
            su(args,
               f"test -d {tmp_d} && test ! -L {tmp_d} && chown 0:0 {tmp_d} && chmod 700 {tmp_d} "
               f"&& test -f {tmp_f} && test ! -L {tmp_f} && chown 0:0 {tmp_f} && chmod 600 {tmp_f} "
               f"&& test $(wc -c < {tmp_f}) -eq {expected_len} "
               f"&& test $(sha256sum {tmp_f} | cut -d\" \" -f1) = {expected_sha} "
               f"&& dd if={tmp_f} of=/dev/block/env bs=65536 count=2 conv=fsync && sync")
        finally:
            su(args, f"rm -rf {tmp_d}")
    finally:
        shutil.rmtree(local_stage_dir, ignore_errors=True)


def check_device(args):
    if "uid=0" not in su(args, "id"):
        sys.exit("GAGAL: tidak dapat root (su). Pastikan Android sudah di-root dan izinkan 'Shell' di Magisk.")
    plat = adb(args, "shell", "getprop ro.board.platform").strip()
    if plat != "s4":
        sys.exit(f"GAGAL: platform '{plat}', bukan Amlogic S4 (S905Y4). Installer ini khusus ZTE B866F.")
    dt_compat = su(args, "test -f /proc/device-tree/compatible && cat /proc/device-tree/compatible").replace("\x00", " ").strip()
    dt_model = su(args, "test -f /proc/device-tree/model && cat /proc/device-tree/model").replace("\x00", " ").strip()
    prop_names = (
        "ro.product.model", "ro.product.device", "ro.product.name",
        "ro.build.product", "ro.boot.hardware",
        "ro.product.vendor.model", "ro.product.vendor.device",
        "ro.product.odm.model", "ro.product.odm.device",
        "ro.product.system.model", "ro.product.system.device",
    )
    ident = " ".join(adb(args, "shell", f"getprop {p}").strip() for p in prop_names)
    ok_id, reason = _b866f_android_identity_ok(ident, dt_compat, dt_model)
    if not ok_id:
        sys.exit(f"GAGAL (fail-closed): {reason}. Installer hook B866F DILARANG di B866V2FA/board lain.")
    env_sz = su(args, "test -b /dev/block/env && test ! -f /dev/block/env && blockdev --getsize64 /dev/block/env").strip()
    if not env_sz.isdigit() or int(env_sz) < 2 * ENV_SIZE:
        sys.exit(f"GAGAL: /dev/block/env bukan block device valid atau ukuran terlalu kecil ({env_sz!r}).")


def main():
    ap = argparse.ArgumentParser(allow_abbrev=False,
                                 description="Pasang hook boot USB Armbian di ZTE B866F")
    ap.add_argument("-s", "--serial", help="serial/IP adb, mis. 192.168.1.21:5555")
    ap.add_argument("--restore", metavar="BACKUP.img", help="kembalikan env dari file backup")
    ap.add_argument("--status", action="store_true", help="cek status hook saja")
    ap.add_argument("--yes", action="store_true",
                    help="eksekusi penulisan nyata ke /dev/block/env (tanpa ini = dry-run exit 3)")
    args = ap.parse_args()
    if args.restore and args.status:
        ap.error("--restore dan --status tidak boleh dipakai bersamaan")
    if args.status and args.yes:
        ap.error("--status bersifat read-only dan tidak menerima --yes")

    stamp = f"{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(3)}"

    if args.restore:
        d = _read_local_nofollow(args.restore, expected_size=2 * ENV_SIZE)
        if parse_env(d[:ENV_SIZE]) is None and parse_env(d[ENV_SIZE:]) is None:
            sys.exit("GAGAL: file backup tidak valid (CRC kedua salinan tidak valid)")
        check_device(args)
        if not args.yes:
            print(f"[DRY-RUN] Backup {args.restore} & perangkat B866F tervalidasi. "
                  "Tambahkan '--yes' untuk menulis ke /dev/block/env.")
            return DRY_RUN_EXIT
        read_env(args, f"b866f-env-sebelum-restore-{stamp}.img")
        write_env_bytes(args, d)
        check = read_env_bytes(args)
        if check != d:
            sys.exit("GAGAL verifikasi restore: env di box != file backup")
        print("Env asli dikembalikan. Reboot box untuk kembali ke perilaku pabrik.")
        return 0

    check_device(args)
    raw_env = read_env_bytes(args)
    d = bytearray(raw_env)
    envs = [parse_env(d[o:o + ENV_SIZE]) for o in (0, ENV_SIZE)]
    if envs[0] is None and envs[1] is None:
        sys.exit("GAGAL: CRC kedua salinan env tidak valid; dibatalkan demi keamanan")
    hooked = _is_fully_hooked(envs)
    if args.status:
        print("Hook boot USB: " + ("TERPASANG" if hooked else "belum terpasang"))
        return 0
    if not args.yes:
        print(f"[DRY-RUN] Perangkat B866F terverifikasi (hook saat ini: {'TERPASANG' if hooked else 'belum'}). "
              "Tambahkan '--yes' untuk menulis hook ke /dev/block/env.")
        return DRY_RUN_EXIT

    backup = f"b866f-env-backup-{stamp}.img"
    _write_local_nofollow(backup, raw_env)
    print(f"Backup env asli: {backup}  (SIMPAN file ini!)")
    failed = any(e is not None and e.get(b"b866f_fail") == b"2" for e in envs)
    if hooked and not failed:
        print("Hook sudah terpasang utuh di kedua salinan env, tidak ada yang diubah.")
        return 0
    if hooked:
        print("Status 'Armbian gagal 2x' direset, boot berikutnya mencoba Armbian lagi.")

    for i, o in enumerate((0, ENV_SIZE)):
        env = dict(envs[i]) if envs[i] is not None else dict(envs[1 - i])
        env[b"b866f_usbtry"] = USBTRY.encode("ascii")
        pre = env.get(b"preboot", b"")
        if re.search(rb"(?:^|;)\s*" + re.escape(HOOK), pre) is None:
            pre_s = pre.rstrip()
            env[b"preboot"] = (pre_s + (b" " if pre_s.endswith(b";") else b"; ") + HOOK) if pre_s else HOOK
        for k in (b"b866f_tried", b"b866f_fail", b"b866f_tok", b"b866f_fresh"):
            env.pop(k, None)
        d[o:o + ENV_SIZE] = build_env(env)

    expected_bytes = bytes(d)
    write_env_bytes(args, expected_bytes)
    check = read_env_bytes(args)
    parsed_chk = [parse_env(check[o:o + ENV_SIZE]) for o in (0, ENV_SIZE)]
    if check != expected_bytes or not _is_fully_hooked(parsed_chk):
        sys.exit(f"GAGAL verifikasi byte-per-byte! Kembalikan dengan: python3 {sys.argv[0]} --restore {backup} --yes")
    print("Hook boot USB TERPASANG dan terverifikasi identik di kedua salinan env.")
    print("Colok flashdisk Armbian B866F, lalu reboot box (adb reboot).")
    return 0


if __name__ == "__main__":
    sys.exit(main())

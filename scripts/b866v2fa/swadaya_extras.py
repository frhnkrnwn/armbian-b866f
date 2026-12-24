#!/usr/bin/env python3
# VARIAN B866V2FA (generate: scripts/b866v2fa/make_variant.py) - guard khusus B866V2FA.
# DILARANG pakai b866f-install.py Didik di box ini. Audit ulang tiga file tetap wajib, jangan klaim aman.
import glob
import hashlib
import hmac
import json
import os
import platform
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request
from datetime import datetime

EXTRAS_VERSION = "1.2.1"
DRY_RUN_EXIT = 3  # dry-run tidak dieksekusi != sukses (exit 0)

# === BEGIN SWADAYA UNIFIED HARDENED CORE ===
_TRUSTED_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
_LOOP_GET_STATUS64 = 0x4C05

_FOREIGN_UNITS = (
    "hg680p", "b860h", "b860hv5", "dv8910", "s905x", "s905x2", "s905x3", "s905x4",
    "s905w", "s905d", "s905l", "s905l3", "s805x", "s805x2", "s912", "s922x",
    "a311d", "a311d2", "g12a", "g12b", "gxl", "gxlx", "gxm", "gxbb",
    "sm1", "sc2", "axg", "aq222", "ah212", "ba400", "av400",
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

_GENERIC_AP201_COMPAT = frozenset({
    "amlogic,ap201", "amlogic,s905w2", "amlogic,s905y4", "amlogic,s4",
})
_GENERIC_AP201_MODEL = frozenset({
    "amlogic", "meson", "s4", "s905w2", "s905y4", "ap201", "reference", "board",
})
_GENERIC_T95_COMPAT = frozenset({
    "t95w2", "amlogic,ap222", "amlogic,s905y4", "amlogic,s4",
})
_GENERIC_T95_MODEL = frozenset({
    "amlogic", "meson", "s4", "s905y4", "ap222", "t95", "w2", "t95w2",
    "reference", "board",
})


def _has_malformed_identity_punct(text):
    """True bila teks identitas memuat simbol suffix (+) atau pemisah gantung/ganda."""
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
    """Unit identitas utuh; pemisah -/_ (dan . pada unit b866/v2fa) dipertahankan.

    "zte,b866f amlogic,s4" -> [zte, b866f, amlogic, s4], sedangkan
    "b866-v2fa", "b866f-pro", "b866v2fa_x", "b866f.custom" tetap unit utuh
    yang TIDAK sama dengan token eksak b866f/b866v2fa.
    """
    if any(not isinstance(t, str) for t in texts):
        return ["__invalid_type__"]
    raw = " ".join(texts).lower()
    out = re.findall(r"[a-z0-9]+(?:[-_][a-z0-9]+)*", raw)
    for dotted in re.findall(r"[a-z0-9]+(?:[-_.][a-z0-9]+)+", raw):
        if ("b866" in dotted or "v2fa" in dotted) and dotted not in out:
            out.append(dotted)
    return out


def _identity_conflict(allowed, *texts):
    """True bila ada unit mirip-model/asing/suffix/simbol yang bukan persis `allowed`."""
    if not isinstance(allowed, str) or any(not isinstance(t, str) for t in texts):
        return True
    if any(_has_malformed_identity_punct(t) for t in texts):
        return True
    for unit in _identity_tokens(*texts):
        if unit == allowed:
            continue
        if unit == "__invalid_type__" or unit in _SUFFIX_UNITS:
            return True
        if "b866" in unit or "v2fa" in unit:
            return True
        if any(unit == f or unit.startswith((f + "-", f + "_"))
               for f in _FOREIGN_UNITS):
            return True
    return False


def _is_b866v2fa(*texts):
    """True hanya unit eksak b866v2fa (berpemisah/bersuffix/parsial bukan bukti)."""
    if any(_has_malformed_identity_punct(t) for t in texts if isinstance(t, str)):
        return False
    return "b866v2fa" in _identity_tokens(*texts)


def _read_fd_all(fd, max_bytes):
    """Baca penuh FD hingga EOF dalam loop (aman untuk procfs seq_file > 4 KiB)."""
    chunks = []
    total = 0
    while True:
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise OSError(f"ukuran melebihi batas {max_bytes} byte")
        chunks.append(chunk)
    return b"".join(chunks)


def _open_parent_dirfd(path, allow_usrmerge_read=False, require_root_owned=False):
    """(dir_fd, parent_path, basename) dengan O_NOFOLLOW di tiap komponen."""
    if not isinstance(path, str) or not path or "\x00" in path:
        raise OSError(f"path tidak valid: {path!r}")
    apath = os.path.abspath(path)
    parent, base = os.path.dirname(apath), os.path.basename(apath)
    if not base or base in (".", "..") or apath == "/":
        raise OSError(f"path target tidak valid: {path!r}")
    check_owner = bool(require_root_owned and hasattr(os, "geteuid") and os.geteuid() == 0)
    dfd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    parts = [p for p in parent.split("/") if p]
    try:
        if check_owner:
            rst = os.fstat(dfd)
            if rst.st_uid != 0 or (rst.st_mode & 0o022):
                raise OSError("direktori root / bukan milik root atau group/other-writable")
        cur_p = ""
        for idx, part in enumerate(parts):
            cur_p += "/" + part
            if (allow_usrmerge_read and idx == 0
                    and part in ("lib", "bin", "sbin")
                    and os.path.islink("/" + part)):
                target = os.readlink("/" + part)
                if target not in (f"usr/{part}", f"/usr/{part}"):
                    raise OSError(f"symlink top-level tidak sah: /{part} -> {target}")
                for sub in ("usr", part):
                    nxt = os.open(sub, os.O_RDONLY | os.O_DIRECTORY
                                  | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dfd)
                    os.close(dfd)
                    dfd = nxt
                continue
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY
                          | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dfd)
            os.close(dfd)
            dfd = nxt
            if check_owner:
                pst = os.fstat(dfd)
                if pst.st_uid != 0:
                    raise OSError(f"direktori ancestor bukan milik root: {cur_p}")
                if pst.st_mode & 0o022:
                    raise OSError(f"direktori ancestor group/other-writable: {cur_p}")
    except OSError:
        os.close(dfd)
        raise
    return dfd, parent, base


def _read_regular_bytes(path, max_bytes=1048576, allow_usrmerge=False):
    """Baca file reguler anti-symlink (termasuk semua ancestor) dengan batas ukuran."""
    dfd, _parent, base = _open_parent_dirfd(path, allow_usrmerge_read=allow_usrmerge)
    try:
        fd = os.open(base, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dfd)
    finally:
        os.close(dfd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"bukan file reguler: {path}")
        if st.st_size > max_bytes:
            raise OSError(f"file melebihi batas {max_bytes} byte: {path}")
        return _read_fd_all(fd, max_bytes)
    finally:
        os.close(fd)


def _read_regular_text(path, max_bytes=1048576, allow_usrmerge=False):
    """Baca teks UTF-8 ketat dari file reguler anti-symlink tanpa byte NUL."""
    data = _read_regular_bytes(path, max_bytes=max_bytes, allow_usrmerge=allow_usrmerge)
    if b"\x00" in data:
        raise OSError(f"file memuat byte NUL: {path}")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as e:
        raise OSError(f"file bukan UTF-8 valid: {path}") from e


def _read_dt_ascii(path):
    """Baca properti device-tree ASCII bersih anti-symlink; None bila gagal/non-ASCII."""
    try:
        raw = _read_regular_bytes(path, max_bytes=65536)
    except OSError:
        return None
    if not raw:
        return None
    for b in raw:
        if not (b == 0 or b in (9, 10, 13) or 32 <= b <= 126):
            return None
    text = raw.replace(b"\x00", b" ").decode("ascii").strip().lower()
    return text if text else None


def _safe_mkdirs(path, mode=0o755):
    """Buat direktori bertingkat via dir_fd O_NOFOLLOW + fchmod + cek milik root."""
    if not isinstance(path, str) or not path or "\x00" in path:
        raise OSError(f"path direktori tidak valid: {path!r}")
    if not isinstance(mode, int) or isinstance(mode, bool) or (mode & 0o022):
        raise OSError(f"mode direktori tidak boleh group/other-writable: {mode!r}")
    apath = os.path.abspath(path)
    if apath == "/":
        return
    is_root_caller = hasattr(os, "geteuid") and os.geteuid() == 0
    dfd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    cur_p = ""
    try:
        if is_root_caller:
            rst = os.fstat(dfd)
            if rst.st_uid != 0 or (rst.st_mode & 0o022):
                raise OSError("direktori root / bukan milik root atau group/other-writable")
        for part in [p for p in apath.split("/") if p]:
            cur_p += "/" + part
            created = False
            try:
                st = os.stat(part, dir_fd=dfd, follow_symlinks=False)
                if not stat.S_ISDIR(st.st_mode):
                    raise OSError(f"komponen path bukan direktori asli: {cur_p}")
            except FileNotFoundError:
                os.mkdir(part, mode, dir_fd=dfd)
                created = True
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY
                          | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dfd)
            os.close(dfd)
            dfd = nxt
            if created:
                os.fchmod(dfd, mode)
            dst = os.fstat(dfd)
            if is_root_caller and (dst.st_uid != 0 or (dst.st_mode & 0o022)):
                raise OSError(f"direktori {cur_p} bukan milik root atau group/other-writable")
    finally:
        os.close(dfd)


def _critical_dirs_blocker():
    """'' bila direktori sistem kritis dimiliki root (UID 0) dan tidak group/other-writable."""
    for d in (
        "/", "/boot", "/etc", "/etc/apt", "/etc/systemd", "/etc/udev",
        "/usr", "/usr/local", "/var", "/var/lib", "/root",
    ):
        if not os.path.lexists(d):
            if d in ("/", "/boot", "/etc", "/usr", "/var"):
                return f"direktori sistem wajib {d} tidak ditemukan"
            continue
        try:
            st = os.lstat(d)
        except OSError:
            return f"direktori sistem {d} tidak terbaca"
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            return f"path sistem {d} berupa symlink/bukan direktori asli"
        if st.st_uid != 0 or (st.st_mode & 0o022):
            return (
                f"direktori sistem {d} bukan milik root atau group/other-writable "
                f"(uid={st.st_uid} mode={stat.S_IMODE(st.st_mode):04o}; "
                "perbaiki dengan chown 0:0 & chmod 0755)"
            )
    return ""


def _safe_write_text(path, text, mode=0o644, allow_replace_symlink=False):
    """Tulis atomik anti-symlink via dir_fd; verifikasi seluruh ancestor & baca-balik."""
    if not isinstance(text, str):
        raise OSError("konten teks harus berupa str")
    if not isinstance(mode, int) or isinstance(mode, bool) or not (0 <= mode <= 0o7777):
        raise OSError(f"mode file tidak valid: {mode!r}")
    dir_fd, parent, base = _open_parent_dirfd(path, require_root_owned=True)
    tmp = None
    fd = None
    try:
        pst = os.fstat(dir_fd)
        if hasattr(os, "geteuid") and os.geteuid() == 0 and pst.st_uid != 0:
            raise OSError(f"direktori parent bukan milik root: {parent}")
        if pst.st_mode & 0o022:
            raise OSError(f"direktori parent group/other-writable: {parent}")
        try:
            dst_st = os.stat(base, dir_fd=dir_fd, follow_symlinks=False)
            if not (stat.S_ISREG(dst_st.st_mode)
                    or (allow_replace_symlink and stat.S_ISLNK(dst_st.st_mode))):
                raise OSError(f"target bukan file reguler: {path}")
        except FileNotFoundError:
            pass
        for _ in range(20):
            cand = f".swadaya-safe.{secrets.token_hex(8)}"
            try:
                fd = os.open(cand, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                             | os.O_NOFOLLOW | os.O_CLOEXEC, mode, dir_fd=dir_fd)
                tmp = cand
                break
            except FileExistsError:
                continue
        if fd is None:
            raise OSError("nama temp unik tidak bisa dibuat")
        raw_bytes = text.encode("utf-8")
        with os.fdopen(fd, "wb") as fh:
            fd = None
            fh.write(raw_bytes)
            fh.flush()
            os.fchmod(fh.fileno(), mode)
            os.fsync(fh.fileno())
        try:
            dst_st2 = os.stat(base, dir_fd=dir_fd, follow_symlinks=False)
            if not (stat.S_ISREG(dst_st2.st_mode)
                    or (allow_replace_symlink and stat.S_ISLNK(dst_st2.st_mode))):
                raise OSError(f"target berubah jadi non-reguler/symlink: {path}")
        except FileNotFoundError:
            pass
        os.replace(tmp, base, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        tmp = None
        rfd = os.open(base, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
        try:
            rst = os.fstat(rfd)
            if not stat.S_ISREG(rst.st_mode) or (rst.st_mode & 0o7777) != mode:
                raise OSError(f"mode/tipe baca-balik tidak cocok: {path}")
            got = _read_fd_all(rfd, len(raw_bytes) + 1)
        finally:
            os.close(rfd)
        if got != raw_bytes:
            raise OSError(f"verifikasi baca-balik gagal: {path}")
        os.fsync(dir_fd)
    finally:
        if fd is not None:
            os.close(fd)
        if tmp is not None:
            try:
                os.unlink(tmp, dir_fd=dir_fd)
            except OSError:
                pass
        os.close(dir_fd)


def _safe_replace_symlink(target, link_path):
    """Ganti symlink secara atomik via dir_fd O_NOFOLLOW + verifikasi readlink."""
    if not isinstance(target, str) or not target or "\x00" in target:
        raise OSError("target symlink tidak valid")
    dir_fd, parent, base = _open_parent_dirfd(link_path, require_root_owned=True)
    tmp = None
    try:
        pst = os.fstat(dir_fd)
        if hasattr(os, "geteuid") and os.geteuid() == 0 and pst.st_uid != 0:
            raise OSError(f"direktori parent bukan milik root: {parent}")
        if pst.st_mode & 0o022:
            raise OSError(f"direktori parent group/other-writable: {parent}")
        try:
            dst_st = os.stat(base, dir_fd=dir_fd, follow_symlinks=False)
            if stat.S_ISDIR(dst_st.st_mode):
                raise OSError(f"target symlink adalah direktori: {link_path}")
        except FileNotFoundError:
            pass
        for _ in range(20):
            cand = f".swadaya-link.{secrets.token_hex(8)}"
            try:
                os.symlink(target, cand, dir_fd=dir_fd)
                tmp = cand
                break
            except FileExistsError:
                continue
        if tmp is None:
            raise OSError("gagal membuat symlink sementara")
        os.replace(tmp, base, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        tmp = None
        if os.readlink(base, dir_fd=dir_fd) != target:
            raise OSError(f"verifikasi readlink gagal: {link_path}")
        os.fsync(dir_fd)
    finally:
        if tmp is not None:
            try:
                os.unlink(tmp, dir_fd=dir_fd)
            except OSError:
                pass
        os.close(dir_fd)


def _boot_config_text(path="/boot/boot.config"):
    """Isi boot.config; None bila hilang/symlink/ancestor-symlink/bukan reguler/rusak."""
    try:
        return _read_regular_text(path, max_bytes=65536)
    except OSError:
        return None

def _active_box():
    """Nilai box= aktif; "__conflict__" bila boot.config malformed/konflik."""
    value, malformed = _boot_config_box()
    return "__conflict__" if malformed else value

def _is_b866f_only(*texts):
    """True bila unit identitas eksak menunjuk B866F (bukan B866V2FA)."""
    if any(_has_malformed_identity_punct(t) for t in texts if isinstance(t, str)):
        return False
    return "b866f" in _identity_tokens(*texts)

_V2FA_EXPLICIT_COMPAT = frozenset({
    "zte,b866v2fa", "b866v2fa", "amlogic,s905y4",
    "amlogic,ap201", "amlogic,ap222", "amlogic,s4",
})
_V2FA_EXPLICIT_MODEL = frozenset({
    "zte", "b866v2fa", "stb", "s905y4", "amlogic", "meson", "s4",
})

def _v2fa_identity_ok(compat, model):
    """(ok, pesan): guard eksklusif fail-closed, sumber tidak boleh konflik."""
    if not isinstance(compat, str) or not isinstance(model, str):
        return False, "Fail-closed: tipe device-tree tidak valid; ditolak."
    box = _active_box()
    if box == "__conflict__":
        return False, "Fail-closed: boot.config malformed/konflik box=; ditolak."
    if box != "b866v2fa":
        return False, "Fail-closed: box aktif bukan b866v2fa (" + box + "); script khusus B866V2FA ditolak."
    if not model.strip() or not compat.strip():
        return False, "Fail-closed: compatible/model device-tree kosong; ditolak."
    if any((ord(c) < 32 and c not in "\t\n\r ") or ord(c) >= 127
           for c in (compat + " " + model)):
        return False, "Fail-closed: device-tree memuat byte non-ASCII/kontrol; ditolak."
    if _has_malformed_identity_punct(compat) or _has_malformed_identity_punct(model):
        return False, "Fail-closed: device-tree memuat simbol suffix/pemisah gantung; ditolak."
    entries = compat.split()
    entry_set = set(entries)
    if "amlogic,s4" not in entry_set:
        return False, "Fail-closed: compatible bukan amlogic,s4 eksak; ditolak."
    if _identity_conflict("b866v2fa", compat, model):
        return False, "Fail-closed: terdeteksi B866F/model asing/parsial/berpemisah; script khusus B866V2FA ditolak."
    if ("amlogic,ap201" in entry_set
            and bool(entry_set & {"amlogic,ap222", "t95w2"})):
        return False, "Fail-closed: compatible kontradiktif ap201 vs ap222/t95w2; ditolak."
    model_toks = _identity_tokens(model)
    toks = _identity_tokens(compat, model)
    if not model_toks:
        return False, "Fail-closed: token model device-tree kosong; ditolak."
    if "b866v2fa" in toks:
        if "t95w2" in toks:
            return False, "Fail-closed: model b866v2fa kontradiktif dengan t95w2; ditolak."
        if entry_set <= _V2FA_EXPLICIT_COMPAT and set(model_toks) <= _V2FA_EXPLICIT_MODEL:
            return True, "OK"
        return False, "Fail-closed: token compatible/model di luar whitelist B866V2FA; ditolak."
    if ("amlogic,ap201" in entry_set
            and entry_set <= _GENERIC_AP201_COMPAT
            and set(model_toks) <= _GENERIC_AP201_MODEL):
        return True, "OK"
    if (bool(entry_set & {"amlogic,ap222", "t95w2"})
            and entry_set <= _GENERIC_T95_COMPAT
            and set(model_toks) <= _GENERIC_T95_MODEL):
        return True, "OK"
    return False, "Fail-closed: identitas DT tidak cocok whitelist box b866v2fa; ditolak."



def _boot_config_box(text=None):
    """(nilai_box, malformed): WAJIB tepat satu baris kanonis `box=<token>`."""
    if text is None:
        text = _boot_config_text()
    if not isinstance(text, str) or not text or "\x00" in text or "\ufeff" in text:
        return "", True
    if any((ord(c) < 32 and c not in "\n\t\r") or ord(c) >= 127 for c in text):
        return "", True
    values = []
    for raw in text.split("\n"):
        line = raw[:-1] if raw.endswith("\r") else raw
        if "\r" in line:
            return "", True
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "mmcblk" in stripped.lower():
            return "", True
        m_kv = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)=([A-Za-z0-9._/${}-]*)", line)
        if not m_kv:
            return "", True
        key, val = m_kv.group(1), m_kv.group(2)
        if key.lower() == "box" or re.search(r"(?<![A-Za-z0-9_])box(?![A-Za-z0-9_])", line, re.IGNORECASE):
            m_box = re.fullmatch(r"box=([a-z0-9][a-z0-9._-]*)", line)
            if not m_box:
                return "", True
            values.append(m_box.group(1))
        elif "$" in val and not re.fullmatch(r"[A-Za-z0-9._/-]*(\$\{[A-Za-z_][A-Za-z0-9_]*\}[A-Za-z0-9._/-]*)*", val):
            return "", True
    if len(values) != 1:
        return "", True
    return values[0], False




def _emmc_devices():
    """Peta major:minor -> nama node eMMC internal (microSD type SD dilewati)."""
    devices = {}
    for sys_p in sorted(glob.glob("/sys/class/block/mmcblk*")):
        kname = os.path.basename(sys_p)
        if kname.endswith("rpmb"):
            continue
        base = re.sub(r"(boot\d+|p\d+)$", "", kname)

        def _read(p):
            try:
                with open(p, encoding="utf-8") as fh:
                    return fh.read().strip()
            except OSError:
                return ""

        dtype = _read(f"/sys/class/block/{base}/device/type").upper()
        has_boot = (os.path.exists(f"/sys/class/block/{base}boot0")
                    or os.path.exists(f"/sys/class/block/{base}/{base}boot0"))
        if dtype == "SD" and not has_boot:
            continue
        dev = _read(os.path.join(sys_p, "dev"))
        if not re.fullmatch(r"\d+:\d+", dev) or dev in devices:
            return {}
        devices[dev] = kname
    return devices


def _block_name_for_devnum(devnum):
    if not re.fullmatch(r"\d+:\d+", devnum or ""):
        return ""
    hits = []
    for sys_p in glob.glob("/sys/class/block/*"):
        try:
            with open(os.path.join(sys_p, "dev"), encoding="utf-8") as fh:
                if fh.read().strip() == devnum:
                    hits.append(os.path.basename(sys_p))
        except OSError:
            continue
    return hits[0] if len(hits) == 1 else ""


def _decode_kdev(dev):
    minor = (dev & 0xFF) | ((dev >> 12) & ~0xFF)
    major = (dev >> 8) & 0xFFF
    return f"{major}:{minor}"


def _eval_overlay_layer_path(raw_path, devices, pid="", depth=0):
    """Evaluasi path layer overlay di namespace pemilik mount (atau host untuk Docker overlay2)."""
    if depth > 8 or not raw_path or not raw_path.startswith("/") or raw_path.endswith(" (deleted)"):
        return ""
    if pid and pid != str(os.getpid()):
        ns_stat = f"/proc/{pid}/root" + raw_path
        if os.path.lexists(ns_stat):
            try:
                bst = os.stat(ns_stat)
            except OSError:
                return ""
            if stat.S_ISBLK(bst.st_mode):
                return _underlying_emmc(f"{os.major(bst.st_rdev)}:{os.minor(bst.st_rdev)}", devices, _pid=pid)
            _dhit = _underlying_emmc(f"{os.major(bst.st_dev)}:{os.minor(bst.st_dev)}", devices, _pid=pid)
            if _dhit is None:
                return None
            if _dhit:
                return _dhit
            return _path_underlying_emmc(
                raw_path, devices, f"/proc/{pid}/mountinfo", _depth=depth + 1, stat_path=ns_stat
            )
    if os.path.lexists(raw_path):
        try:
            bst = os.stat(raw_path)
        except OSError:
            return ""
        if stat.S_ISBLK(bst.st_mode):
            return _underlying_emmc(f"{os.major(bst.st_rdev)}:{os.minor(bst.st_rdev)}", devices)
        _dhit = _underlying_emmc(f"{os.major(bst.st_dev)}:{os.minor(bst.st_dev)}", devices)
        if _dhit is None:
            return None
        if _dhit:
            return _dhit
        return _path_underlying_emmc(raw_path, devices, "/proc/self/mountinfo", _depth=depth + 1)
    return ""


def _loop_ioctl_emmc(kname, backing_path, devices, _seen, _pid):
    """Cek kebenaran kernel LOOP_GET_STATUS64 (lo_device, lo_inode, lo_rdevice).

    Menangkal bypass loop device yang dibuat di mount namespace sementara
    yang telah keluar atau di atas mount eMMC yang sudah di-`umount -l`.
    Return:
      - nama node eMMC (str non-kosong) bila terbukti eMMC
      - '' bila tak terverifikasi / mismatch inode (fail-closed)
      - None bila terbukti bersih
      - '__eperm__' bila proses non-root tidak punya akses buka /dev/loopN
    """
    import fcntl as _fcntl
    import struct as _struct
    dev_p = f"/dev/{kname}"
    lfd = None
    try:
        lfd = os.open(dev_p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        if not stat.S_ISBLK(os.fstat(lfd).st_mode):
            return ""
        buf = bytearray(232)
        _fcntl.ioctl(lfd, _LOOP_GET_STATUS64, buf, True)
        lo_dev, lo_ino, lo_rdev = _struct.unpack_from("<QQQ", buf, 0)
    except PermissionError:
        return "__eperm__"
    except OSError:
        return ""
    finally:
        if lfd is not None:
            os.close(lfd)
    if lo_rdev:
        rhit = _underlying_emmc(_decode_kdev(lo_rdev), devices, set(_seen), _pid)
        if rhit is not None:
            return rhit
    if lo_dev:
        lo_dev_str = _decode_kdev(lo_dev)
        if lo_dev_str in devices:
            return devices[lo_dev_str]
        if _block_name_for_devnum(lo_dev_str):
            dhit = _underlying_emmc(lo_dev_str, devices, set(_seen), _pid)
            if dhit is not None:
                return dhit
    cands = []
    if _pid and _pid != str(os.getpid()):
        cands.append((f"/proc/{_pid}/root" + backing_path, f"/proc/{_pid}/mountinfo"))
    cands.append((backing_path, "/proc/self/mountinfo"))
    for st_p, mi_p in cands:
        try:
            bst = os.stat(st_p)
        except OSError:
            continue
        if stat.S_ISBLK(bst.st_mode) and lo_rdev != 0 and bst.st_rdev == lo_rdev:
            return None
        if bst.st_dev == lo_dev and bst.st_ino == lo_ino:
            return _path_underlying_emmc(backing_path, devices, mi_p, stat_path=st_p)
    return ""


def _underlying_emmc(devnum, devices, _seen=None, _pid=""):
    """Nama node eMMC di bawah devnum, menelusuri dm/md/loop/partisi anak.

    Return None hanya bila rantai block device terbukti bersih; '' bila
    tidak terverifikasi (fail-closed).
    """
    if not re.fullmatch(r"\d+:\d+", devnum or ""):
        return ""
    if devnum in devices:
        return devices[devnum]
    if _seen is None:
        _seen = set()
    if devnum in _seen:
        return ""
    _seen.add(devnum)
    kname = _block_name_for_devnum(devnum)
    if not kname:
        return ""
    if re.fullmatch(r"mmcblk\d+rpmb", kname):
        return kname
    sys_p = f"/sys/class/block/{kname}"
    backing = os.path.join(sys_p, "loop", "backing_file")
    if os.path.exists(backing) or kname.startswith("loop"):
        try:
            with open(backing, encoding="utf-8") as fh:
                backing_path = fh.read().strip()
        except OSError:
            return ""
        if not backing_path or not backing_path.startswith("/") or backing_path.endswith(" (deleted)"):
            return ""
        io_res = _loop_ioctl_emmc(kname, backing_path, devices, _seen, _pid)
        if io_res != "__eperm__":
            return io_res
        return _eval_overlay_layer_path(backing_path, devices, pid=_pid, depth=0)
    slaves_dir = os.path.join(sys_p, "slaves")
    slaves = glob.glob(os.path.join(slaves_dir, "*"))
    if kname.startswith(("dm-", "md")) and not slaves:
        return ""
    for slave in slaves:
        try:
            with open(os.path.join(slave, "dev"), encoding="utf-8") as fh:
                sdev = fh.read().strip()
        except OSError:
            return ""
        hit = _underlying_emmc(sdev, devices, set(_seen), _pid)
        if hit is not None:
            return hit
    if os.path.exists(os.path.join(sys_p, "partition")):
        parent = os.path.basename(os.path.dirname(os.path.realpath(sys_p)))
        if not parent or parent == kname:
            return ""
        try:
            with open(f"/sys/class/block/{parent}/dev", encoding="utf-8") as fh:
                pdev = fh.read().strip()
        except OSError:
            return ""
        return _underlying_emmc(pdev, devices, _seen, _pid)
    return None


def _parse_mountinfo(mountinfo_path="/proc/self/mountinfo"):
    """List dict mount; None bila tidak terbaca/symlink/malformed (fail-closed)."""
    if not isinstance(mountinfo_path, str) or not mountinfo_path:
        return None
    try:
        fd = os.open(mountinfo_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return None
            raw_text = _read_fd_all(fd, 4 * 1024 * 1024).decode("utf-8")
        finally:
            os.close(fd)
    except (OSError, UnicodeDecodeError):
        return None
    lines = raw_text.splitlines()
    if not any(line.strip() for line in lines):
        return None
    mounts = []
    for line in lines:
        if not line.strip():
            continue
        left, sep, right = line.partition(" - ")
        fields = left.split()
        rfields = right.split()
        if not sep or len(fields) < 6 or len(rfields) != 3:
            return None
        if not fields[0].isdigit() or not fields[1].isdigit():
            return None
        if not re.fullmatch(r"\d+:\d+", fields[2]):
            return None
        if any(not re.fullmatch(r"(shared|master|propagate_from|unbindable)(:\d+)?", f)
               for f in fields[6:]):
            return None

        def _unescape(s):
            return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), s)

        mountpoint = _unescape(fields[4])
        source = _unescape(rfields[1])
        if not mountpoint.startswith("/") or not source:
            return None
        _mparts = mountinfo_path.split("/")
        _pid = (_mparts[2] if mountinfo_path.startswith("/proc/")
                and len(_mparts) > 3 and _mparts[2].isdigit() else "")
        mounts.append({
            "id": int(fields[0]),
            "parent_id": int(fields[1]),
            "devnum": fields[2],
            "root": _unescape(fields[3]),
            "mountpoint": mountpoint,
            "options": fields[5],
            "fstype": rfields[0],
            "source": source,
            "super_options": rfields[2],
            "_mountinfo": mountinfo_path,
            "_pid": _pid,
        })
    return mounts or None


def _overlay_dirs(super_options):
    """(upper, work, [lower...]) atau None bila super_options overlay rusak."""
    if not isinstance(super_options, str) or not super_options:
        return None
    parts, cur, i = [], "", 0
    while i < len(super_options):
        c = super_options[i]
        if c == "\\" and i + 1 < len(super_options):
            cur += super_options[i:i + 2]
            i += 2
            continue
        if c == ",":
            parts.append(cur)
            cur = ""
            i += 1
            continue
        cur += c
        i += 1
    parts.append(cur)

    def _unesc(x):
        x = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), x)
        return x.replace("\\:", ":").replace("\\,", ",").replace("\\\\", "\\")

    def _split_colon(x):
        out, cur_c, idx = [], "", 0
        while idx < len(x):
            if x[idx] == "\\" and idx + 1 < len(x):
                cur_c += x[idx:idx + 2]
                idx += 2
                continue
            if x[idx] == ":":
                out.append(cur_c)
                cur_c = ""
                idx += 1
                continue
            cur_c += x[idx]
            idx += 1
        out.append(cur_c)
        return out

    found = {}
    for part in parts:
        if "=" not in part:
            continue
        key, val = part.split("=", 1)
        if key in ("upperdir", "workdir", "lowerdir"):
            if key in found or not val:
                return None
            found[key] = val
    if ("upperdir" in found) != ("workdir" in found) or not found:
        return None
    upper = _unesc(found["upperdir"]) if "upperdir" in found else ""
    work = _unesc(found["workdir"]) if "workdir" in found else ""
    lowers = [_unesc(d) for d in _split_colon(found["lowerdir"])] if "lowerdir" in found else []
    if any(not d.startswith("/") for d in [upper, work] + lowers if d):
        return None
    if "lowerdir" in found and (not lowers or any(not d for d in lowers)):
        return None
    return upper, work, lowers


def _is_loopback_net_source(source):
    """True bila source NFS/CIFS menunjuk localhost/loopback/unspecified."""
    import ipaddress as _ipaddr
    s = (source or "").strip()
    if not s:
        return True
    if s.startswith("//"):
        host = s[2:].split("/", 1)[0]
    elif s.startswith("[") and "]:" in s:
        host = s[1:s.index("]:")]
    elif ":" in s:
        host = s.split(":", 1)[0]
    else:
        return True
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    elif ":" in host and host.count(":") == 1:
        host = host.split(":", 1)[0]
    hlow = host.strip().lower().rstrip(".")
    if not hlow or hlow == "localhost" or hlow.endswith(".localhost") or hlow.startswith("localhost."):
        return True
    try:
        local_hn = platform.node().strip().lower().rstrip(".")
        if local_hn and hlow == local_hn:
            return True
    except Exception:
        pass
    try:
        ip_obj = _ipaddr.ip_address(hlow)
        if ip_obj.is_loopback or ip_obj.is_unspecified:
            return True
        if getattr(ip_obj, "ipv4_mapped", None) and (
                ip_obj.ipv4_mapped.is_loopback or ip_obj.ipv4_mapped.is_unspecified):
            return True
    except ValueError:
        pass
    return False


def _mount_emmc_name(mount, devices, _depth=0):
    """Nama eMMC di bawah satu mount; None bersih, '' tak terverifikasi."""
    if _depth > 8:
        return ""
    pseudo = (
        "proc", "sysfs", "tmpfs", "devtmpfs", "devpts", "cgroup",
        "cgroup2", "mqueue", "hugetlbfs", "debugfs", "tracefs",
        "securityfs", "pstore", "bpf", "configfs", "fusectl",
        "ramfs", "autofs", "binfmt_misc", "efivarfs", "selinuxfs",
        "nsfs", "rpc_pipefs", "rootfs",
    )
    fstype = mount["fstype"]
    source = mount["source"]
    pid = mount.get("_pid", "")
    is_foreign_ns = bool(pid and pid != str(os.getpid()))
    if fstype == "devtmpfs" and mount.get("root", "/") not in ("", "/"):
        rbase = os.path.basename(mount["root"].rstrip("/"))
        if rbase in devices.values() or "mmcblk" in mount["root"].lower():
            return rbase or "mmcblk"
        dev_cand = "/dev/" + mount["root"].lstrip("/")
        if not os.path.lexists(dev_cand):
            return ""
        try:
            dst = os.stat(dev_cand)
        except OSError:
            return ""
        if stat.S_ISBLK(dst.st_mode):
            return _underlying_emmc(
                f"{os.major(dst.st_rdev)}:{os.minor(dst.st_rdev)}", devices, _pid=pid
            )
        return None
    if fstype in pseudo:
        return None
    if fstype in ("nfs", "nfs4", "cifs", "smb3"):
        return "" if _is_loopback_net_source(source) else None
    is_fuse_overlay = (
        fstype.startswith("fuse")
        and fstype != "fuseblk"
        and ("upperdir=" in (mount.get("super_options") or "")
             or "lowerdir=" in (mount.get("super_options") or ""))
    )
    if fstype == "overlay" or is_fuse_overlay:
        parsed = _overlay_dirs(mount.get("super_options") or "")
        if parsed is None:
            return ""
        upper, work, lowers = parsed
        for d in [x for x in (upper, work) if x] + lowers:
            hit = _eval_overlay_layer_path(d, devices, pid=pid, depth=_depth)
            if hit is not None:
                return hit
        return None
    if fstype.startswith("fuse") and fstype != "fuseblk" and not source.startswith("/dev/"):
        return ""
    if fstype == "btrfs":
        matched = []
        for fsdir in glob.glob("/sys/fs/btrfs/*"):
            devs = []
            for mp in glob.glob(os.path.join(fsdir, "devices", "*", "dev")):
                try:
                    with open(mp, encoding="utf-8") as fh:
                        devs.append(fh.read().strip())
                except OSError:
                    return ""
            if mount["devnum"] in devs:
                matched.append(devs)
        src_rdev = ""
        if source.startswith("/dev/"):
            # JANGAN panggil realpath pada /proc/<pid>/root/...; os.stat langsung
            # melintasi magic-link kernel di dalam namespace container.
            _cand = f"/proc/{pid}/root" + source if is_foreign_ns else source
            if os.path.lexists(_cand):
                try:
                    _st = os.stat(_cand)
                except OSError:
                    return ""
                if not stat.S_ISBLK(_st.st_mode):
                    return ""
                src_rdev = f"{os.major(_st.st_rdev)}:{os.minor(_st.st_rdev)}"
        if len(matched) != 1:
            if not src_rdev:
                return ""
            matched = []
            for fsdir in glob.glob("/sys/fs/btrfs/*"):
                devs = []
                for mp in glob.glob(os.path.join(fsdir, "devices", "*", "dev")):
                    try:
                        with open(mp, encoding="utf-8") as fh:
                            devs.append(fh.read().strip())
                    except OSError:
                        return ""
                if src_rdev in devs:
                    matched.append(devs)
            if len(matched) != 1:
                return ""
        elif source.startswith("/dev/") and (not src_rdev or src_rdev not in matched[0]):
            if not (is_foreign_ns and not src_rdev):
                return ""
        for mdev in matched[0]:
            hit = _underlying_emmc(mdev, devices, _pid=pid)
            if hit is not None:
                return hit
        return None
    if os.path.basename(source) in devices.values():
        return os.path.basename(source)
    hit = _underlying_emmc(mount["devnum"], devices, _pid=pid)
    if hit:
        return hit
    if source.startswith("/dev/"):
        _src = f"/proc/{pid}/root" + source if is_foreign_ns else source
        if os.path.lexists(_src):
            try:
                st = os.stat(_src)
            except OSError:
                return ""
            if not stat.S_ISBLK(st.st_mode):
                return ""
            if not is_foreign_ns:
                real = os.path.realpath(_src)
                if os.path.basename(real) in devices.values():
                    return os.path.basename(real)
            sh = _underlying_emmc(
                f"{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}",
                devices, _pid=pid,
            )
            if sh is not None:
                return sh
            if hit is None:
                return None
            return ""
        if not (is_foreign_ns and hit is None):
            return ""
    if hit is None and fstype in (
            "ext2", "ext3", "ext4", "xfs", "f2fs", "vfat", "exfat",
            "ntfs", "ntfs3", "iso9660", "udf", "squashfs", "erofs"):
        return None
    return ""


def _candidate_mounts_for_path(mounts, real_path, st_dev_str=""):
    """Daftar mount kandidat yang melayani real_path (aman terhadap overmount & namespace)."""
    matching = []
    for idx, mount in enumerate(mounts):
        mp = mount["mountpoint"]
        if real_path == mp or real_path.startswith(mp.rstrip("/") + "/"):
            matching.append((idx, mount))
    if st_dev_str:
        by_pref_dev = [m for _i, m in matching if m["devnum"] == st_dev_str]
        if by_pref_dev:
            return [by_pref_dev[-1]]
        by_any_dev = [m for m in mounts if m["devnum"] == st_dev_str]
        if by_any_dev:
            return [by_any_dev[-1]]
    if not matching:
        return []
    best_idx, best_m = matching[0]
    for idx, mount in matching[1:]:
        if len(mount["mountpoint"]) >= len(best_m["mountpoint"]):
            best_idx, best_m = idx, mount
    cands = [best_m]
    for idx, mount in matching:
        if idx > best_idx and mount not in cands:
            cands.append(mount)
    return cands


def _path_underlying_emmc(path, devices, mountinfo_path="/proc/self/mountinfo", _depth=0, stat_path=None):
    """eMMC di bawah path; None bersih, '' bila tak terverifikasi."""
    if _depth > 8:
        return ""
    sp = stat_path or path
    if not os.path.lexists(sp):
        return ""
    try:
        st = os.stat(sp)
    except OSError:
        return ""
    if stat.S_ISBLK(st.st_mode):
        return _underlying_emmc(f"{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}", devices)
    st_dev_str = f"{os.major(st.st_dev)}:{os.minor(st.st_dev)}"
    hit = _underlying_emmc(st_dev_str, devices)
    if hit:
        return hit
    mounts = _parse_mountinfo(mountinfo_path)
    if mounts is None:
        return ""
    # JANGAN panggil os.path.realpath pada /proc/<pid>/root/... karena readlink
    # di user-space mengembalikan "/" untuk container pivot_root!
    if sp.startswith("/proc/") and "/root/" in sp:
        real = os.path.normpath(path)
    else:
        real = os.path.realpath(path)
    cands = _candidate_mounts_for_path(mounts, real, st_dev_str=st_dev_str)
    if not cands:
        return ""
    for cand in cands:
        if (hit is None and cand["fstype"] not in ("overlay", "btrfs")
                and not cand["fstype"].startswith("fuse")
                and cand["devnum"] == st_dev_str):
            continue
        mhit = _mount_emmc_name(cand, devices, _depth)
        if mhit is not None:
            return mhit
    return None


def _emmc_block_holders_or_virtual(devices):
    """Alasan blokir bila ada holder/superblock/dm/md/loop/btrfs aktif di atas eMMC walau unmounted."""
    all_emmc_knames = sorted(set(devices.values()) | {
        os.path.basename(p) for p in glob.glob("/sys/class/block/mmcblk*rpmb")
    })
    for kname in all_emmc_knames:
        holders = sorted(os.path.basename(p)
                         for p in glob.glob(f"/sys/class/block/{kname}/holders/*"))
        if holders:
            return f"eMMC {kname} dipegang block holder aktif ({','.join(holders)})"
    # Deteksi superblock kernel aktif (termasuk mount eMMC yang sudah di-`umount -l` lazy!)
    for _devnum, kname in sorted(devices.items(), key=lambda kv: kv[1]):
        sb_hits = [p for p in sorted(glob.glob(f"/sys/fs/*/{kname}")) if "/sys/fs/cgroup/" not in p]
        if sb_hits:
            return f"eMMC {kname} memiliki superblock kernel aktif ({sb_hits[0]})"
    for loop_bf in sorted(glob.glob("/sys/class/block/loop*/loop/backing_file")):
        loop_k = os.path.basename(os.path.dirname(os.path.dirname(loop_bf)))
        try:
            with open(os.path.join("/sys/class/block", loop_k, "dev"), encoding="utf-8") as fh:
                ldev = fh.read().strip()
        except OSError:
            return f"loop device {loop_k} tidak terverifikasi bebas eMMC"
        hit = _underlying_emmc(ldev, devices)
        if hit == "":
            return f"loop device aktif {loop_k} tidak terverifikasi bebas eMMC"
        if hit:
            return f"loop device aktif {loop_k} menunggangi eMMC {hit}"
    for vpath in sorted(glob.glob("/sys/class/block/dm-*") + glob.glob("/sys/class/block/md*")):
        vk = os.path.basename(vpath)
        if vk.startswith("md") and not glob.glob(os.path.join(vpath, "slaves", "*")):
            try:
                with open(os.path.join(vpath, "size"), encoding="utf-8") as fh:
                    if int(fh.read().strip() or "0") == 0:
                        continue
            except (OSError, ValueError):
                return f"raid device {vk} tidak terverifikasi bebas eMMC"
        try:
            with open(os.path.join(vpath, "dev"), encoding="utf-8") as fh:
                vdev = fh.read().strip()
        except OSError:
            return f"virtual block {vk} tidak terverifikasi bebas eMMC"
        hit = _underlying_emmc(vdev, devices)
        if hit == "":
            return f"virtual block {vk} tidak terverifikasi bebas eMMC"
        if hit:
            return f"virtual block {vk} menunggangi eMMC {hit}"
    for bdev_p in sorted(glob.glob("/sys/fs/btrfs/*/devices/*/dev")):
        try:
            with open(bdev_p, encoding="utf-8") as fh:
                bdev = fh.read().strip()
        except OSError:
            return "member btrfs sysfs tidak terverifikasi bebas eMMC"
        hit = _underlying_emmc(bdev, devices)
        if hit == "":
            return f"member btrfs ({bdev}) tidak terverifikasi bebas eMMC"
        if hit:
            return f"filesystem btrfs aktif memuat eMMC {hit}"
    return ""


def _emmc_mount_or_swap(mountinfo_path="/proc/self/mountinfo", swaps_path="/proc/swaps", devices=None):
    """'' bila eMMC bersih; selain itu alasan blokir (mount, swap, overlay, dm, loop, holder)."""
    live_host = (mountinfo_path == "/proc/self/mountinfo" and swaps_path == "/proc/swaps" and devices is None)
    if devices is None:
        devices = _emmc_devices()
    if not devices:
        return "eMMC internal tidak terdeteksi, statusnya tidak terverifikasi"
    mounts = _parse_mountinfo(mountinfo_path)
    if mounts is None:
        return "mountinfo tidak terbaca/malformed, status mount eMMC tidak terverifikasi"
    if mountinfo_path == "/proc/self/mountinfo":
        seen_ns = set()
        try:
            seen_ns.add(os.readlink("/proc/self/ns/mnt"))
        except OSError:
            return "mount namespace sendiri tidak terverifikasi"
        for pid in sorted((d for d in os.listdir("/proc") if d.isdigit()), key=int):
            try:
                ns = os.readlink(f"/proc/{pid}/ns/mnt")
            except OSError:
                if os.path.exists(f"/proc/{pid}"):
                    return f"mount namespace PID {pid} tidak terverifikasi"
                continue
            if ns in seen_ns:
                continue
            other = _parse_mountinfo(f"/proc/{pid}/mountinfo")
            if other is None:
                if os.path.exists(f"/proc/{pid}"):
                    return f"mountinfo namespace PID {pid} tidak terverifikasi"
                continue
            seen_ns.add(ns)
            mounts = mounts + other
    for mount in mounts:
        hit = _mount_emmc_name(mount, devices)
        if hit == "":
            return f"mount {mount['mountpoint']} ({mount['fstype']} {mount['source']}) tidak terverifikasi bebas eMMC"
        if hit:
            mp = mount["mountpoint"]
            label = "boot eMMC" if mp in ("/boot", "/boot/efi") or mp.startswith("/boot/") else "eMMC"
            return f"{label} {hit} ter-mount di {mp} ({mount['options']})"
    try:
        if os.path.islink(swaps_path):
            return "daftar swap berupa symlink, tidak terverifikasi"
        sfd = os.open(swaps_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            if not stat.S_ISREG(os.fstat(sfd).st_mode):
                return "daftar swap bukan file reguler"
            swaps = _read_fd_all(sfd, 1048576).decode("utf-8").splitlines()
        finally:
            os.close(sfd)
        if not swaps or not swaps[0].startswith("Filename"):
            return "daftar swap malformed, status swap eMMC tidak terverifikasi"
        swaps = swaps[1:]
    except (OSError, UnicodeDecodeError):
        return "daftar swap tidak terbaca, status swap eMMC tidak terverifikasi"
    for line in swaps:
        if not line.strip():
            continue
        fields = line.split()
        if len(fields) < 5 or fields[1] not in ("file", "partition"):
            return f"baris swap malformed tidak terverifikasi: {line.strip()}"
        swap_src = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), fields[0])
        for bname in (os.path.basename(swap_src),):
            if bname in devices.values() or re.fullmatch(r"mmcblk\d+(boot\d+|rpmb|p\d+)?", bname):
                return f"swap aktif di eMMC {bname}"
        if swap_src.endswith(" (deleted)") or not os.path.lexists(swap_src):
            return f"swap aktif {swap_src} hilang/tidak terverifikasi bebas eMMC"
        resolved = os.path.realpath(swap_src)
        rbase = os.path.basename(resolved)
        if rbase in devices.values() or re.fullmatch(r"mmcblk\d+(boot\d+|rpmb|p\d+)?", rbase):
            return f"swap aktif di eMMC {rbase}"
        try:
            st = os.stat(resolved)
            if fields[1] == "partition" and not stat.S_ISBLK(st.st_mode):
                return f"swap partition {swap_src} bukan block device di namespace ini (fail-closed)"
            if fields[1] == "file" and not stat.S_ISREG(st.st_mode):
                return f"swap file {swap_src} bukan file reguler di namespace ini (fail-closed)"
            if stat.S_ISBLK(st.st_mode):
                hit = _underlying_emmc(f"{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}", devices)
            else:
                hit = _path_underlying_emmc(resolved, devices, mountinfo_path)
        except OSError:
            hit = ""
        if hit == "":
            return f"swap aktif {swap_src} tidak terverifikasi bebas eMMC"
        if hit:
            return f"swap aktif di eMMC {hit}"
    if live_host:
        vblk = _emmc_block_holders_or_virtual(devices)
        if vblk:
            return vblk
    return ""


def _is_usb_disk(kname):
    """True bila disk induk sdX ada di sysfs dan terbukti di bus/driver USB."""
    if not re.fullmatch(r"sd[a-z]+", kname or ""):
        return False
    sys_link = f"/sys/class/block/{kname}"
    if not os.path.exists(sys_link):
        return False
    real = os.path.realpath(sys_link)
    for part in real.lower().split("/"):
        if re.fullmatch(r"usb\d+", part) or part in ("usb-storage", "uas"):
            return True
    cur = real
    for _ in range(14):
        drv = os.path.join(cur, "driver")
        if os.path.islink(drv) and os.path.basename(os.path.realpath(drv)) in ("usb-storage", "uas"):
            return True
        sub = os.path.join(cur, "subsystem")
        if os.path.islink(sub) and os.path.basename(os.path.realpath(sub)) == "usb":
            return True
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    return False


def _resolve_disk_spec(spec, disk_root="/dev/disk"):
    """Resolve /dev/..., UUID=, PARTUUID=, LABEL=, PARTLABEL= tanpa traversal path."""
    if not isinstance(spec, str) or not spec or "\x00" in spec:
        return ""
    if spec.startswith("/dev/"):
        return os.path.realpath(spec) if os.path.lexists(spec) else ""
    for prefix, sub in (
        ("UUID=", "by-uuid"), ("PARTUUID=", "by-partuuid"),
        ("LABEL=", "by-label"), ("PARTLABEL=", "by-partlabel"),
    ):
        if spec.startswith(prefix):
            val = spec[len(prefix):].strip('"').strip("'")
            if not val or "/" in val or val in (".", ".."):
                return ""
            sub_dir = os.path.join(disk_root, sub)
            cand = os.path.join(sub_dir, val)
            if os.path.lexists(cand):
                return os.path.realpath(cand)
            if sub in ("by-uuid", "by-partuuid"):
                try:
                    hits = [e for e in os.listdir(sub_dir) if e.lower() == val.lower()]
                except OSError:
                    hits = []
                if len(hits) == 1:
                    return os.path.realpath(os.path.join(sub_dir, hits[0]))
            return ""
    return ""


def _root_usb_status():
    """(ok, pesan, root_src): root wajib partisi USB /dev/sdXN transport USB."""
    mounts = _parse_mountinfo()
    if mounts is None:
        return False, "Fail-closed: mountinfo tidak terbaca, root tidak terverifikasi.", ""
    root_mounts = [m for m in mounts if m["mountpoint"] == "/" and m["fstype"] != "rootfs"]
    if not root_mounts:
        return False, "Fail-closed: mount root tidak ditemukan.", ""
    mount = root_mounts[-1]
    if mount["fstype"] == "overlay":
        parsed = _overlay_dirs(mount.get("super_options") or "")
        if parsed is None or not parsed[0]:
            return False, "Fail-closed: root overlay upperdir/workdir tidak terverifikasi.", ""
        upper, work, lowers = parsed
        devices = _emmc_devices()
        if not devices:
            return False, "Fail-closed: eMMC tidak terdeteksi, root overlay tidak terverifikasi.", ""
        for d in [upper, work] + lowers:
            if _path_underlying_emmc(d, devices) is not None:
                return False, "Fail-closed: root overlay menyentuh eMMC/tak terverifikasi.", ""
        try:
            st = os.stat(upper)
        except OSError:
            return False, "Fail-closed: root overlay upperdir tidak terbaca.", ""
        kname = _block_name_for_devnum(f"{os.major(st.st_dev)}:{os.minor(st.st_dev)}")
        if not re.fullmatch(r"sd[a-z]+\d+", kname or ""):
            _real_upper = os.path.realpath(upper)
            _cands = _candidate_mounts_for_path(mounts, _real_upper)
            _best = _cands[-1] if _cands else None
            _bsrc = (os.path.realpath(_best["source"])
                     if _best and _best["source"].startswith("/dev/") else "")
            if (_best is None or _best["fstype"] != "btrfs"
                    or not re.fullmatch(r"/dev/sd[a-z]+\d+", _bsrc or "")):
                return False, f"Fail-closed: root overlay bukan di partisi USB sdXN ({kname}).", ""
            kname = os.path.basename(_bsrc)
        disk = re.sub(r"\d+$", "", kname)
        if not _is_usb_disk(disk):
            return False, f"Fail-closed: root overlay disk {disk} bukan transport USB.", ""
        return True, "OK", f"/dev/{kname}"
    if mount["fstype"] not in ("ext2", "ext3", "ext4", "btrfs", "xfs", "f2fs"):
        return False, f"Fail-closed: fstype root {mount['fstype']} bukan block-fs dikenal.", ""
    source = mount["source"]
    root_src = os.path.realpath(source) if source.startswith("/dev/") else source
    if not re.fullmatch(r"/dev/sd[a-z]+\d+", root_src or ""):
        return False, f"Fail-closed: Rootfs bukan partisi USB /dev/sdXN ({root_src}); mutasi ditolak demi keamanan eMMC.", root_src
    try:
        st = os.stat(root_src)
    except OSError:
        return False, "Fail-closed: root device tidak terbaca.", root_src
    if not stat.S_ISBLK(st.st_mode):
        return False, "Fail-closed: root source bukan block device.", root_src
    rdev = f"{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}"
    if mount["fstype"] == "btrfs":
        devices = _emmc_devices()
        if not devices or _mount_emmc_name(mount, devices) is not None:
            return False, "Fail-closed: root btrfs menyentuh eMMC/tak terverifikasi.", root_src
    elif rdev != mount["devnum"]:
        return False, "Fail-closed: root source/devnum mountinfo tidak cocok.", root_src
    kname = re.sub(r"\d+$", "", os.path.basename(root_src))
    if not _is_usb_disk(kname):
        return False, f"Fail-closed: Disk induk {kname} bukan transport USB.", root_src
    return True, "OK", root_src


def _bootloader_root_ok(root_src):
    """Sinyal bootloader: /proc/cmdline tepat satu root= ke root USB + /boot di USB yang sama."""
    try:
        cmdline = _read_regular_text("/proc/cmdline", max_bytes=65536).strip()
    except OSError:
        return False, "Fail-closed: /proc/cmdline bootloader tidak terbaca."
    roots = [t[5:] for t in cmdline.split() if t.startswith("root=")]
    if len(roots) != 1 or not roots[0]:
        return False, "Fail-closed: cmdline bootloader tanpa tepat satu root=."
    val = roots[0]
    cand = _resolve_disk_spec(val)
    if cand != root_src:
        return False, f"Fail-closed: root= bootloader ({val}) tidak resolve ke root USB {root_src}."
    if os.path.islink("/boot") or not os.path.isdir("/boot"):
        return False, "Fail-closed: /boot hilang atau berupa symlink."
    mounts = _parse_mountinfo()
    if mounts is None:
        return False, "Fail-closed: mountinfo /boot tidak terverifikasi."
    root_disk = re.sub(r"\d+$", "", os.path.basename(root_src))
    boot_mounts = [m for m in mounts if m["mountpoint"] == "/boot" or m["mountpoint"].startswith("/boot/")]
    if boot_mounts:
        for bm in boot_mounts:
            if bm["fstype"] not in ("vfat", "ext2", "ext3", "ext4"):
                return False, f"Fail-closed: fstype {bm['mountpoint']} ({bm['fstype']}) tidak diizinkan."
            bsrc = os.path.realpath(bm["source"]) if bm["source"].startswith("/dev/") else ""
            if (not re.fullmatch(r"/dev/sd[a-z]+\d+", bsrc or "")
                    or re.sub(r"\d+$", "", os.path.basename(bsrc)) != root_disk):
                return False, f"Fail-closed: {bm['mountpoint']} bukan partisi disk USB yang sama dengan root."
            try:
                bst = os.stat(bsrc)
            except OSError:
                return False, f"Fail-closed: device {bm['mountpoint']} tidak terbaca."
            if (not stat.S_ISBLK(bst.st_mode)
                    or f"{os.major(bst.st_rdev)}:{os.minor(bst.st_rdev)}" != bm["devnum"]):
                return False, f"Fail-closed: devnum {bm['mountpoint']} tidak cocok block device USB."
    else:
        try:
            if os.stat("/boot").st_dev != os.stat("/").st_dev:
                return False, "Fail-closed: st_dev /boot berbeda dari / tanpa entri mount USB terverifikasi."
        except OSError:
            return False, "Fail-closed: stat /boot tidak terbaca."
    return True, "OK"


def _fstab_emmc_blocker(fstab_input="/etc/fstab", devices=None, disk_root="/dev/disk"):
    """'' bila fstab & seluruh unit/drop-in systemd .mount/.swap terbukti bebas eMMC."""
    if devices is None:
        devices = _emmc_devices()
    if not devices:
        return "eMMC internal tidak terdeteksi, fstab tidak terverifikasi"
    if not isinstance(fstab_input, str):
        return "input fstab tidak valid"
    is_path_mode = (
        "\n" not in fstab_input and "\r" not in fstab_input
        and (fstab_input == "/etc/fstab" or os.path.lexists(fstab_input)
             or (fstab_input.startswith("/") and " " not in fstab_input and "\t" not in fstab_input))
    )
    scan_units = (is_path_mode and fstab_input == "/etc/fstab" and disk_root == "/dev/disk")
    if is_path_mode:
        try:
            if os.path.islink(fstab_input) or not os.path.exists(fstab_input):
                return "fstab hilang/berupa symlink, isi boot tidak terverifikasi"
            text = _read_regular_text(fstab_input)
        except OSError:
            return "fstab tidak terbaca, isi boot tidak terverifikasi"
        if scan_units and os.path.lexists("/etc/fstab.d"):
            if os.path.islink("/etc/fstab.d") or not os.path.isdir("/etc/fstab.d"):
                return "/etc/fstab.d symlink/ tidak valid"
            try:
                if os.listdir("/etc/fstab.d"):
                    return "/etc/fstab.d berisi konfigurasi tambahan tak terverifikasi"
            except OSError:
                return "/etc/fstab.d tidak terbaca"
    else:
        text = fstab_input

    pseudo_fs = {
        "proc", "sysfs", "tmpfs", "devtmpfs", "devpts", "cgroup", "cgroup2",
        "mqueue", "hugetlbfs", "debugfs", "tracefs", "securityfs", "pstore",
        "configfs", "fusectl", "ramfs", "efivarfs", "bpf", "binfmt_misc",
        "autofs", "selinuxfs", "nsfs", "rpc_pipefs",
    }

    def _source_blocker(raw_source, fstype, opts):
        src = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), raw_source)
        # Cek node mmcblk & block-spec SEBELUM pseudo_fs agar Type=tmpfs/proc
        # tidak pernah bisa mem-bypass What=/dev/mmcblk0p1!
        if re.search(r"(^|/)mmcblk\d+(boot\d+|rpmb|p\d+)?$", src):
            base_k = os.path.basename(src)
            if base_k in devices.values() or base_k.endswith("rpmb") or not os.path.lexists(src):
                return f"merujuk node mmcblk/eMMC ({src})"
        if src.startswith(("UUID=", "PARTUUID=", "LABEL=", "PARTLABEL=", "/dev/")):
            resolved = _resolve_disk_spec(src, disk_root=disk_root)
            if not resolved:
                return f"sumber {src} tidak resolve (bisa jadi eMMC saat boot)"
            try:
                st = os.stat(resolved)
            except OSError:
                return f"sumber {src} ({resolved}) tidak terbaca"
            if not stat.S_ISBLK(st.st_mode):
                if fstype in pseudo_fs:
                    return ""
                return f"sumber {src} bukan block device"
            if os.path.basename(resolved) in devices.values() or re.fullmatch(r"mmcblk\d+rpmb", os.path.basename(resolved)):
                return f"menunjuk eMMC {os.path.basename(resolved)} ({src})"
            hit = _underlying_emmc(f"{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}", devices)
            if hit == "":
                return f"sumber {src} tidak terverifikasi bebas eMMC"
            if hit:
                return f"menunjuk eMMC {hit} ({src})"
            return ""
        if fstype in pseudo_fs or (src in ("none", "tmpfs", "proc", "sysfs") and fstype in pseudo_fs | {"swap"}):
            if fstype == "swap":
                return f"sumber swap tidak valid: {src}"
            return ""
        if fstype in ("nfs", "nfs4", "cifs", "smb3"):
            return f"mount jaringan loopback tak terverifikasi: {src}" if _is_loopback_net_source(src) else ""
        if src.startswith("/"):
            if os.path.lexists(src):
                hit = _path_underlying_emmc(src, devices)
                if hit == "":
                    return f"path {src} tidak terverifikasi bebas eMMC"
                if hit:
                    return f"path {src} berada di eMMC {hit}"
                return ""
            if "bind" in opts or fstype == "none":
                if "x-systemd.automount" in opts:
                    return f"automount bind sumber hilang/tak terverifikasi: {src}"
                return ""
            return f"path sumber {src} tidak ditemukan/tak terverifikasi"
        return f"sumber mount tidak dikenal/tak terverifikasi: {src}"

    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split()
        if len(fields) < 3:
            return f"baris fstab malformed: {line}"
        source, _mp, fstype = fields[0], fields[1], fields[2]
        opts = fields[3].split(",") if len(fields) > 3 else []
        reason = _source_blocker(source, fstype, opts)
        if reason:
            return f"fstab {reason}: {line}"

    if scan_units:
        sysd_dirs = [
            "/etc/systemd/system",
            "/run/systemd/system",
            "/run/systemd/generator",
            "/run/systemd/generator.early",
            "/run/systemd/generator.late",
            "/usr/local/lib/systemd/system",
            "/usr/lib/systemd/system",
        ]
        if os.path.exists("/lib/systemd/system") and not (
                os.path.islink("/lib") and os.readlink("/lib") in ("usr/lib", "/usr/lib")):
            sysd_dirs.append("/lib/systemd/system")
        # Kumpulkan unit .mount/.swap (termasuk *.wants/* dan *.requires/*) sesuai prioritas systemd
        chosen_units = {}
        for sdir in sysd_dirs:
            for pat in ("/*.mount", "/*.swap", "/*.wants/*.mount", "/*.wants/*.swap",
                        "/*.requires/*.mount", "/*.requires/*.swap"):
                for up in sorted(glob.glob(sdir + pat)):
                    ubase = os.path.basename(up)
                    if ubase not in chosen_units:
                        chosen_units[ubase] = up
        # Kumpulkan semua direktori drop-in .d buat .mount/.swap sesuai systemd.unit(5):
        # mount.d / swap.d (type-level), -.mount.d / <prefix>-.mount.d, dan <unit>.mount.d / <unit>.swap.d
        dropin_dirs_present = set()
        for sdir in sysd_dirs:
            for ddir in sorted(
                glob.glob(sdir + "/*.mount.d") + glob.glob(sdir + "/*.swap.d")
                + glob.glob(sdir + "/mount.d") + glob.glob(sdir + "/swap.d")
            ):
                dname = os.path.basename(ddir)
                dropin_dirs_present.add(dname)

        def _candidate_dropin_dirnames(ubase):
            utype = "swap" if ubase.endswith(".swap") else "mount"
            stem = ubase[:-(len(utype) + 1)]
            names = [f"{utype}.d"]
            if stem and stem != "-":
                if f"-.{utype}.d" not in names:
                    names.append(f"-.{utype}.d")
                parts = stem.split("-")
                for idx in range(1, len(parts)):
                    pref = "-".join(parts[:idx])
                    if pref:
                        names.append(f"{pref}-.{utype}.d")
            names.append(f"{ubase}.d")
            return names

        def _apply_unit_kv(utext, whats, all_whats, types, opts):
            for raw in utext.splitlines():
                ln = raw.strip()
                if not ln or ln.startswith(("#", ";")):
                    continue
                m_ini = re.match(r"^([A-Za-z]+)\s*=\s*(.*)$", ln)
                if not m_ini:
                    continue
                k, v = m_ini.group(1).lower(), m_ini.group(2).strip()
                if k == "what":
                    if not v:
                        whats.clear()
                    else:
                        whats.append(v)
                        all_whats.append(v)
                elif k == "type":
                    if not v:
                        types.clear()
                    else:
                        types.append(v)
                elif k == "options":
                    if not v:
                        opts.clear()
                    else:
                        opts[:] = [x.strip() for x in v.split(",") if x.strip()]

        explicit_dropin_units = {
            d[:-2] for d in dropin_dirs_present
            if (d.endswith(".mount.d") or d.endswith(".swap.d"))
            and not d.startswith("-.") and not d.endswith(("-.mount.d", "-.swap.d"))
        }
        # Bila ada type/prefix drop-in (mount.d/swap.d/*-.mount.d) tanpa unit eksplisit,
        # tetap periksa semua file .conf di dalamnya agar tidak ada What= eMMC tersembunyi!
        for gdir_name in sorted(dropin_dirs_present):
            if gdir_name in ("mount.d", "swap.d") or gdir_name.startswith("-.") or gdir_name.endswith(("-.mount.d", "-.swap.d")):
                g_confs = {}
                for sdir in sysd_dirs:
                    for dp in sorted(glob.glob(f"{sdir}/{gdir_name}/*.conf")):
                        g_confs.setdefault(os.path.basename(dp), dp)
                for _cb, dp in sorted(g_confs.items()):
                    if os.path.islink(dp) and os.readlink(dp) == "/dev/null":
                        continue
                    real_dp = os.path.realpath(dp) if os.path.islink(dp) else dp
                    if real_dp == "/dev/null":
                        continue
                    try:
                        gtext = _read_regular_text(real_dp, allow_usrmerge=True)
                    except OSError:
                        return f"drop-in {dp} tidak terbaca, isi boot tidak terverifikasi"
                    gw, gaw, gt, go = [], [], [], []
                    _apply_unit_kv(gtext, gw, gaw, gt, go)
                    gtype = gt[-1] if gt else ("swap" if "swap" in gdir_name else "auto")
                    for wv in gaw:
                        reason = _source_blocker(wv, gtype, go)
                        if reason:
                            return f"drop-in {gdir_name} {reason}"

        all_unit_names = sorted(set(chosen_units.keys()) | explicit_dropin_units)
        for ubase in all_unit_names:
            up = chosen_units.get(ubase)
            if up and os.path.islink(up) and os.readlink(up) == "/dev/null":
                continue  # unit masked
            active_whats, all_whats, active_types, active_opts = [], [], [], []
            if up:
                real_up = os.path.realpath(up) if os.path.islink(up) else up
                if real_up == "/dev/null":
                    continue
                try:
                    utext = _read_regular_text(real_up, allow_usrmerge=True)
                except OSError:
                    return f"unit {up} tidak terbaca, isi boot tidak terverifikasi"
                _apply_unit_kv(utext, active_whats, all_whats, active_types, active_opts)
            for ddir_name in _candidate_dropin_dirnames(ubase):
                if ddir_name not in dropin_dirs_present:
                    continue
                winning_confs = {}
                for sdir in sysd_dirs:
                    for dp in sorted(glob.glob(f"{sdir}/{ddir_name}/*.conf")):
                        winning_confs.setdefault(os.path.basename(dp), dp)
                for _cbase, dp in sorted(winning_confs.items()):
                    if os.path.islink(dp) and os.readlink(dp) == "/dev/null":
                        continue
                    real_dp = os.path.realpath(dp) if os.path.islink(dp) else dp
                    if real_dp == "/dev/null":
                        continue
                    try:
                        dtext = _read_regular_text(real_dp, allow_usrmerge=True)
                    except OSError:
                        return f"drop-in {dp} tidak terbaca, isi boot tidak terverifikasi"
                    _apply_unit_kv(dtext, active_whats, all_whats, active_types, active_opts)
            eff_type = active_types[-1] if active_types else ("swap" if ubase.endswith(".swap") else "auto")
            if not active_whats:
                if up:
                    return f"unit {up} tanpa What= tidak terverifikasi"
                continue
            for wv in active_whats:
                reason = _source_blocker(wv, eff_type, active_opts)
                if reason:
                    return f"unit {ubase} {reason}"
    return ""


def _competing_emmc_udev_rule(own_rule="/etc/udev/rules.d/99-swadaya-protect-emmc.rules"):
    """'' bila tidak ada rule udev aktif yang meng-override UDISKS_IGNORE=1 atau --setrw."""
    udev_dirs = [
        "/etc/udev/rules.d",
        "/run/udev/rules.d",
        "/usr/local/lib/udev/rules.d",
        "/usr/lib/udev/rules.d",
    ]
    if os.path.exists("/lib/udev/rules.d") and not (
            os.path.islink("/lib") and os.readlink("/lib") in ("usr/lib", "/usr/lib")):
        udev_dirs.append("/lib/udev/rules.d")
    own_base = os.path.basename(own_rule)
    chosen = {}
    for udir in udev_dirs:
        if os.path.islink(udir) and udir != "/lib/udev/rules.d":
            return f"direktori udev {udir} berupa symlink"
        for cand in sorted(glob.glob(udir + "/*.rules")):
            cbase = os.path.basename(cand)
            if cbase not in chosen:
                chosen[cbase] = cand
    for cbase, path in sorted(chosen.items()):
        if os.path.abspath(path) == os.path.abspath(own_rule):
            continue
        if os.path.islink(path) and os.readlink(path) == "/dev/null":
            continue
        try:
            otext = _read_regular_text(path, allow_usrmerge=True)
        except OSError:
            return f"rule udev {path} tidak terbaca/symlink"
        for raw in otext.splitlines():
            ln = raw.strip()
            if not ln or ln.startswith("#"):
                continue
            if ("--setrw" in ln
                    or re.search(r'UDISKS_IGNORE\}\s*:=\s*"0"|ATTRS?\{ro\}\s*:?=\s*"0"', ln)):
                return f"rule udev {path} memuat --setrw, ATTR{{ro}}=0, atau final UDISKS_IGNORE:=0"
            if cbase >= own_base and re.search(r'UDISKS_IGNORE\}\s*=\s*"0"|UDISKS_IGNORE\s*=\s*0', ln):
                return f"rule udev {path} (prioritas >= {own_base}) meng-override UDISKS_IGNORE=0"
    return ""


def _clean_env(extra=None):
    """Env whitelist buat subprocess root: secret/LD_*/APT_*/DPKG_*/PYTHON* dibuang."""
    env = {
        "PATH": _TRUSTED_PATH,
        "HOME": "/root",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TERM": "dumb",
        "TMPDIR": "/tmp",
        "DEBIAN_FRONTEND": "noninteractive",
    }
    for k, v in (extra or {}).items():
        ks = str(k)
        if (re.fullmatch(r"[A-Z_][A-Z0-9_]*", ks)
                and not ks.startswith(("LD_", "DYLD_", "PYTHON", "APT_", "DPKG_", "GIT_", "CURL_", "HTTP_", "HTTPS_"))
                and ks not in ("PATH", "HOME", "TMPDIR", "SHELL", "ENV", "BASH_ENV")):
            env[ks] = str(v)
    return env


def _run_group(cmd, timeout, capture=True, env=None):
    """(rc, stdout, stderr); timeout membunuh SELURUH process group tanpa bocor FD."""
    if (not isinstance(cmd, (list, tuple)) or not cmd
            or not all(isinstance(c, str) and c for c in cmd)):
        return 127, "", "perintah tidak valid"
    if (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
            or not (0 < timeout <= 3600)):
        return 124, "", f"timeout tidak valid: {timeout!r}"
    import signal as _signal
    out_f = tempfile.TemporaryFile()
    err_f = tempfile.TemporaryFile()
    try:
        try:
            proc = subprocess.Popen(
                list(cmd), stdin=subprocess.DEVNULL,
                stdout=out_f, stderr=err_f,
                env=_clean_env(env), start_new_session=True,
            )
        except FileNotFoundError:
            return 127, "", f"Command not found: {cmd[0]}"
        except OSError as e:
            return 1, "", str(e)
        timed_out = False
        _deadline = time.monotonic() + timeout
        rc = None
        while True:
            try:
                rc = proc.wait(timeout=min(0.25, max(0.01, _deadline - time.monotonic())))
                break
            except subprocess.TimeoutExpired:
                try:
                    _sz = os.fstat(out_f.fileno()).st_size + os.fstat(err_f.fileno()).st_size
                except OSError:
                    _sz = 0
                if _sz > 16 * 1024 * 1024 or time.monotonic() >= _deadline:
                    timed_out = True
                    break
        if timed_out:
            for sig, grace in ((_signal.SIGTERM, 5), (_signal.SIGKILL, 5)):
                try:
                    os.killpg(proc.pid, sig)
                except (ProcessLookupError, PermissionError, OSError):
                    pass
                _g_end = time.monotonic() + grace
                while time.monotonic() < _g_end:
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
            size = fh.tell()
            fh.seek(max(0, size - 1048576))
            return fh.read().decode("utf-8", "replace").strip()

        out, err = _tail(out_f), _tail(err_f)
        try:
            if (os.fstat(out_f.fileno()).st_size > 1048576
                    or os.fstat(err_f.fileno()).st_size > 1048576):
                err = (err + " [TRUNCATED]").strip()
        except OSError:
            pass
    finally:
        out_f.close()
        err_f.close()
    if not capture and out:
        print(out[-8000:])
    if timed_out and not err:
        err = "timeout, process group dimatikan"
    return rc, out, err


_KERNEL_HOLD_PATTERNS = (
    "linux-*", "linux-image", "linux-image-*", "linux-headers",
    "linux-headers-*", "linux-dtb", "linux-dtb-*", "linux-u-boot-*",
    "u-boot", "u-boot-*", "*-u-boot*", "uboot-*", "*uboot*",
    "qubian-*", "libubootenv*", "armbian", "armbian-*",
    "initramfs-tools", "initramfs-tools-*", "linux-initramfs-*",
    "initrd*", "initramfs*", "*-initramfs", "dtb", "dtb-*",
    "bootloader", "bootloader-*", "flash-kernel", "grub", "grub-*",
    "systemd-boot*", "dracut*", "kernel*", "*-kernel", "*-kernel-*",
    "vmlinuz*", "zimage*", "firmware", "firmware-*", "linux-base",
    "kmod", "efibootmgr", "fwupd*", "shim*", "syslinux*", "extlinux*",
    "flashrom", "mmc-utils",
)
_KERNEL_PIN_PATH = "/etc/apt/preferences.d/99-swadaya-kernel-hold"


def _kernel_snapshot():
    """{paket kernel/boot terpasang: versi} atau None bila tak terverifikasi."""
    _rc, _out, _err = _run_group(
        ["dpkg-query", "-W", "-f=${db:Status-Status} ${Package} ${Version}\n"], 30
    )
    if _rc != 0 or not _out.strip() or "[TRUNCATED]" in _out or "[TRUNCATED]" in _err:
        return None
    import fnmatch
    snap = {}
    for line in _out.splitlines():
        parts = line.split()
        if len(parts) != 3:
            return None
        status, pkg, ver = parts
        base_pkg = pkg.split(":", 1)[0]
        if status not in ("installed", "not-installed", "config-files"):
            return None
        if not any(fnmatch.fnmatchcase(base_pkg, pat) for pat in _KERNEL_HOLD_PATTERNS):
            continue
        if status == "installed":
            if pkg in snap and snap[pkg] != ver:
                return None
            snap[pkg] = ver
    return snap


def _boot_files_snapshot(boot_dir="/boot"):
    """Snapshot rekursif penuh seluruh file reguler & symlink di /boot via dir_fd O_NOFOLLOW."""
    if os.path.islink(boot_dir) or not os.path.isdir(boot_dir):
        return None
    snap = {}
    max_entries = 10000

    def _walk_boot(dfd, rel_prefix, depth):
        if depth > 8:
            raise OSError("kedalaman /boot melebihi batas")
        for ent in sorted(os.listdir(dfd)):
            if len(snap) >= max_entries:
                raise OSError("jumlah file /boot melebihi batas")
            rel_p = f"{rel_prefix}/{ent}" if rel_prefix else ent
            lst = os.stat(ent, dir_fd=dfd, follow_symlinks=False)
            if stat.S_ISLNK(lst.st_mode):
                snap[rel_p] = "link:" + os.readlink(ent, dir_fd=dfd)
            elif stat.S_ISDIR(lst.st_mode):
                snap[rel_p] = "dir"
                sub_dfd = os.open(ent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                  dir_fd=dfd)
                try:
                    _walk_boot(sub_dfd, rel_p, depth + 1)
                finally:
                    os.close(sub_dfd)
            elif stat.S_ISREG(lst.st_mode):
                h = hashlib.sha256()
                ffd = os.open(ent, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dfd)
                try:
                    while True:
                        ch = os.read(ffd, 131072)
                        if not ch:
                            break
                        h.update(ch)
                finally:
                    os.close(ffd)
                snap[rel_p] = f"sha256:{lst.st_size}:{h.hexdigest()}"
            else:
                raise OSError(f"tipe entri asing di /boot: {rel_p}")

    try:
        p_dfd, _pp, base = _open_parent_dirfd(os.path.abspath(boot_dir))
        try:
            root_dfd = os.open(base, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                               dir_fd=p_dfd)
        finally:
            os.close(p_dfd)
        try:
            _walk_boot(root_dfd, "", 0)
        finally:
            os.close(root_dfd)
    except OSError:
        return None
    if boot_dir == "/boot" and not snap:
        return None
    return snap


def _mutation_snapshots():
    """(kernel_snap, boot_snap) atau (None, None) bila tak terverifikasi."""
    ks = _kernel_snapshot()
    bs = _boot_files_snapshot()
    if ks is None or bs is None:
        return None, None
    return ks, bs


def _strip_apt_comments(text):
    """Kupas komentar apt.conf secara quote-aware (URL 'http://...' di dalam "..." tidak memotong baris)."""
    out = []
    i, n = 0, len(text)
    in_quote = False
    in_block = False
    at_line_start = True
    while i < n:
        ch = text[i]
        if in_block:
            if ch == "*" and i + 1 < n and text[i + 1] == "/":
                in_block = False
                out.append(" ")
                i += 2
                continue
            if ch == "\n":
                out.append("\n")
                at_line_start = True
            i += 1
            continue
        if in_quote:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_quote = False
            elif ch == "\n":
                at_line_start = True
            i += 1
            continue
        if ch == '"':
            in_quote = True
            at_line_start = False
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            in_block = True
            i += 2
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "#" and at_line_start:
            rem = text[i:]
            nl = rem.find("\n")
            line_rem = rem if nl < 0 else rem[:nl]
            if line_rem.lower().startswith(("#include", "#clear")):
                out.append(line_rem)
            i = n if nl < 0 else (i + nl)
            continue
        if ch == "\n":
            at_line_start = True
        elif not ch.isspace():
            at_line_start = False
        out.append(ch)
        i += 1
    return "".join(out)


def _ensure_kernel_hold():
    """apt-mark hold kernel/boot terpasang + pin -1 anti kernel baru + anti update-initramfs."""
    pin_text = (
        "Package: " + " ".join(_KERNEL_HOLD_PATTERNS)
        + "\nPin: version *\nPin-Priority: -1\n"
    )
    try:
        _safe_mkdirs(os.path.dirname(_KERNEL_PIN_PATH))
        _safe_write_text(_KERNEL_PIN_PATH, pin_text)
        _safe_mkdirs("/etc/initramfs-tools")
        _safe_write_text("/etc/initramfs-tools/update-initramfs.conf", "update_initramfs=no\n")
    except OSError:
        return False

    apt_cfgs = []
    if os.path.lexists("/etc/apt/apt.conf"):
        apt_cfgs.append("/etc/apt/apt.conf")
    if os.path.islink("/etc/apt/apt.conf.d"):
        return False
    for _ac in sorted(glob.glob("/etc/apt/apt.conf.d/*")):
        _b = os.path.basename(_ac)
        if _b.startswith(".") or ("." in _b and not _b.endswith(".conf")):
            if os.path.islink(_ac):
                return False
            continue
        apt_cfgs.append(_ac)
    for _ac in apt_cfgs:
        try:
            _ctext = _strip_apt_comments(_read_regular_text(_ac))
        except OSError:
            return False
        _clow = _ctext.lower()
        if ("preferences" in _clow or "#include" in _clow or "#clear" in _clow
                or "allow-change-held" in _clow or "ignore-hold" in _clow
                or bool(re.search(r"force-[a-z0-9,-]*\b(hold|all)\b", _clow))
                or re.search(r"\bdir\s*(::\s*etc\b|\{|=|\s+\")", _clow)):
            return False

    if shutil.which("apt-config", path=_TRUSTED_PATH):
        _rc_ac, _ac_dump, _ac_err = _run_group(["apt-config", "dump"], 30)
        if _rc_ac != 0 or "[TRUNCATED]" in _ac_dump or "[TRUNCATED]" in _ac_err:
            return False
        _falsy_apt = ('"";', '"false";', '"0";', '"no";', '"off";', '"disable";')
        for _ln in _ac_dump.splitlines():
            _ll = _ln.strip().lower()
            if _ll.startswith("dir ") and not _ll.endswith('"/";'):
                return False
            if _ll.startswith("dir::etc ") and not _ll.endswith(('"etc/apt";', '"/etc/apt";')):
                return False
            if _ll.startswith("dir::etc::preferences ") and not _ll.endswith(('"preferences";', '"/etc/apt/preferences";')):
                return False
            if _ll.startswith("dir::etc::preferencesparts ") and not _ll.endswith(('"preferences.d";', '"/etc/apt/preferences.d";')):
                return False
            if (_ll.startswith(("apt::ignore-hold ", "apt::get::allow-change-held-packages "))
                    and not _ll.endswith(_falsy_apt)):
                return False
            if _ll.startswith("dpkg::options") and re.search(r"force-[a-z0-9,-]*\b(hold|all)\b", _ll):
                return False

    _rc, _out, _err = _run_group(
        ["dpkg-query", "-W", "-f=${db:Status-Status} ${Package}\n"], 30
    )
    if _rc != 0 or not _out.strip() or "[TRUNCATED]" in _out or "[TRUNCATED]" in _err:
        return False
    import fnmatch
    installed = set()
    for line in _out.splitlines():
        parts = line.split(None, 1)
        if len(parts) != 2:
            return False
        status, pkg = parts
        if status not in ("installed", "not-installed", "config-files"):
            return False
        base_pkg = pkg.split(":", 1)[0]
        if any(fnmatch.fnmatchcase(base_pkg, pat) for pat in _KERNEL_HOLD_PATTERNS):
            if status == "installed":
                installed.add(base_pkg)
    if installed:
        _rc, _o, _e = _run_group(["apt-mark", "hold", *sorted(installed)], 60)
        if _rc != 0 or "[TRUNCATED]" in _o or "[TRUNCATED]" in _e:
            return False
        _rc, _show, _e = _run_group(["apt-mark", "showhold"], 30)
        if (_rc != 0 or "[TRUNCATED]" in _show or "[TRUNCATED]" in _e
                or not installed.issubset({s.split(":", 1)[0] for s in _show.split()})):
            return False

    if os.path.islink("/etc/apt/preferences.d"):
        return False
    _reps = [p.replace("*", "x").replace("?", "x") for p in _KERNEL_HOLD_PATTERNS]
    pref_files = []
    if os.path.lexists("/etc/apt/preferences"):
        pref_files.append("/etc/apt/preferences")
    for _pf in sorted(glob.glob("/etc/apt/preferences.d/*")):
        if os.path.abspath(_pf) == os.path.abspath(_KERNEL_PIN_PATH):
            continue
        if os.path.islink(_pf):
            return False
        _pb = os.path.basename(_pf)
        if _pb.startswith(".") or ("." in _pb and not _pb.endswith(".pref")):
            continue
        pref_files.append(_pf)
    for _pref in pref_files:
        try:
            _ptext = _read_regular_text(_pref)
        except OSError:
            return False
        for _stanza in re.split(r"\n\s*\n", _ptext):
            _pkgs, _prio = [], None
            _field = ""
            for _ln in _stanza.splitlines():
                if not _ln.strip() or _ln.lstrip().startswith("#"):
                    continue
                if _ln[:1] in (" ", "\t") and _field == "package":
                    _pkgs += _ln.split()
                    continue
                _field = _ln.split(":", 1)[0].strip().lower() if ":" in _ln else ""
                if _field == "package":
                    _pkgs += _ln.split(":", 1)[1].split()
                elif _field == "pin-priority":
                    if _prio is not None:
                        return False
                    try:
                        _prio = int(_ln.split(":", 1)[1].strip())
                    except ValueError:
                        return False
            if (_prio is None or _prio > -1) and _pkgs:
                for _pk in _pkgs:
                    _pk_base = _pk.split(":", 1)[0]
                    if _pk.startswith("/") or any(c in _pk_base for c in "*?["):
                        return False
                    if any(fnmatch.fnmatchcase(_pk_base, _pat)
                           or fnmatch.fnmatchcase(_pat, _pk_base)
                           or fnmatch.fnmatchcase(_rep, _pk_base)
                           for _pat, _rep in zip(_KERNEL_HOLD_PATTERNS, _reps)):
                        return False

    _exact = [p for p in _KERNEL_HOLD_PATTERNS if not any(c in p for c in "*?[")]
    _meta = [
        "linux-image-arm64", "linux-headers-arm64",
        "linux-image-generic", "linux-headers-generic",
        "linux-image-virtual", "linux-headers-virtual",
    ]
    _query = sorted(installed | set(_exact) | set(_meta))
    _rc, _pol, _e = _run_group(["apt-cache", "policy"] + _query, 60)
    if _rc != 0 or _e.strip() or not _pol.strip() or "[TRUNCATED]" in _pol:
        return False
    # apt-cache policy TIDAK mencetak baris kosong antar-paket: pecah pada
    # baris header paket tanpa indentasi awal (mis. "linux-image-arm64:").
    _blocks = []
    _cur_blk = []
    for _raw_ln in _pol.splitlines():
        if not _raw_ln.strip():
            continue
        if not _raw_ln[:1].isspace() and _raw_ln.strip().endswith(":") and " " not in _raw_ln.strip():
            if _cur_blk:
                _blocks.append(_cur_blk)
            _cur_blk = [_raw_ln]
        else:
            if not _cur_blk:
                return False
            _cur_blk.append(_raw_ln)
    if _cur_blk:
        _blocks.append(_cur_blk)
    if not _blocks:
        return False
    _seen_pkgs = set()
    for _lines in _blocks:
        _head = _lines[0].strip()
        if not _head.endswith(":") or " " in _head:
            return False
        _seen_pkgs.add(_head[:-1].split(":", 1)[0])
        _cand = [ln.split(":", 1)[1].strip() for ln in _lines if ln.strip().startswith("Candidate:")]
        _inst = [ln.split(":", 1)[1].strip() for ln in _lines if ln.strip().startswith("Installed:")]
        if len(_cand) != 1 or len(_inst) != 1:
            return False
        if _cand[0] not in ("(none)", _inst[0]):
            return False
        for _ln in _lines[1:]:
            _vm = re.fullmatch(r"\s+(?:\*\*\*\s+)?\S+\s+(-?\d+)", _ln)
            if _vm and int(_vm.group(1)) > 100:
                return False
    if not installed.issubset(_seen_pkgs):
        return False
    return True


def _arg_touches_emmc_dev(arg_str, emmc_devices_map):
    low = arg_str.lower()
    if "mmcblk" in low:
        return True
    emmc_names = set(emmc_devices_map.values())
    cands = [arg_str]
    if "=" in arg_str:
        cands.append(arg_str.split("=", 1)[1])
    for candidate in cands:
        if not candidate:
            continue
        resolved = ""
        if candidate.startswith(("UUID=", "PARTUUID=", "LABEL=", "PARTLABEL=", "/dev/")):
            resolved = _resolve_disk_spec(candidate)
            if not resolved and candidate.startswith("/dev/disk/"):
                return True
        if resolved:
            rbase = os.path.basename(resolved)
            if "mmcblk" in resolved.lower() or rbase in emmc_names:
                return True
            if emmc_devices_map:
                try:
                    st = os.stat(resolved)
                except OSError:
                    return True
                if stat.S_ISBLK(st.st_mode):
                    if _underlying_emmc(f"{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}",
                                        emmc_devices_map) is not None:
                        return True
    return False


def _pkg_or_deb_matches_kernel_hold(token, force_deb_inspect=False):
    """True bila operand paket/.deb menunjuk paket kernel/bootloader yang di-hold."""
    import fnmatch as _fnm_k
    clean_tok = token.rstrip("+-")
    pkg_part = re.split(r"[=/:]", os.path.basename(clean_tok), maxsplit=1)[0].split("_", 1)[0]
    if any(_fnm_k.fnmatchcase(pkg_part, pat) for pat in _KERNEL_HOLD_PATTERNS):
        return True
    if force_deb_inspect or token.endswith(".deb") or "/" in token:
        if not os.path.isfile(token) or os.path.islink(token):
            return True
        _rc_d, _pkg_hdr, _ = _run_group(["dpkg-deb", "-f", token, "Package"], 15)
        _real_pkg = (_pkg_hdr or "").strip().split(":", 1)[0]
        if _rc_d != 0 or not _real_pkg or any(
                _fnm_k.fnmatchcase(_real_pkg, pat) for pat in _KERNEL_HOLD_PATTERNS):
            return True
    return False


def _apt_mutation_blocked(cmd):
    """True bila perintah menyentuh boot/eMMC langsung atau mutasi apt/dpkg tanpa hold terverifikasi."""
    if not cmd:
        return False
    base = os.path.basename(str(cmd[0]))
    args = [str(a) for a in cmd[1:]]
    low_args = [a.lower() for a in args]
    if base == "blockdev" and any(a == "--setrw" for a in low_args):
        return True
    # Hanya 3 pemanggilan sah yang boleh menyebut /dev/mmcblk*:
    # blockdev --setro, blockdev --getro, dan udevadm info. Selain itu BLOKIR!
    _safe_emmc_inspect = (
        (base == "blockdev" and len(args) == 2 and args[0] in ("--setro", "--getro") and args[1].startswith("/dev/mmcblk"))
        or (base == "udevadm" and args and args[0] == "info" and "--query=property" in args)
    )
    if not _safe_emmc_inspect:
        _edevs = _emmc_devices()
        if any(_arg_touches_emmc_dev(a, _edevs) for a in args):
            return True
    if (base in ("blkdiscard", "wipefs", "mkfs", "mke2fs", "mkdosfs", "mkswap",
                 "sfdisk", "fdisk", "cfdisk", "parted", "sgdisk", "gdisk",
                 "shred", "badblocks", "dmsetup", "losetup")
            or base.startswith("mkfs.")):
        if base == "blkdiscard" or any(a.startswith("/boot") for a in args):
            return True
    if base in ("apt", "apt-get", "aptitude"):
        _apt_two_arg = {
            "-o", "-c", "-t", "-a", "-S", "--option", "--config-file",
            "--target-release", "--host-architecture", "--solver",
            "--snapshot", "--root-directory",
        }
        # Cek flag berbahaya & short-option cluster bundel (-yc, -yt, -oDir=...) SEBELUM verb readonly!
        for a, la in zip(args, low_args):
            if (la in ("-c", "--config-file", "--ignore-hold", "--root-directory")
                    or la.startswith(("--config-file=", "--root-directory=", "-c", "-odir="))
                    or (a.startswith("-") and not a.startswith("--")
                        and ("c" in a[1:] or (a not in _apt_two_arg and bool(re.search(r"[octaS]", a[1:])))))
                    or "dir::" in la
                    or re.search(r"(^|=)dir=", la)
                    or "preferences" in la
                    or "allow-change-held" in la
                    or "ignore-hold" in la
                    or bool(re.search(r"force-[a-z0-9,-]*\b(hold|all)\b", la))):
                return True
        readonly = {
            "list", "show", "search", "policy", "depends", "rdepends",
            "pkgnames", "madison", "download", "changelog", "showsrc",
            "check", "clean", "autoclean", "--version", "-v", "--help", "-h",
        }
        verb = ""
        i = 0
        while i < len(args):
            a = args[i]
            if a in _apt_two_arg:
                i += 2
                continue
            if a.startswith("-"):
                i += 1
                continue
            verb = a
            i += 1
            break
        if not verb or verb in readonly:
            return False
        # Periksa seluruh operand posisional (cegah local .deb / pkg=ver / pkg/suite kernel)
        after_dd = False
        while i < len(args):
            a = args[i]
            if not after_dd and a == "--":
                after_dd = True
                i += 1
                continue
            if not after_dd and a in _apt_two_arg:
                i += 2
                continue
            if not after_dd and a.startswith("-"):
                i += 1
                continue
            if _pkg_or_deb_matches_kernel_hold(a):
                return True
            i += 1
        return not _ensure_kernel_hold()
    if base == "dpkg":
        for a, la in zip(args, low_args):
            if (la.startswith(("--root", "--admindir", "--instdir"))
                    or la == "--recursive"
                    or (a.startswith("-") and not a.startswith("--") and "R" in a[1:])
                    or a.startswith("-F")
                    or bool(re.search(r"force-[a-z0-9,-]*\b(hold|all)\b", la))):
                return True
        is_archive_op = any(
            a in ("-i", "--install", "--unpack")
            or a.startswith(("--install=", "--unpack="))
            or (a.startswith("-") and not a.startswith("--") and "i" in a[1:])
            for a in args
        )
        mutating = is_archive_op or any(
            a in ("-r", "--remove", "-P", "--purge",
                  "--configure", "--clear-selections",
                  "--add-architecture", "--remove-architecture", "--set-selections")
            or a.startswith(("--configure", "--remove", "--purge"))
            or re.fullmatch(r"-[a-zA-Z]*[Pr].*", a)
            for a in args
        )
        if not mutating:
            return False
        operands = []
        after_dd = False
        for a in args:
            if not after_dd and a == "--":
                after_dd = True
                continue
            if not after_dd and a.startswith("--") and "=" in a:
                opt, val = a.split("=", 1)
                if opt in ("--install", "--unpack", "--configure", "--remove", "--purge"):
                    operands.append(val)
                continue
            if not after_dd:
                m_short = re.fullmatch(r"-[a-zA-Z]*[iPr](.+)", a)
                if m_short:
                    operands.append(m_short.group(1))
                    continue
                if a.startswith("-"):
                    continue
            operands.append(a)
        if is_archive_op and not operands:
            return True
        for op in operands:
            if _pkg_or_deb_matches_kernel_hold(op, force_deb_inspect=is_archive_op):
                return True
        return not _ensure_kernel_hold()
    if base == "apt-mark":
        return any(a in ("unhold", "auto") for a in low_args)
    if base in (
        "update-initramfs", "flash-kernel", "kernel-install", "update-grub",
        "grub-install", "bootctl", "mkinitramfs", "grub-mkconfig",
        "efibootmgr", "dracut", "fwupdmgr", "u-boot-install", "extlinux-update",
        "fw_setenv", "aml-install-to-emmc.sh", "aml-install-to-emmc",
        "aml-multiboot-setup.sh", "aml-multiboot-setup",
        "nandwrite", "flash_erase", "flashcp", "mtd_debug",
    ):
        if base == "efibootmgr" and all(a in ("-v", "--verbose") for a in args):
            return False
        if base == "bootctl" and args and args[0] in ("status", "list", "is-installed"):
            return False
        return True
    if base in (
        "su", "runuser", "nsenter", "chroot", "unshare",
        "busybox", "toybox", "xargs", "eval",
    ):
        return True
    if base in (
        "env", "sudo", "nice", "timeout", "systemd-run", "ionice", "stdbuf",
        "command", "exec", "setsid", "nohup", "flock", "taskset", "eatmydata",
    ):
        if base == "env" and any(a in ("-S", "--split-string") or a.startswith(("-S", "--split-string=")) for a in args):
            return True
        _wrapper_two_arg = {
            "env": {"-u", "--unset", "-C", "--chdir"},
            "sudo": {"-u", "--user", "-g", "--group", "-C", "-D", "-h", "-p", "-r", "-t", "-T", "-U"},
            "nice": {"-n", "--adjustment"},
            "timeout": {"-k", "--kill-after", "-s", "--signal"},
            "systemd-run": {
                "-M", "--machine", "-H", "--host", "-p", "--property",
                "-u", "--unit", "--description", "--slice", "--service-type",
                "--uid", "--gid", "--working-directory", "-d", "-E", "--setenv",
                "--on-active", "--on-boot", "--on-startup", "--on-unit-active",
                "--on-unit-inactive", "--on-calendar", "--timer-property",
            },
            "ionice": {"-c", "--class", "-n", "--classdata", "-p", "--pid", "-P", "--pgid", "-u", "--uid"},
            "stdbuf": {"-i", "--input", "-o", "--output", "-e", "--error"},
            "flock": {"-w", "--timeout", "-E", "--conflict-exit-code"},
            "taskset": {"-c", "--cpu-list"},
        }.get(base, set())
        used_cpu_list = False
        rest = []
        i = 0
        while i < len(args):
            a = args[i]
            if a == "--":
                rest = args[i + 1:]
                break
            if base == "env" and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", a):
                i += 1
                continue
            if a.startswith("-"):
                if a in ("-c", "--cpu-list") or a.startswith(("-c", "--cpu-list=")):
                    used_cpu_list = True
                if a in _wrapper_two_arg:
                    i += 2
                    continue
                i += 1
                continue
            if base == "timeout" and re.fullmatch(r"[0-9]+(?:\.[0-9]+)?[smhd]?", a):
                rest = args[i + 1:]
                break
            if base == "flock":
                rest = args[i + 1:]
                break
            if base == "taskset" and not used_cpu_list and re.fullmatch(r"(0x[0-9a-fA-F]+|[0-9]+)", a):
                rest = args[i + 1:]
                break
            rest = args[i:]
            break
        if not rest or rest[0].startswith("-"):
            return True
        return _apt_mutation_blocked(rest)
    if base in (
        "dpkg-divert", "dpkg-deb", "dpkg-reconfigure", "update-alternatives",
        "apt-key", "add-apt-repository", "apt-add-repository",
        "dpkg-statoverride", "dpkg-trigger",
    ):
        if base in ("dpkg-divert", "update-alternatives") and any(
                a in ("--list", "--display", "--query") for a in args):
            return False
        if base == "dpkg-deb" and args and args[0] in ("-I", "--info", "-c", "--contents", "-f", "--field", "-W", "--show"):
            return False
        import fnmatch as _fnm2
        for a in args:
            if a.startswith("-"):
                continue
            tok = os.path.basename(a).split(":", 1)[0]
            if (any(_fnm2.fnmatchcase(tok, pat) for pat in _KERNEL_HOLD_PATTERNS)
                    or "initrd" in a or "vmlinuz" in a or a.startswith("/boot")):
                return True
        return not _ensure_kernel_hold()
    if base in ("sh", "bash", "dash", "zsh", "ksh", "ash", "csh", "tcsh"):
        # Tidak ada fitur Swadaya yang menjalankan `sh -c` lewat run_cmd;
        # semua eksekusi shell sah wajib berupa file script reguler terverifikasi!
        if not args:
            return True
        script_arg = ""
        for idx, a in enumerate(args):
            if a == "--":
                script_arg = args[idx + 1] if idx + 1 < len(args) else ""
                break
            if a in ("--command", "--init-file", "--rcfile") or re.fullmatch(r"-[A-Za-z]*[csi][A-Za-z]*", a):
                return True
            if a.startswith("-"):
                continue
            script_arg = a
            break
        if not script_arg or script_arg.startswith("-"):
            return True
        sbase = os.path.basename(script_arg).lower()
        if sbase.startswith(("aml-install-to-emmc", "aml-multiboot-setup")):
            return True
        if os.path.islink(script_arg) or not os.path.isfile(script_arg):
            return True
        # Izinkan script rollback network darurat milik root (0700) berjalan tanpa tergantung apt-cache
        if script_arg == "/var/lib/swadaya-network-rollback/rollback.sh" and len(args) == 1:
            try:
                rst = os.lstat(script_arg)
                if stat.S_ISREG(rst.st_mode) and rst.st_uid == 0 and (rst.st_mode & 0o777) == 0o700:
                    return False
            except OSError:
                return True
        return not _ensure_kernel_hold()
    return False


class _HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith("https://"):
            raise ValueError(f"Redirect installer ke non-HTTPS ditolak: {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _ss_listeners(out, port):
    """[(proto, alamat_bersih, (nama_proses_eksak,...))] dari output `ss -tulnp`."""
    listeners = []
    for line in (out or "").splitlines():
        parts = line.split(None, 6)
        if len(parts) < 5 or parts[0] not in ("tcp", "udp"):
            continue
        m = re.match(r"^(.*):(\d+)$", parts[4])
        if not m or int(m.group(2)) != int(port):
            continue
        # Pisahkan %iface SEBELUM strip("[]") agar "[fe80::1]%eth0" -> "fe80::1"
        raw_addr = m.group(1)
        if "%" in raw_addr:
            raw_addr = raw_addr.split("%", 1)[0]
        addr = raw_addr.strip("[]")
        procs = tuple(re.findall(r'\("([^"]+)",pid=\d+', line))
        listeners.append((parts[0], addr, procs))
    return listeners


def _dns_udp_query_ok(server, deadline_seconds=10):
    """True bila server DNS menjawab query A example.com (rcode 0, ancount >= 1)."""
    import ipaddress as _ipaddr
    import socket as _socket
    import struct as _struct
    if not isinstance(server, str) or not server:
        return False
    try:
        ip_obj = _ipaddr.ip_address(server)
        if ip_obj.is_link_local:
            return False
    except ValueError:
        return False
    if (isinstance(deadline_seconds, bool)
            or not isinstance(deadline_seconds, (int, float))
            or not (0 < deadline_seconds <= 60)):
        return False
    txid = secrets.randbelow(65536)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in "example.com".split(".")) + b"\x00"
    query = _struct.pack(">HHHHHH", txid, 0x0100, 1, 0, 0, 0) + qname + _struct.pack(">HH", 1, 1)
    family = _socket.AF_INET6 if ":" in server else _socket.AF_INET
    _deadline = time.monotonic() + deadline_seconds
    while time.monotonic() < _deadline:
        sock = _socket.socket(family, _socket.SOCK_DGRAM)
        try:
            sock.settimeout(max(0.1, min(3.0, _deadline - time.monotonic())))
            sock.sendto(query, (server, 53))
            data, _addr = sock.recvfrom(2048)
        except OSError:
            data = b""
        finally:
            sock.close()
        if len(data) >= 12:
            rid, flags, _qd, ancount = _struct.unpack(">HHHH", data[:8])
            if rid == txid and (flags & 0x8000) and (flags & 0x000F) == 0 and ancount >= 1:
                return True
        _remain = _deadline - time.monotonic()
        if _remain <= 0:
            break
        time.sleep(min(1.0, _remain))
    return False


def _extract_nonstub_nameservers(resolv_text):
    """Daftar baris `nameserver <ip>` valid yang bukan stub 127.0.0.53 dan bukan link-local."""
    import ipaddress as _ipaddr
    out = []
    for raw in (resolv_text or "").splitlines():
        ln = raw.strip()
        if not ln or ln.startswith(("#", ";")):
            continue
        parts = ln.split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            cand = parts[1].split("%", 1)[0]
            if cand == "127.0.0.53":
                continue
            try:
                ip_obj = _ipaddr.ip_address(cand)
                if ip_obj.is_link_local or ip_obj.is_unspecified or ip_obj.is_multicast:
                    continue
            except ValueError:
                continue
            out.append(f"nameserver {cand}")
    return out


def _read_resolv_effective_text(resolv_path="/etc/resolv.conf"):
    """Isi teks efektif /etc/resolv.conf (mengikuti target bila symlink sah); '' bila absen."""
    if not os.path.lexists(resolv_path):
        return ""
    target = os.path.realpath(resolv_path) if os.path.islink(resolv_path) else resolv_path
    return _read_regular_text(target, max_bytes=262144)


def _dns_query_targets_from_addrs(addrs):
    """Normalisasi daftar alamat bind ss (:53) menjadi IP uji query DNS non-link-local."""
    import ipaddress as _ipaddr
    targets = []
    for ad in addrs:
        cand = "127.0.0.1" if ad in ("0.0.0.0", "*") else ("::1" if ad == "::" else ad)
        try:
            ip_obj = _ipaddr.ip_address(cand)
            if ip_obj.is_link_local or ip_obj.is_unspecified:
                continue
        except ValueError:
            continue
        if cand not in targets:
            targets.append(cand)
    return targets


def _host_resolv_dns_answers(stub_disabled=True, per_server_deadline=5):
    """True bila /etc/resolv.conf memiliki nameserver aktif yang benar-benar menjawab query DNS."""
    try:
        rtext = _read_resolv_effective_text("/etc/resolv.conf")
    except OSError:
        return False
    ns_ips = []
    for raw in rtext.splitlines():
        ln = raw.strip()
        if not ln or ln.startswith(("#", ";")):
            continue
        parts = ln.split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            cand = parts[1].split("%", 1)[0]
            if stub_disabled and cand == "127.0.0.53":
                return False
            if cand not in ns_ips:
                ns_ips.append(cand)
    if not ns_ips:
        return False
    return any(_dns_udp_query_ok(ip_s, deadline_seconds=per_server_deadline) for ip_s in ns_ips[:3])


def _backup_dest_blocker(raw_dest):
    """Alasan tolak tujuan backup ('' = aman): ancestor symlink/non-root, /boot, eMMC, non-Unix-fs."""
    if not isinstance(raw_dest, str) or not raw_dest or "\x00" in raw_dest:
        return "path tujuan backup tidak valid"
    apath = os.path.abspath(raw_dest)
    is_root_caller = hasattr(os, "geteuid") and os.geteuid() == 0
    cur = "/"
    deepest_existing = "/"
    if is_root_caller:
        try:
            rst = os.lstat("/")
            if rst.st_uid != 0 or (rst.st_mode & 0o022):
                return "direktori / bukan milik root atau group/other-writable"
        except OSError:
            return "direktori / tidak terbaca"
    for part in [p for p in apath.split("/") if p]:
        cur = os.path.join(cur, part)
        if os.path.islink(cur):
            return f"tujuan/ancestor backup berupa symlink ditolak: {cur}"
        if os.path.exists(cur):
            try:
                cst = os.lstat(cur)
            except OSError:
                return f"ancestor tujuan backup tidak terbaca: {cur}"
            if is_root_caller and (cst.st_uid != 0 or (cst.st_mode & 0o022)):
                return f"ancestor tujuan backup {cur} bukan milik root atau group/other-writable"
            deepest_existing = cur
    boot_real = os.path.realpath("/boot")
    if (apath == "/boot" or apath.startswith("/boot/")
            or apath == boot_real or apath.startswith(boot_real.rstrip("/") + "/")):
        return "tujuan backup di /boot ditolak"
    mounts = _parse_mountinfo()
    if mounts is None:
        return "mountinfo tidak terbaca, tujuan backup tidak terverifikasi"
    try:
        est = os.stat(deepest_existing)
        st_dev_str = f"{os.major(est.st_dev)}:{os.minor(est.st_dev)}"
    except OSError:
        return "ancestor tujuan backup tidak terbaca"
    cands = _candidate_mounts_for_path(mounts, os.path.realpath(deepest_existing), st_dev_str=st_dev_str)
    if not cands:
        return "mount tujuan backup tidak ditemukan"
    allowed_fs = ("ext2", "ext3", "ext4", "xfs", "f2fs", "btrfs", "overlay")
    devices = _emmc_devices()
    if not devices:
        return "eMMC tidak terdeteksi, tujuan backup tidak terverifikasi"
    for cand in cands:
        if cand["fstype"] not in allowed_fs:
            return f"filesystem tujuan {cand['fstype']} tidak menegakkan mode 0600, backup sensitif ditolak"
        if _mount_emmc_name(cand, devices) is not None:
            return "tujuan backup di eMMC/tidak terverifikasi bebas eMMC, ditolak"
    if _path_underlying_emmc(deepest_existing, devices) is not None:
        return "tujuan backup menyentuh eMMC/tidak terverifikasi, ditolak"
    return ""


def _create_verified_backup_archive(raw_dest_dir, targets):
    """Buat arsip tar.gz mode 0600 dengan pembacaan O_NOFOLLOW per file (bebas TOCTOU symlink)."""
    import tarfile as _tarfile
    for t in targets:
        if os.path.islink(t):
            return False, f"Target backup berupa symlink; ditolak: {t}"
    existing = [t for t in targets if os.path.exists(t)]
    if not existing:
        return False, "Tidak ada target konfigurasi backup yang ditemukan."
    blocker = _backup_dest_blocker(raw_dest_dir)
    if blocker:
        return False, blocker
    apath = os.path.abspath(raw_dest_dir)
    dir_fd = None
    fd = None
    name = ""
    try:
        _safe_mkdirs(apath, mode=0o700)
        blocker = _backup_dest_blocker(apath)
        if blocker:
            return False, blocker
        p_dfd, _pp, base_dir = _open_parent_dirfd(apath, require_root_owned=True)
        try:
            dir_fd = os.open(base_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=p_dfd)
        finally:
            os.close(p_dfd)
        dst = os.fstat(dir_fd)
        if (hasattr(os, "geteuid") and os.geteuid() == 0 and dst.st_uid != 0) or (dst.st_mode & 0o022):
            return False, "Direktori backup wajib milik root dan tidak group/other-writable."
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        for _ in range(15):
            cand = f"swadaya_backup_{timestamp}_{secrets.token_hex(4)}.tar.gz"
            try:
                fd = os.open(cand, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                             | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dir_fd)
                name = cand
                break
            except FileExistsError:
                continue
        if fd is None:
            return False, "Nama backup unik tidak bisa dibuat."
        try:
            os.fchmod(fd, 0o600)
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode) or fst.st_nlink != 1 or (fst.st_mode & 0o777) != 0o600:
                raise OSError("mode 0600 tidak dihormati filesystem tujuan")

            def _add_file_nofollow(tar_obj, fpath, parent_dfd=None, entry_name=None):
                if parent_dfd is not None and entry_name is not None:
                    ffd = os.open(entry_name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent_dfd)
                else:
                    pfd, _fp_parent, fbase = _open_parent_dirfd(fpath)
                    try:
                        ffd = os.open(fbase, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=pfd)
                    finally:
                        os.close(pfd)
                with os.fdopen(ffd, "rb") as fobj:
                    st_f = os.fstat(fobj.fileno())
                    if not stat.S_ISREG(st_f.st_mode):
                        raise OSError(f"isi backup bukan file reguler: {fpath}")
                    ti = tar_obj.gettarinfo(arcname=fpath.lstrip("/"), fileobj=fobj)
                    ti.uid = 0
                    ti.gid = 0
                    ti.uname = "root"
                    ti.gname = "root"
                    tar_obj.addfile(ti, fobj)

            def _walk_dir_nofollow(tar_obj, dpath, parent_dfd=None, entry_name=None, _depth=0):
                if _depth > 16:
                    raise OSError(f"kedalaman direktori backup melebihi batas: {dpath}")
                count = 0
                if parent_dfd is not None and entry_name is not None:
                    sub_dfd = os.open(entry_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent_dfd)
                else:
                    pfd, _dp_parent, dbase = _open_parent_dirfd(dpath)
                    try:
                        sub_dfd = os.open(dbase, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=pfd)
                    finally:
                        os.close(pfd)
                try:
                    for ent in sorted(os.listdir(sub_dfd)):
                        child_path = os.path.join(dpath, ent)
                        est = os.stat(ent, dir_fd=sub_dfd, follow_symlinks=False)
                        if stat.S_ISLNK(est.st_mode):
                            raise OSError(f"isi backup berupa symlink, ditolak: {child_path}")
                        if stat.S_ISDIR(est.st_mode):
                            count += _walk_dir_nofollow(tar_obj, child_path, parent_dfd=sub_dfd, entry_name=ent, _depth=_depth + 1)
                        elif stat.S_ISREG(est.st_mode):
                            _add_file_nofollow(tar_obj, child_path, parent_dfd=sub_dfd, entry_name=ent)
                            count += 1
                        else:
                            raise OSError(f"isi backup bukan file/direktori reguler: {child_path}")
                finally:
                    os.close(sub_dfd)
                return count

            members = 0
            with os.fdopen(fd, "wb") as raw_out:
                fd = None
                with _tarfile.open(fileobj=raw_out, mode="w:gz") as tar:
                    for t in existing:
                        if os.path.islink(t) or not os.path.exists(t):
                            raise OSError(f"target backup berubah/symlink: {t}")
                        tst = os.lstat(t)
                        if stat.S_ISDIR(tst.st_mode):
                            members += _walk_dir_nofollow(tar, t)
                        elif stat.S_ISREG(tst.st_mode):
                            _add_file_nofollow(tar, t)
                            members += 1
                        else:
                            raise OSError(f"target backup bukan file/dir reguler: {t}")
                raw_out.flush()
                os.fsync(raw_out.fileno())
            if members == 0:
                raise OSError("arsip backup kosong, tidak ada file reguler terbackup")
            os.fsync(dir_fd)
            vfd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
            with os.fdopen(vfd, "rb") as vf:
                with _tarfile.open(fileobj=vf, mode="r:gz") as tf_chk:
                    if len(tf_chk.getnames()) != members:
                        raise OSError("verifikasi jumlah anggota arsip backup gagal")
        except BaseException:
            if fd is not None:
                os.close(fd)
                fd = None
            if name:
                try:
                    os.unlink(name, dir_fd=dir_fd)
                except OSError:
                    pass
            raise
        return True, os.path.join(apath, name)
    except Exception as e:
        return False, str(e)
    finally:
        if fd is not None:
            os.close(fd)
        if dir_fd is not None:
            os.close(dir_fd)
# === END SWADAYA UNIFIED HARDENED CORE ===


def run_cmd(cmd, check=True, capture=False, timeout=300):
    """check=True: kegagalan TIDAK pernah menyamar jadi output sukses."""
    if _apt_mutation_blocked(cmd):
        print("[ERROR] mutasi paket/boot dibatalkan: hold kernel/boot gagal atau perintah terlarang.")
        return "ERROR: kernel hold gagal" if capture else 1
    rc, out, err = _run_group(cmd, timeout, capture=capture)
    if capture:
        if "[TRUNCATED]" in err or "[TRUNCATED]" in out:
            if check:
                return "ERROR: command output truncated"
            return f"[rc={rc or 124}]\n[TRUNCATED]\n{out}".strip()
        if rc == 0:
            return out
        detail = (out + "\n" + err).strip() if err else out
        if check:
            return f"ERROR: command failed ({rc}): {detail}".strip()
        return f"[rc={rc}]" + ("\n" + detail if detail else "")
    if rc != 0:
        print(f"[ERROR] Perintah gagal ({rc}): {' '.join(map(str, cmd))}"
              + (f" - {err[-300:]}" if err else ""))
    return rc


def must(cmd, timeout=120):
    """Jalankan perintah; True hanya kalau rc=0."""
    return run_cmd(cmd, check=False, timeout=timeout) == 0


def _service_active_and_enabled(unit):
    act = run_cmd(["systemctl", "is-active", unit], check=False, capture=True, timeout=30).strip()
    en = run_cmd(["systemctl", "is-enabled", unit], check=False, capture=True, timeout=30).strip()
    if act.startswith(("[rc=", "ERROR:")) or en.startswith("ERROR:"):
        return False
    en_clean = en.splitlines()[-1].strip() if en else ""
    return act == "active" and en_clean in ("enabled", "enabled-runtime", "static")


def apt_install(*pkgs):
    if not pkgs or any(not re.fullmatch(r"[a-z0-9][a-z0-9+.-]*", str(x)) for x in pkgs):
        print(f"[ERROR] Nama paket apt tidak valid: {pkgs}")
        return False
    if not _ensure_kernel_hold():
        print("[ERROR] Hold kernel/boot gagal diverifikasi; apt dibatalkan.")
        return False
    ks0, bs0 = _mutation_snapshots()
    if ks0 is None or bs0 is None:
        print("[ERROR] Snapshot kernel/boot tidak terverifikasi; apt dibatalkan.")
        return False
    _opts = [
        "-o", "Acquire::Retries=3",
        "-o", "Acquire::http::Timeout=30",
        "-o", "Acquire::https::Timeout=30",
        "-o", "DPkg::Lock::Timeout=180",
    ]
    ok = (
        run_cmd(["apt-get", *_opts, "-o", "APT::Update::Error-Mode=any", "update"],
                check=False, timeout=600) == 0
        and run_cmd(["apt-get", *_opts, "install", "-y", "--no-install-recommends",
                     "-o", "Dpkg::Options::=--force-confdef",
                     "-o", "Dpkg::Options::=--force-confold", *pkgs],
                    check=False, timeout=900) == 0
    )
    ks1, bs1 = _mutation_snapshots()
    if ks1 != ks0 or bs1 != bs0:
        print("[ERROR] Paket/file kernel/boot berubah atau tak terverifikasi sesudah apt!")
        return False
    post_blk = _emmc_mount_or_swap() or _fstab_emmc_blocker()
    if post_blk or not _ensure_kernel_hold():
        print(f"[ERROR] Guard eMMC/kernel-hold gagal sesudah apt: {post_blk or 'kernel-hold gagal'}")
        return False
    return ok


def root_device():
    ok, _msg, src = _root_usb_status()
    return src if ok else ""


def check_root():
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        print("Error: Harus dijalankan sebagai root (sudo).")
        sys.exit(1)


def is_arm64():
    return platform.machine() in ("aarch64", "arm64")


def _verify_board_and_usb():
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return False, "Fail-closed: wajib dijalankan sebagai root (UID 0)."
    if not is_arm64():
        return False, f"Fail-closed: arsitektur tidak didukung ({platform.machine()}), wajib aarch64."
    compat = _read_dt_ascii("/sys/firmware/devicetree/base/compatible")
    model = _read_dt_ascii("/sys/firmware/devicetree/base/model")
    if compat is None or model is None:
        return False, "Fail-closed: /sys/firmware/devicetree/base/{compatible,model} tidak terbaca atau non-ASCII."
    _ok_id, _msg_id = _v2fa_identity_ok(compat, model)
    if not _ok_id:
        return False, _msg_id
    _root_ok, _root_msg, _root_src = _root_usb_status()
    if not _root_ok:
        return False, _root_msg
    _bl_ok, _bl_msg = _bootloader_root_ok(_root_src)
    if not _bl_ok:
        return False, _bl_msg
    _blocker = _emmc_mount_or_swap()
    if _blocker:
        return False, f"Fail-closed: {_blocker}; unmount/swapoff eMMC dulu sebelum mutasi."
    _fblocker = _fstab_emmc_blocker()
    if _fblocker:
        return False, f"Fail-closed: {_fblocker}; perbaiki fstab/unit mount dulu sebelum mutasi."
    _ublocker = _competing_emmc_udev_rule()
    if _ublocker:
        return False, f"Fail-closed: {_ublocker}; hapus rule udev perusak proteksi eMMC dulu."
    _dblocker = _critical_dirs_blocker()
    if _dblocker:
        return False, f"Fail-closed: {_dblocker}."
    return True, "OK"


def _guard_mutation(args):
    """Guard mutasi di tiap cmd_* (anti bypass via import).

    Dry-run tanpa --yes lolos (tidak menulis apa pun). Eksekusi --yes
    wajib aarch64 + root + board/USB/bootloader/eMMC/fstab terverifikasi.
    """
    if "--yes" not in args:
        return True
    if not is_arm64():
        print(f"[ERROR] --yes khusus aarch64 (B866V2FA), mesin ini {platform.machine()}. Dibatalkan.")
        return False
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        print("[ERROR] Harus dijalankan sebagai root (sudo).")
        return False
    ok, msg = _verify_board_and_usb()
    if not ok:
        print(f"[ERROR] {msg}")
        return False
    return True


def banner():
    print("=" * 60)
    print(" ZT-B866V2FA Swadaya Extras (Debian 13, ARM64, RAM 2GB, USB Boot)")
    print("=" * 60)


def cmd_motd(args):
    if not _guard_mutation(args):
        return 1
    print("[*] Menyiapkan MOTD kustom untuk ZT-B866V2FA...")
    motd_content = """#!/bin/sh
echo "============================================================"
echo " ZT-B866V2FA | Debian 13 | RAM 2GB | USB Boot | LAN 100Mbps"
echo "============================================================"
echo " Uptime     : $(uptime -p)"
echo " Load Avg   : $(cat /proc/loadavg | awk '{print $1, $2, $3}')"
echo " RAM Usage  : $(free -m | awk 'NR==2{printf "%.2f%% (%s/%s MB)", $3*100/$2, $3, $2}')"
echo " Disk Root  : $(df -h / | awk 'NR==2{print $5 " used (" $3 "/" $2 ")"}')"
echo " IP LAN     : $(hostname -I 2>/dev/null | awk '{print $1}')"
echo " Root Dev   : $(awk '$2=="/" {print $1}' /proc/mounts)"
if [ -f /sys/class/thermal/thermal_zone0/temp ]; then
  echo " Suhu CPU   : $(cat /sys/class/thermal/thermal_zone0/temp | awk '{printf "%.1f C\\n", $1/1000}')"
fi
echo "============================================================"
"""
    if "--yes" not in args:
        print("[Dry-Run] Akan menulis MOTD ke /etc/update-motd.d/99-swadaya")
        return DRY_RUN_EXIT

    motd_path = "/etc/update-motd.d/99-swadaya"
    try:
        _safe_mkdirs(os.path.dirname(motd_path))
        _safe_write_text(motd_path, motd_content, mode=0o755)
    except OSError as e:
        print(f"[ERROR] MOTD gagal ditulis aman: {e}")
        return 1
    print("[OK] MOTD berhasil dipasang.")
    return 0


def cmd_governor(args):
    target_gov = None
    for arg in args:
        if arg != "--yes":
            target_gov = arg
            break
    if "--yes" in args and not target_gov:
        print("[ERROR] Format mutasi: governor <nama_governor> --yes", file=sys.stderr)
        return 2
    if not _guard_mutation(args):
        return 1
    gov_path = "/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor"
    available_path = "/sys/devices/system/cpu/cpu0/cpufreq/scaling_available_governors"

    try:
        if not os.path.exists(gov_path) or os.path.islink(gov_path):
            print("CPUFreq governor tidak ditemukan (mungkin driver tidak aktif).")
            return 1
        with open(gov_path, "r", encoding="utf-8") as f:
            current = f.read().strip()
        avail = ""
        if os.path.exists(available_path) and not os.path.islink(available_path):
            with open(available_path, "r", encoding="utf-8") as f:
                avail = f.read().strip()
    except OSError as e:
        print(f"[ERROR] Gagal membaca sysfs CPUFreq: {e}")
        return 1
    print(f"Current CPU Governor: {current}")
    print(f"Available Governors : {avail}")

    if target_gov:
        if not re.fullmatch(r"[a-z][a-z0-9_-]{1,31}", target_gov):
            print(f"[ERROR] Nama governor tidak valid: {target_gov!r}")
            return 1
        if not avail or target_gov not in avail.split():
            print(f"[ERROR] Governor '{target_gov}' tidak tersedia. Pilihan: {avail}")
            return 1
        if "--yes" not in args:
            print(f"[Dry-Run] Akan mengubah governor ke: {target_gov}")
            return DRY_RUN_EXIT
        print(f"Mengubah governor ke {target_gov} untuk semua core...")
        gov_nodes = sorted(glob.glob("/sys/devices/system/cpu/cpu[0-9]*/cpufreq/scaling_governor"))
        if not gov_nodes:
            print("[ERROR] Node scaling_governor tidak ditemukan.")
            return 1
        _old_govs = {}
        for g_path in gov_nodes:
            if os.path.islink(g_path):
                print(f"[ERROR] Node governor berupa symlink ditolak: {g_path}")
                return 1
            try:
                with open(g_path, "r", encoding="utf-8") as fh:
                    _old_govs[g_path] = fh.read().strip()
            except OSError:
                print(f"[ERROR] Governor lama {g_path} tidak terbaca; dibatalkan.")
                return 1
        failed = 0
        for g_path in gov_nodes:
            try:
                fd = os.open(g_path, os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(target_gov)
            except OSError as e:
                failed += 1
                print(f"Gagal menulis ke {g_path}: {e}")

        def _gov_now(g):
            try:
                with open(g, "r", encoding="utf-8") as fh:
                    return fh.read().strip()
            except OSError:
                return None

        if failed or any(_gov_now(g) != target_gov for g in _old_govs):
            for g_path, old_gov in _old_govs.items():
                try:
                    fd = os.open(g_path, os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
                    with os.fdopen(fd, "w", encoding="utf-8") as f:
                        f.write(old_gov)
                except OSError:
                    pass
            print("[ERROR] Governor gagal diverifikasi per-core; nilai lama dipulihkan.")
            return 1
        unit = (
            "[Unit]\nDescription=Swadaya CPU governor\nAfter=multi-user.target\n"
            "ConditionPathExists=/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor\n"
            "[Service]\nType=oneshot\n"
            "ExecStart=/bin/sh -c 'for g in /sys/devices/system/cpu/cpu[0-9]*/cpufreq/scaling_governor; "
            'do [ -f "$g" ] && [ ! -L "$g" ] && printf "%%s" "$1" > "$g" || exit 1; done\' '
            f"sh {target_gov}\n"
            "[Install]\nWantedBy=multi-user.target\n"
        )
        try:
            _safe_write_text("/etc/systemd/system/swadaya-governor.service", unit)
        except OSError as e:
            print(f"[ERROR] Governor jalan sekarang tapi gagal bikin unit persisten: {e}")
            return 1
        if not (must(["systemctl", "daemon-reload"])
                and must(["systemctl", "enable", "swadaya-governor.service"])
                and run_cmd(["systemctl", "is-enabled", "swadaya-governor.service"],
                            check=False, capture=True).strip() == "enabled"):
            print("[ERROR] Governor diubah sekarang, tapi unit persisten gagal diverifikasi enabled.")
            return 1
        print("[OK] Governor diubah dan persisten lewat swadaya-governor.service.")
        return 0
    return 0


def cmd_zram(args):
    if not _guard_mutation(args):
        return 1
    if "status" in args:
        print("Status ZRAM:")
        out = run_cmd(["zramctl"], check=False, capture=True)
        print(out)
        return 1 if out.startswith(("[rc=", "ERROR:")) else 0
    if "--yes" not in args:
        print("[Dry-Run] Akan menginstal zram-tools (50% RAM, lz4) + sysctl tuning ZRAM.")
        return DRY_RUN_EXIT
    for _other_zram in ("zram-config.service", "armbian-zram-config.service"):
        _zact = run_cmd(["systemctl", "is-active", _other_zram], check=False, capture=True, timeout=15).strip()
        _zen = run_cmd(["systemctl", "is-enabled", _other_zram], check=False, capture=True, timeout=15).strip()
        _zen_last = _zen.splitlines()[-1].strip() if _zen else ""
        if _zact in ("active", "activating") or _zen_last in ("enabled", "enabled-runtime"):
            print(f"[ERROR] Layanan ZRAM bawaan ({_other_zram}) sudah aktif/enabled; "
                  "instalasi ganda zram-tools dibatalkan agar tidak menumpuk ZRAM di RAM 2GB.")
            return 1
    print("[*] Menginstal zram-tools...")
    if not apt_install("zram-tools"):
        print("[ERROR] Install zram-tools gagal.")
        return 1
    try:
        _safe_mkdirs("/etc/default")
        _safe_mkdirs("/etc/sysctl.d")
        _safe_write_text("/etc/default/zramswap", "ALGO=lz4\nPERCENT=50\n")
        _safe_write_text("/etc/sysctl.d/99-swadaya-zram.conf",
                         "vm.swappiness=100\nvm.page-cluster=0\nvm.vfs_cache_pressure=50\n")
    except OSError as e:
        print(f"[ERROR] Config zram gagal ditulis aman: {e}")
        return 1
    if not must(["sysctl", "--system"]):
        print("[ERROR] sysctl tuning ZRAM gagal diterapkan.")
        return 1
    for _k, _v in (("vm.swappiness", "100"), ("vm.page-cluster", "0"), ("vm.vfs_cache_pressure", "50")):
        if run_cmd(["sysctl", "-n", _k], check=False, capture=True).strip() != _v:
            print(f"[ERROR] sysctl {_k} tidak terverifikasi = {_v}.")
            return 1
    if not (must(["systemctl", "enable", "zramswap"]) and must(["systemctl", "restart", "zramswap"])):
        print("[ERROR] zramswap gagal diaktifkan/direstart.")
        return 1
    if not _service_active_and_enabled("zramswap"):
        print("[ERROR] zramswap tidak terverifikasi aktif+enabled.")
        return 1
    try:
        swaps_txt = _read_regular_text("/proc/swaps", max_bytes=262144)
    except OSError:
        swaps_txt = ""
    if not any(ln.split()[0].startswith("/dev/zram")
               for ln in swaps_txt.splitlines()[1:] if ln.strip()):
        print("[ERROR] Device /dev/zram* tidak ditemukan aktif di /proc/swaps.")
        return 1
    print("[OK] zram-tools terpasang & terverifikasi aktif di /proc/swaps (50% RAM, lz4).")
    return 0


def cmd_expand_rootfs(args):
    if not _guard_mutation(args):
        return 1
    print("--- Expand Rootfs Info ---")
    print("Hanya buat root di flashdisk USB (/dev/sdXN). eMMC/microSD (mmcblk) ditolak demi keamanan.")
    _rok, _rmsg, root_dev = _root_usb_status()
    print(f"Mount root saat ini : {root_dev}")
    if not _rok:
        print(f"[ERROR] {_rmsg}")
        return 1
    _mounts = _parse_mountinfo()
    _roots = [x for x in (_mounts or []) if x["mountpoint"] == "/" and x["fstype"] != "rootfs"]
    if not _roots:
        print("[ERROR] Mountinfo root tidak terverifikasi.")
        return 1
    _rm = _roots[-1]
    if _rm["fstype"] not in ("ext2", "ext3", "ext4"):
        print(f"[ERROR] Expand hanya ext2/3/4, root fstype {_rm['fstype']} ditolak.")
        return 1
    m = re.fullmatch(r"(/dev/sd[a-z]+)(\d+)", root_dev or "")
    if not m:
        print("[PERINGATAN] Root bukan partisi USB /dev/sdXN. Batalkan demi keamanan eMMC.")
        return 1
    disk, part_no = m.group(1), m.group(2)
    print(f"Rencana: besarkan partisi {part_no} di {disk} sampai penuh, lalu resize2fs {root_dev}.")
    if "--yes" not in args:
        print("[Dry-Run] Tambahkan --yes untuk mengeksekusi.")
        return DRY_RUN_EXIT
    before = shutil.disk_usage("/").total
    if not shutil.which("growpart", path=_TRUSTED_PATH):
        print("[*] growpart belum ada, install cloud-guest-utils dulu.")
        if not apt_install("cloud-guest-utils") or not shutil.which("growpart", path=_TRUSTED_PATH):
            print("[ERROR] cloud-guest-utils/growpart gagal dipasang, berhenti.")
            return 1

    def _part_sectors():
        try:
            with open(f"/sys/class/block/{os.path.basename(root_dev)}/size", encoding="utf-8") as fh:
                return int(fh.read().strip())
        except (OSError, ValueError):
            return -1

    _sectors_before = _part_sectors()
    if _sectors_before <= 0:
        print("[ERROR] Ukuran sektor awal partisi root tidak terbaca.")
        return 1
    out = run_cmd(["growpart", disk, part_no], check=False, capture=True)
    _lines = [ln.strip() for ln in out.splitlines() if ln.strip() and not ln.startswith("[rc=")]
    _changed = any(ln.startswith("CHANGED") for ln in _lines) and "[rc=" not in out
    _nochange = any(ln.startswith("NOCHANGE") for ln in _lines) and "[rc=1]" in out
    if not (_changed or _nochange):
        print(f"[ERROR] growpart gagal/tak terverifikasi: {out[:200]}")
        return 1
    if _changed and _part_sectors() <= _sectors_before:
        must(["partprobe", disk])
        if _part_sectors() <= _sectors_before:
            print("[ERROR] Ukuran partisi di sysfs tidak bertambah sesudah growpart/partprobe.")
            return 1
    if run_cmd(["resize2fs", root_dev], check=False) != 0:
        print("[ERROR] resize2fs gagal.")
        return 1
    after = shutil.disk_usage("/").total
    if after < before or (_changed and after <= before):
        print("[ERROR] Ukuran rootfs tidak bertambah/menyusut sesudah resize; tidak diklaim sukses.")
        return 1
    post_blk = _emmc_mount_or_swap()
    if post_blk:
        print(f"[ERROR] Sesudah resize eMMC tidak bersih: {post_blk}")
        return 1
    print(f"[OK] Rootfs: {before // 2**30}GB -> {after // 2**30}GB")
    return 0


def cmd_fail2ban(args):
    if not _guard_mutation(args):
        return 1
    if "--yes" not in args:
        print("[Dry-Run] Akan menginstal dan mengaktifkan fail2ban.")
        return DRY_RUN_EXIT
    print("[*] Menginstal fail2ban...")
    if not (apt_install("fail2ban")
            and must(["systemctl", "enable", "--now", "fail2ban"])
            and _service_active_and_enabled("fail2ban")):
        print("[ERROR] Fail2ban gagal dipasang/diverifikasi aktif+enabled.")
        return 1
    print("[OK] Fail2ban aktif dan enabled.")
    return 0


def cmd_unattended_upgrades(args):
    if not _guard_mutation(args):
        return 1
    if "--yes" not in args:
        print("[Dry-Run] Akan menginstal unattended-upgrades + blacklist kernel/boot + tanpa auto-reboot.")
        return DRY_RUN_EXIT
    if not _ensure_kernel_hold():
        print("[ERROR] Hold kernel/boot gagal diverifikasi; unattended-upgrades dibatalkan.")
        return 1
    blacklist = "/etc/apt/apt.conf.d/99-swadaya-unattended-blacklist"

    def _glob_regex(pat):
        out = ["^"]
        for ch in pat:
            if ch == "*":
                out.append(".*")
            elif ch == "?":
                out.append(".")
            elif ch in ".+^$()[]{}|\\":
                out.append(f"[{ch}]")
            else:
                out.append(ch)
        out.append("$")
        return "".join(out)

    _blacklist_res = [_glob_regex(pat) for pat in _KERNEL_HOLD_PATTERNS]
    content = (
        'APT::Periodic::Enable "1";\n'
        'APT::Periodic::Update-Package-Lists "1";\n'
        'APT::Periodic::Unattended-Upgrade "1";\n'
        "Unattended-Upgrade::Package-Blacklist {\n"
        + "".join(f'  "{rx}";\n' for rx in _blacklist_res)
        + "};\n"
        'Unattended-Upgrade::Automatic-Reboot "false";\n'
        'Unattended-Upgrade::Remove-Unused-Kernel-Packages "false";\n'
        'Unattended-Upgrade::Remove-Unused-Dependencies "false";\n'
    )

    def _dump_verified():
        dump = run_cmd(["apt-config", "dump"], check=False, capture=True)
        if dump.startswith(("[rc=", "ERROR:")) or "[TRUNCATED]" in dump:
            return False
        dlines = {ln.strip() for ln in dump.splitlines()}
        required_lines = {
            'APT::Periodic::Enable "1";',
            'APT::Periodic::Update-Package-Lists "1";',
            'APT::Periodic::Unattended-Upgrade "1";',
            'Unattended-Upgrade::Automatic-Reboot "false";',
            'Unattended-Upgrade::Remove-Unused-Kernel-Packages "false";',
            'Unattended-Upgrade::Remove-Unused-Dependencies "false";',
        }
        return required_lines.issubset(dlines) and all(rx in dump for rx in _blacklist_res)

    try:
        _safe_mkdirs(os.path.dirname(blacklist))
        _safe_write_text(blacklist, content)
        if not _dump_verified():
            print("[ERROR] Blacklist/APT::Periodic tidak terbaca efektif pada apt-config dump; aktivasi dibatalkan.")
            return 1
    except OSError as e:
        print(f"[ERROR] Blacklist unattended-upgrades gagal ditulis ({e}); aktivasi dibatalkan.")
        return 1
    print("[*] Menginstal unattended-upgrades...")
    if not apt_install("unattended-upgrades"):
        print("[ERROR] Unattended-upgrades gagal dipasang (blacklist tetap terpasang).")
        return 1
    ks0, bs0 = _mutation_snapshots()
    if ks0 is None or bs0 is None:
        print("[ERROR] Snapshot kernel/boot tidak terverifikasi.")
        return 1
    if not must(["dpkg-reconfigure", "-f", "noninteractive", "unattended-upgrades"]):
        print("[ERROR] Unattended-upgrades gagal dikonfigurasi.")
        return 1
    for _tmr in ("apt-daily.timer", "apt-daily-upgrade.timer"):
        if not (must(["systemctl", "enable", "--now", _tmr])
                and _service_active_and_enabled(_tmr)):
            print(f"[ERROR] Timer {_tmr} tidak terverifikasi aktif+enabled; tidak diklaim aktif.")
            return 1
    ks1, bs1 = _mutation_snapshots()
    if ks1 != ks0 or bs1 != bs0 or not _ensure_kernel_hold() or not _dump_verified():
        print("[ERROR] Blacklist/APT::Periodic/kernel-hold berubah sesudah konfigurasi; tidak diklaim aktif.")
        return 1
    print("[OK] Unattended-upgrades aktif (APT::Periodic + timer terverifikasi), kernel/boot ter-blacklist, auto-reboot mati.")
    return 0


def cmd_health(_args):
    print("=== ZT-B866V2FA Health Check ===")
    errors = 0
    print("\n[1] Suhu CPU:")
    try:
        with open("/sys/class/thermal/thermal_zone0/temp", encoding="utf-8") as fh:
            temp = float(fh.read().strip()) / 1000.0
        print(f"Suhu: {temp}°C")
        if temp >= 85:
            errors += 1
            print("[ERROR] Suhu CPU >=85C.")
    except (OSError, ValueError):
        errors += 1
        print("[ERROR] Sensor suhu tidak tersedia/tidak terbaca.")
    print("\n[2] Penggunaan Disk:")
    out = run_cmd(["df", "-h", "/"], check=False, capture=True)
    print(out)
    if out.startswith(("[rc=", "ERROR:")):
        errors += 1
    print("\n[3] Service Gagal (Failed Units):")
    out = run_cmd(["systemctl", "--failed", "--no-legend"], check=False, capture=True)
    print(out)
    if out.startswith(("[rc=", "ERROR:")) or out.strip():
        errors += 1
    print("\n[4] Ringkasan Dmesg Error:")
    dmesg_out = run_cmd(["dmesg", "--level=err,crit,alert,emerg"], check=False, capture=True)
    if (dmesg_out.startswith(("[rc=", "ERROR:"))
            or "Operation not permitted" in dmesg_out
            or "Permission denied" in dmesg_out):
        errors += 1
        print("[ERROR] dmesg tidak terverifikasi (butuh root).")
    else:
        lines = [ln for ln in dmesg_out.splitlines() if ln.strip()]
        if lines:
            errors += 1
            for ln in lines[-10:]:
                print(f"  {ln}")
        else:
            print("Tidak ada error kritis di dmesg.")
    return 1 if errors else 0


def cmd_speedtest_lan(args):
    if not _guard_mutation(args):
        return 1
    print("=== Info iperf3 (LAN Test) ===")
    if not shutil.which("iperf3", path=_TRUSTED_PATH):
        print("iperf3 belum terpasang.")
        if "--yes" in args:
            print("Menginstal iperf3...")
            if not apt_install("iperf3") or not shutil.which("iperf3", path=_TRUSTED_PATH):
                print("[ERROR] Install iperf3 gagal.")
                return 1
        else:
            print("Jalankan dengan --yes untuk menginstal iperf3.")
            return DRY_RUN_EXIT
    print("Untuk test kecepatan LAN 100Mbps:")
    print("  Server (di perangkat lain): iperf3 -s")
    print("  Client (di B866V2FA)         : iperf3 -c <IP_SERVER>")
    return 0


def cmd_install_extra(args):
    if not _guard_mutation(args):
        return 1
    if not args:
        print("Pilih app: portainer, uptime-kuma, filebrowser, qbittorrent, yt-dlp, nginx, mariadb, nodejs")
        return 1

    app = args[0]
    has_yes = "--yes" in args

    if app == "nodejs":
        print("[PERINGATAN] RAM 2GB. NodeJS/NPM bisa boros memori saat build.")

    if app in ["portainer", "uptime-kuma", "filebrowser", "qbittorrent"]:
        if not shutil.which("docker", path=_TRUSTED_PATH):
            print("Error: Docker tidak ditemukan. Instal Docker terlebih dahulu.")
            return 1
        if not has_yes:
            print(f"[Dry-Run] Akan menjalankan container Docker untuk {app}")
            return DRY_RUN_EXIT

        app_dirs = {
            "portainer": (),
            "uptime-kuma": (),
            "filebrowser": ("/srv/files", "/srv/filebrowser/database", "/srv/filebrowser/config"),
            "qbittorrent": ("/srv/qbittorrent", "/srv/downloads"),
        }[app]
        cmds = {
            "portainer": [
                ["docker", "volume", "create", "portainer_data"],
                ["docker", "run", "-d", "-p", "127.0.0.1:9443:9443", "--name", "portainer",
                 "--restart=always", "-v", "/var/run/docker.sock:/var/run/docker.sock",
                 "-v", "portainer_data:/data", "portainer/portainer-ce:latest"],
            ],
            "uptime-kuma": [
                ["docker", "volume", "create", "uptime-kuma"],
                ["docker", "run", "-d", "-p", "127.0.0.1:3001:3001", "--name", "uptime-kuma",
                 "--restart=always", "-v", "uptime-kuma:/app/data", "louislam/uptime-kuma:1"],
            ],
            "filebrowser": [
                ["docker", "run", "-d", "-p", "127.0.0.1:8081:80", "--name", "filebrowser",
                 "--restart=always", "-v", "/srv/files:/srv",
                 "-v", "/srv/filebrowser/database:/database",
                 "-v", "/srv/filebrowser/config:/config", "filebrowser/filebrowser:s6"],
            ],
            "qbittorrent": [
                ["docker", "run", "-d", "-p", "127.0.0.1:8080:8080", "-p", "6881:6881",
                 "-p", "6881:6881/udp", "--name", "qbittorrent", "--restart=always",
                 "--memory=512m", "-e", "PUID=1000", "-e", "PGID=1000",
                 "-e", "TZ=Asia/Jakarta", "-v", "/srv/qbittorrent:/config",
                 "-v", "/srv/downloads:/downloads", "linuxserver/qbittorrent:latest"],
            ],
        }[app]
        devices = _emmc_devices()
        if not devices:
            print("[ERROR] eMMC internal tidak terdeteksi; instalasi container dibatalkan.")
            return 1
        for d in app_dirs:
            try:
                _safe_mkdirs(d, mode=0o755)
            except OSError as e:
                print(f"[ERROR] Direktori bind {d} tidak aman/symlink: {e}")
                return 1
            if _path_underlying_emmc(d, devices) is not None:
                print(f"[ERROR] Direktori bind {d} menyentuh eMMC/tak terverifikasi; ditolak.")
                return 1
        pre_existed = (
            run_cmd(["docker", "container", "inspect", app],
                    check=False, timeout=15) == 0
        )
        if pre_existed:
            print(f"[ERROR] Container Docker '{app}' sudah ada; hapus dulu bila ingin memasang ulang.")
            return 1
        created_container = False
        for cmd in cmds:
            is_docker_run = (len(cmd) >= 2 and cmd[0] == "docker" and cmd[1] == "run")
            if is_docker_run:
                created_container = True
            if not must(cmd, timeout=300):
                if created_container:
                    run_cmd(["docker", "rm", "-f", app], check=False, timeout=60)
                print(f"[ERROR] {app} gagal jalan (port bentrok/image gagal?). Container parsial dibersihkan, tidak diklaim sukses.")
                return 1
        time.sleep(3)
        stable_hits = 0
        for _ in range(15):
            st_out = run_cmd(
                ["docker", "inspect", "-f", "{{.State.Status}} {{.State.RestartCount}}", app],
                check=False, capture=True, timeout=15,
            ).strip()
            if st_out == "running 0":
                stable_hits += 1
                if stable_hits >= 3:
                    break
            else:
                stable_hits = 0
            time.sleep(2)
        if stable_hits < 3:
            if created_container:
                run_cmd(["docker", "rm", "-f", app], check=False, timeout=60)
            print(f"[ERROR] Container {app} tidak terverifikasi stabil running tanpa crash-loop (container dibersihkan); tidak diklaim sukses.")
            return 1
        if _emmc_mount_or_swap():
            if created_container:
                run_cmd(["docker", "rm", "-f", app], check=False, timeout=60)
            print("[ERROR] Sesudah container jalan, status mount eMMC berubah/tidak bersih; container dihentikan.")
            return 1
        ports = {"portainer": "9443", "uptime-kuma": "3001", "filebrowser": "8081", "qbittorrent": "8080"}
        pnum = ports[app]
        scheme = "https" if app == "portainer" else "http"
        print(f"[OK] {app} jalan bind LOKAL 127.0.0.1:{pnum}.")
        print(f"     Akses via SSH tunnel: ssh -L {pnum}:127.0.0.1:{pnum} root@<IP-STB> ({scheme}://127.0.0.1:{pnum})")

    elif app in ["nginx", "mariadb", "nodejs", "yt-dlp"]:
        if not has_yes:
            print(f"[Dry-Run] Akan menginstal {app} via apt.")
            return DRY_RUN_EXIT

        ok = False
        if app == "nginx":
            ok = (apt_install("nginx")
                  and must(["systemctl", "enable", "--now", "nginx"])
                  and _service_active_and_enabled("nginx"))
        elif app == "mariadb":
            ok = (apt_install("mariadb-server")
                  and must(["systemctl", "enable", "--now", "mariadb"])
                  and _service_active_and_enabled("mariadb"))
        elif app == "nodejs":
            ok = (apt_install("nodejs", "npm")
                  and must(["node", "--version"], timeout=15)
                  and must(["npm", "--version"], timeout=15))
        elif app == "yt-dlp":
            ok = apt_install("yt-dlp") and must(["yt-dlp", "--version"], timeout=15)
        if not ok:
            print(f"[ERROR] {app} gagal dipasang/diverifikasi.")
            return 1
        print(f"[OK] {app} terpasang dan terverifikasi.")
    else:
        print(f"App tidak dikenal: {app}")
        return 1
    return 0


def cmd_schedule_reboot(args):
    if not _guard_mutation(args):
        return 1
    if "--yes" not in args:
        print("[Dry-Run] Akan membuat systemd timer reboot mingguan (Minggu 03:00, Persistent=false).")
        return DRY_RUN_EXIT

    service_content = (
        "[Unit]\nDescription=Weekly Reboot Timer\n"
        "ConditionPathExists=!/var/lib/swadaya-network-rollback/state.json\n"
        "[Service]\nType=oneshot\nExecStart=/sbin/reboot\n"
    )
    timer_content = (
        "[Unit]\nDescription=Timer for Weekly Reboot\n"
        "[Timer]\nOnCalendar=Sun *-*-* 03:00:00\nPersistent=false\n"
        "[Install]\nWantedBy=timers.target\n"
    )
    try:
        _safe_mkdirs("/etc/systemd/system")
        _safe_write_text("/etc/systemd/system/weekly-reboot.service", service_content)
        _safe_write_text("/etc/systemd/system/weekly-reboot.timer", timer_content)
    except OSError as e:
        print(f"[ERROR] Timer reboot gagal ditulis aman: {e}")
        return 1

    if not (must(["systemctl", "daemon-reload"])
            and must(["systemctl", "enable", "--now", "weekly-reboot.timer"])
            and _service_active_and_enabled("weekly-reboot.timer")):
        print("[ERROR] Timer reboot mingguan gagal diaktifkan/diverifikasi.")
        return 1
    print("[OK] Jadwal reboot mingguan aktif.")
    return 0


def cmd_flash_protect(args):
    """Setara armbian-ramlog: log volatile + batas log Docker + sysctl ZRAM."""
    if not _guard_mutation(args):
        return 1
    if "--yes" not in args:
        print("[Dry-Run] journald volatile 32M, log Docker max 10m x2, sysctl tuning ZRAM.")
        return DRY_RUN_EXIT
    try:
        _safe_mkdirs("/etc/systemd/journald.conf.d")
        _safe_mkdirs("/etc/sysctl.d")
        _safe_write_text("/etc/systemd/journald.conf.d/99-swadaya.conf",
                         "[Journal]\nStorage=volatile\nRuntimeMaxUse=32M\n")
        _safe_write_text("/etc/sysctl.d/99-swadaya-zram.conf",
                         "vm.swappiness=100\nvm.page-cluster=0\nvm.vfs_cache_pressure=50\n")
    except OSError as e:
        print(f"[ERROR] Flash-protect gagal ditulis aman: {e}")
        return 1
    if not must(["sysctl", "--system"]):
        print("[ERROR] sysctl tuning gagal diterapkan.")
        return 1
    daemon = "/etc/docker/daemon.json"
    docker_log_status = "Docker belum terpasang (/etc/docker absen)"
    if os.path.lexists("/etc/docker"):
        if os.path.islink("/etc/docker") or not os.path.isdir("/etc/docker"):
            print("[ERROR] /etc/docker berupa symlink/bukan direktori; flash-protect GAGAL.")
            return 1
        cfg = {}
        old_raw = None
        if os.path.lexists(daemon):
            try:
                old_raw = _read_regular_text(daemon)
                cfg = json.loads(old_raw)
                if not isinstance(cfg, dict):
                    raise ValueError("daemon.json bukan objek JSON")
            except Exception:
                print("[ERROR] daemon.json symlink/rusak, tidak ditimpa. Flash-protect GAGAL.")
                return 1
        cfg.setdefault("log-driver", "json-file")
        if cfg.get("log-driver") == "json-file":
            opts = cfg.get("log-opts")
            if not isinstance(opts, dict):
                opts = {}
            opts.update({"max-size": "10m", "max-file": "2"})
            cfg["log-opts"] = opts
            docker_log_status = "batas log Docker json-file 10m x2 aktif (berlaku sesudah docker restart)"
        else:
            docker_log_status = f"log-driver kustom Docker ({cfg.get('log-driver')}) dipertahankan"
        try:
            rendered = json.dumps(cfg, indent=2) + "\n"
            json.loads(rendered)
            if old_raw is not None:
                _safe_write_text(daemon + f".bak-{int(time.time())}", old_raw, mode=0o600)
            _safe_write_text(daemon, rendered)
            _cfg2 = json.loads(_read_regular_text(daemon))
            if (cfg.get("log-driver") == "json-file"
                    and ((_cfg2.get("log-opts") or {}).get("max-size") != "10m"
                         or (_cfg2.get("log-opts") or {}).get("max-file") != "2")):
                print("[ERROR] Batas log Docker tidak terverifikasi; flash-protect GAGAL.")
                return 1
            print(f"[INFO] daemon.json ditulis atomik ({docker_log_status}).")
        except (OSError, ValueError) as e:
            print(f"[ERROR] daemon.json gagal ditulis/diverifikasi atomik: {e}")
            return 1
    for _k, _v in (("vm.swappiness", "100"), ("vm.page-cluster", "0"), ("vm.vfs_cache_pressure", "50")):
        if run_cmd(["sysctl", "-n", _k], check=False, capture=True).strip() != _v:
            print(f"[ERROR] sysctl {_k} tidak terverifikasi = {_v}.")
            return 1
    if not (must(["systemctl", "restart", "systemd-journald"])
            and run_cmd(["systemctl", "is-active", "systemd-journald"],
                        check=False, capture=True).strip() == "active"):
        print("[ERROR] journald gagal restart/verifikasi aktif.")
        return 1
    print(f"[OK] Flash-protect aktif (RAM-log journald + sysctl; {docker_log_status}).")
    return 0


_PROTECT_HELPER_PY = '#!/usr/bin/env python3\n# Helper protect-emmc persisten: setro hanya bila eMMC terbukti tidak\n# ter-mount/swap/holder/loop/dm/btrfs/superblock di namespace mana pun.\n# Tak terverifikasi = exit non-zero (fail-closed).\nimport fcntl\nimport glob\nimport ipaddress\nimport os\nimport platform\nimport re\nimport signal\nimport stat\nimport struct\nimport subprocess\nimport sys\nimport time\n\nPSEUDO = (\n    "proc", "sysfs", "tmpfs", "devtmpfs", "devpts", "cgroup", "cgroup2",\n    "mqueue", "hugetlbfs", "debugfs", "tracefs", "securityfs", "pstore", "bpf",\n    "configfs", "fusectl", "ramfs", "autofs", "binfmt_misc", "efivarfs",\n    "selinuxfs", "nsfs", "rpc_pipefs", "rootfs",\n)\nLOOP_GET_STATUS64 = 0x4C05\n\n\ndef read_fd_all(fd, max_bytes):\n    chunks = []\n    total = 0\n    while True:\n        ch = os.read(fd, 65536)\n        if not ch:\n            break\n        total += len(ch)\n        if total > max_bytes:\n            raise OSError("isi melebihi batas")\n        chunks.append(ch)\n    return b"".join(chunks)\n\n\ndef decode_kdev(dev):\n    minor = (dev & 0xFF) | ((dev >> 12) & ~0xFF)\n    major = (dev >> 8) & 0xFFF\n    return f"{major}:{minor}"\n\n\ndef emmc_nodes():\n    out = []\n    seen = set()\n    for sys_p in sorted(glob.glob("/sys/class/block/mmcblk*")):\n        k = os.path.basename(sys_p)\n        if k.endswith("rpmb"):\n            continue\n        base = re.sub(r"(boot\\d+|p\\d+)$", "", k)\n        try:\n            dtype = open(f"/sys/class/block/{base}/device/type", encoding="utf-8").read().strip().upper()\n        except OSError:\n            dtype = ""\n        has_boot = (os.path.exists(f"/sys/class/block/{base}boot0")\n                    or os.path.exists(f"/sys/class/block/{base}/{base}boot0"))\n        if dtype == "SD" and not has_boot:\n            continue\n        try:\n            dev = open(sys_p + "/dev", encoding="utf-8").read().strip()\n        except OSError:\n            return None\n        if not re.fullmatch(r"\\d+:\\d+", dev) or dev in seen:\n            return None\n        seen.add(dev)\n        out.append((k, dev))\n    return out\n\n\ndef block_name(devnum):\n    if not re.fullmatch(r"\\d+:\\d+", devnum or ""):\n        return ""\n    hits = []\n    for sys_p in glob.glob("/sys/class/block/*"):\n        try:\n            if open(sys_p + "/dev", encoding="utf-8").read().strip() == devnum:\n                hits.append(os.path.basename(sys_p))\n        except OSError:\n            continue\n    return hits[0] if len(hits) == 1 else ""\n\n\ndef is_loopback_net(source):\n    s = (source or "").strip()\n    if not s:\n        return True\n    if s.startswith("//"):\n        host = s[2:].split("/", 1)[0]\n    elif s.startswith("[") and "]:" in s:\n        host = s[1:s.index("]:")]\n    elif ":" in s:\n        host = s.split(":", 1)[0]\n    else:\n        return True\n    if host.startswith("[") and host.endswith("]"):\n        host = host[1:-1]\n    elif ":" in host and host.count(":") == 1:\n        host = host.split(":", 1)[0]\n    hlow = host.strip().lower().rstrip(".")\n    if not hlow or hlow == "localhost" or hlow.endswith(".localhost") or hlow.startswith("localhost."):\n        return True\n    try:\n        lhn = platform.node().strip().lower().rstrip(".")\n        if lhn and hlow == lhn:\n            return True\n    except Exception:\n        pass\n    try:\n        ip_obj = ipaddress.ip_address(hlow)\n        if ip_obj.is_loopback or ip_obj.is_unspecified:\n            return True\n        if getattr(ip_obj, "ipv4_mapped", None) and (\n                ip_obj.ipv4_mapped.is_loopback or ip_obj.ipv4_mapped.is_unspecified):\n            return True\n    except ValueError:\n        pass\n    return False\n\n\ndef unesc_oct(s):\n    return re.sub(r"\\\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), s)\n\n\ndef parse_mi(mi_path):\n    try:\n        fd = os.open(mi_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)\n        try:\n            if not stat.S_ISREG(os.fstat(fd).st_mode):\n                return None\n            raw = read_fd_all(fd, 4 * 1024 * 1024).decode("utf-8")\n        finally:\n            os.close(fd)\n    except (OSError, UnicodeDecodeError):\n        return None\n    lines = [ln for ln in raw.splitlines() if ln.strip()]\n    if not lines:\n        return None\n    mparts = mi_path.split("/")\n    pid = mparts[2] if (mi_path.startswith("/proc/") and len(mparts) > 3 and mparts[2].isdigit()) else ""\n    out = []\n    for line in lines:\n        left, sep, right = line.partition(" - ")\n        f = left.split()\n        r = right.split()\n        if not sep or len(f) < 6 or len(r) != 3:\n            return None\n        if not f[0].isdigit() or not f[1].isdigit() or not re.fullmatch(r"\\d+:\\d+", f[2]):\n            return None\n        mp = unesc_oct(f[4])\n        src = unesc_oct(r[1])\n        if not mp.startswith("/") or not src:\n            return None\n        out.append({\n            "devnum": f[2], "root": unesc_oct(f[3]), "mp": mp, "fstype": r[0],\n            "source": src, "super": r[2], "mi": mi_path, "pid": pid,\n        })\n    return out\n\n\ndef eval_layer_path(raw_path, devnums, names, pid="", depth=0):\n    if depth > 8 or not raw_path or not raw_path.startswith("/") or raw_path.endswith(" (deleted)"):\n        return True\n    if pid and pid != str(os.getpid()):\n        ns_stat = f"/proc/{pid}/root" + raw_path\n        if os.path.lexists(ns_stat):\n            return path_busy(raw_path, devnums, names, mi_path=f"/proc/{pid}/mountinfo",\n                             stat_path=ns_stat, pid=pid, depth=depth + 1)\n    if os.path.lexists(raw_path):\n        return path_busy(raw_path, devnums, names, mi_path="/proc/self/mountinfo",\n                         stat_path=raw_path, pid="", depth=depth + 1)\n    return True\n\n\ndef loop_ioctl_busy(kname, backing_path, devnums, names, seen, pid, depth):\n    dev_p = f"/dev/{kname}"\n    lfd = None\n    try:\n        lfd = os.open(dev_p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)\n        if not stat.S_ISBLK(os.fstat(lfd).st_mode):\n            return True\n        buf = bytearray(232)\n        fcntl.ioctl(lfd, LOOP_GET_STATUS64, buf, True)\n        lo_dev, lo_ino, lo_rdev = struct.unpack_from("<QQQ", buf, 0)\n    except PermissionError:\n        return None\n    except OSError:\n        return True\n    finally:\n        if lfd is not None:\n            os.close(lfd)\n    if lo_rdev:\n        if underlying(decode_kdev(lo_rdev), devnums, names, set(seen), pid=pid, depth=depth + 1):\n            return True\n    if lo_dev:\n        lo_dev_str = decode_kdev(lo_dev)\n        if lo_dev_str in devnums:\n            return True\n        if block_name(lo_dev_str):\n            if underlying(lo_dev_str, devnums, names, set(seen), pid=pid, depth=depth + 1):\n                return True\n    # Pastikan backing_file masih sesuai dengan (lo_dev, lo_ino) agar loop dari\n    # namespace yang sudah keluar tidak keliru cocok dengan file lain di host!\n    matched_stat = False\n    cands = []\n    if pid and pid != str(os.getpid()):\n        cands.append((f"/proc/{pid}/root" + backing_path, f"/proc/{pid}/mountinfo", pid))\n    cands.append((backing_path, "/proc/self/mountinfo", ""))\n    for st_p, mi_p, c_pid in cands:\n        try:\n            bst = os.stat(st_p)\n        except OSError:\n            continue\n        if stat.S_ISBLK(bst.st_mode) and bst.st_rdev == lo_rdev and lo_rdev != 0:\n            matched_stat = True\n            break\n        if bst.st_dev == lo_dev and bst.st_ino == lo_ino:\n            matched_stat = True\n            if path_busy(backing_path, devnums, names, mi_path=mi_p, stat_path=st_p, pid=c_pid, depth=depth + 1):\n                return True\n            break\n    if not matched_stat:\n        return True\n    return False\n\n\ndef underlying(devnum, devnums, names, seen=None, pid="", depth=0):\n    if depth > 8 or not re.fullmatch(r"\\d+:\\d+", devnum or ""):\n        return True\n    if devnum in devnums:\n        return True\n    if seen is None:\n        seen = set()\n    if devnum in seen:\n        return True\n    seen.add(devnum)\n    k = block_name(devnum)\n    if not k:\n        return True\n    if re.fullmatch(r"mmcblk\\d+rpmb", k):\n        return True\n    sys_p = f"/sys/class/block/{k}"\n    backing = sys_p + "/loop/backing_file"\n    if os.path.exists(backing) or k.startswith("loop"):\n        try:\n            bp = open(backing, encoding="utf-8").read().strip()\n        except OSError:\n            return True\n        if not bp or not bp.startswith("/") or bp.endswith(" (deleted)"):\n            return True\n        io_res = loop_ioctl_busy(k, bp, devnums, names, seen, pid, depth)\n        if io_res is not None:\n            return io_res\n        return eval_layer_path(bp, devnums, names, pid=pid, depth=depth + 1)\n    slaves = glob.glob(sys_p + "/slaves/*")\n    if k.startswith(("dm-", "md")) and not slaves:\n        return True\n    for slave in slaves:\n        try:\n            sdev = open(slave + "/dev", encoding="utf-8").read().strip()\n        except OSError:\n            return True\n        if underlying(sdev, devnums, names, set(seen), pid=pid, depth=depth + 1):\n            return True\n    if os.path.exists(sys_p + "/partition"):\n        parent = os.path.basename(os.path.dirname(os.path.realpath(sys_p)))\n        if not parent or parent == k:\n            return True\n        try:\n            pdev = open(f"/sys/class/block/{parent}/dev", encoding="utf-8").read().strip()\n        except OSError:\n            return True\n        return underlying(pdev, devnums, names, seen, pid=pid, depth=depth + 1)\n    return False\n\n\ndef overlay_dirs(opts):\n    if not opts:\n        return None\n    parts, cur, i = [], "", 0\n    while i < len(opts):\n        if opts[i] == "\\\\" and i + 1 < len(opts):\n            cur += opts[i:i + 2]\n            i += 2\n            continue\n        if opts[i] == ",":\n            parts.append(cur)\n            cur = ""\n            i += 1\n            continue\n        cur += opts[i]\n        i += 1\n    parts.append(cur)\n\n    def unesc(x):\n        x = unesc_oct(x)\n        return x.replace("\\\\:", ":").replace("\\\\,", ",").replace("\\\\\\\\", "\\\\")\n\n    dirs = []\n    found = set()\n    for part in parts:\n        if "=" in part:\n            key, val = part.split("=", 1)\n            if key in ("upperdir", "workdir", "lowerdir"):\n                if key in found or not val:\n                    return None\n                found.add(key)\n            if key in ("upperdir", "workdir"):\n                dirs.append(unesc(val))\n            elif key == "lowerdir":\n                c2, j, lows = "", 0, []\n                while j < len(val):\n                    if val[j] == "\\\\" and j + 1 < len(val):\n                        c2 += val[j:j + 2]\n                        j += 2\n                        continue\n                    if val[j] == ":":\n                        lows.append(unesc(c2))\n                        c2 = ""\n                        j += 1\n                        continue\n                    c2 += val[j]\n                    j += 1\n                lows.append(unesc(c2))\n                if not lows or any(not d for d in lows):\n                    return None\n                dirs.extend(lows)\n    if ("upperdir" in found) != ("workdir" in found) or not dirs:\n        return None\n    if any(not d.startswith("/") for d in dirs):\n        return None\n    return dirs\n\n\ndef path_busy(path, devnums, names, mi_path="/proc/self/mountinfo", stat_path=None, pid="", depth=0):\n    if depth > 8:\n        return True\n    sp = stat_path or path\n    if not os.path.lexists(sp):\n        return True\n    try:\n        st = os.stat(sp)\n    except OSError:\n        return True\n    if stat.S_ISBLK(st.st_mode):\n        return underlying(f"{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}", devnums, names, pid=pid, depth=depth + 1)\n    st_dev = f"{os.major(st.st_dev)}:{os.minor(st.st_dev)}"\n    if st_dev in devnums:\n        return True\n    if block_name(st_dev):\n        return underlying(st_dev, devnums, names, pid=pid, depth=depth + 1)\n    mounts = parse_mi(mi_path)\n    if not mounts:\n        return True\n    # JANGAN panggil os.path.realpath pada /proc/<pid>/root/... karena readlink\n    # di user-space bocor ke "/" host pada container pivot_root!\n    if sp.startswith("/proc/") and "/root/" in sp:\n        real = os.path.normpath(path)\n    else:\n        real = os.path.realpath(path)\n    by_dev = [m for m in mounts if m["devnum"] == st_dev]\n    matching = [(idx, m) for idx, m in enumerate(mounts)\n                if real == m["mp"] or real.startswith(m["mp"].rstrip("/") + "/")]\n    if by_dev:\n        pref_dev = [m for _i, m in matching if m["devnum"] == st_dev]\n        cands = [pref_dev[-1]] if pref_dev else [by_dev[-1]]\n    elif matching:\n        bi, bm = matching[0]\n        for idx, m in matching[1:]:\n            if len(m["mp"]) >= len(bm["mp"]):\n                bi, bm = idx, m\n        cands = [bm] + [m for idx, m in matching if idx > bi and m is not bm]\n    else:\n        return True\n    return any(mount_busy(c, devnums, names, depth=depth + 1) for c in cands)\n\n\ndef mount_busy(m, devnums, names, depth=0):\n    if depth > 8:\n        return True\n    fstype, source, super_opts, pid = m["fstype"], m["source"], m["super"], m["pid"]\n    if fstype == "devtmpfs" and m.get("root", "/") not in ("", "/"):\n        rbase = os.path.basename(m["root"].rstrip("/"))\n        if rbase in names or "mmcblk" in m["root"].lower():\n            return True\n        dev_cand = "/dev/" + m["root"].lstrip("/")\n        if not os.path.lexists(dev_cand):\n            return True\n        try:\n            dst = os.stat(dev_cand)\n        except OSError:\n            return True\n        if stat.S_ISBLK(dst.st_mode):\n            return underlying(f"{os.major(dst.st_rdev)}:{os.minor(dst.st_rdev)}", devnums, names, pid=pid, depth=depth + 1)\n        return False\n    if fstype in PSEUDO:\n        return False\n    if fstype in ("nfs", "nfs4", "cifs", "smb3"):\n        return is_loopback_net(source)\n    is_fuse_ovl = (fstype.startswith("fuse") and fstype != "fuseblk"\n                   and ("upperdir=" in super_opts or "lowerdir=" in super_opts))\n    if fstype == "overlay" or is_fuse_ovl:\n        dirs = overlay_dirs(super_opts)\n        if not dirs:\n            return True\n        return any(eval_layer_path(d, devnums, names, pid=pid, depth=depth + 1) for d in dirs)\n    if fstype.startswith("fuse") and fstype != "fuseblk" and not source.startswith("/dev/"):\n        return True\n    if fstype == "btrfs":\n        matched = []\n        for fsdir in glob.glob("/sys/fs/btrfs/*"):\n            devs = []\n            for mp in glob.glob(os.path.join(fsdir, "devices", "*", "dev")):\n                try:\n                    devs.append(open(mp, encoding="utf-8").read().strip())\n                except OSError:\n                    return True\n            if m["devnum"] in devs:\n                matched.append(devs)\n        src_rdev = ""\n        if source.startswith("/dev/"):\n            cand = f"/proc/{pid}/root" + source if (pid and pid != str(os.getpid())) else source\n            if os.path.lexists(cand):\n                try:\n                    st = os.stat(cand)\n                except OSError:\n                    return True\n                if not stat.S_ISBLK(st.st_mode):\n                    return True\n                src_rdev = f"{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}"\n        if len(matched) != 1:\n            if not src_rdev:\n                return True\n            matched = []\n            for fsdir in glob.glob("/sys/fs/btrfs/*"):\n                devs = []\n                for mp in glob.glob(os.path.join(fsdir, "devices", "*", "dev")):\n                    try:\n                        devs.append(open(mp, encoding="utf-8").read().strip())\n                    except OSError:\n                        return True\n                if src_rdev in devs:\n                    matched.append(devs)\n            if len(matched) != 1:\n                return True\n        elif source.startswith("/dev/") and (not src_rdev or src_rdev not in matched[0]):\n            if not (pid and pid != str(os.getpid()) and not src_rdev):\n                return True\n        return any(underlying(d, devnums, names, pid=pid, depth=depth + 1) for d in matched[0])\n    if os.path.basename(source) in names:\n        return True\n    dev_busy = underlying(m["devnum"], devnums, names, pid=pid, depth=depth + 1)\n    if dev_busy and m["devnum"].split(":", 1)[0] != "0":\n        return True\n    if source.startswith("/dev/"):\n        cand = f"/proc/{pid}/root" + source if (pid and pid != str(os.getpid())) else source\n        if os.path.lexists(cand):\n            try:\n                st = os.stat(cand)\n            except OSError:\n                return True\n            if not stat.S_ISBLK(st.st_mode):\n                return True\n            return underlying(f"{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}", devnums, names, pid=pid, depth=depth + 1)\n        if pid and pid != str(os.getpid()) and not dev_busy:\n            return False\n        return True\n    if not dev_busy and fstype in (\n            "ext2", "ext3", "ext4", "xfs", "f2fs", "vfat", "exfat",\n            "ntfs", "ntfs3", "iso9660", "udf", "squashfs", "erofs"):\n        return False\n    return True\n\n\ndef busy(devnums, names):\n    for k in list(names) + [os.path.basename(p) for p in glob.glob("/sys/class/block/mmcblk*rpmb")]:\n        if glob.glob(f"/sys/class/block/{k}/holders/*"):\n            return True\n    for k in names:\n        if [p for p in glob.glob(f"/sys/fs/*/{k}") if "/sys/fs/cgroup/" not in p]:\n            return True\n    for lbf in glob.glob("/sys/class/block/loop*/loop/backing_file"):\n        lk = os.path.basename(os.path.dirname(os.path.dirname(lbf)))\n        try:\n            ldev = open(f"/sys/class/block/{lk}/dev", encoding="utf-8").read().strip()\n        except OSError:\n            return True\n        if underlying(ldev, devnums, names):\n            return True\n    for vp in glob.glob("/sys/class/block/dm-*") + glob.glob("/sys/class/block/md*"):\n        vk = os.path.basename(vp)\n        if vk.startswith("md") and not glob.glob(vp + "/slaves/*"):\n            try:\n                if int(open(vp + "/size", encoding="utf-8").read().strip() or "0") == 0:\n                    continue\n            except (OSError, ValueError):\n                return True\n        try:\n            vdev = open(vp + "/dev", encoding="utf-8").read().strip()\n        except OSError:\n            return True\n        if underlying(vdev, devnums, names):\n            return True\n    for bp in glob.glob("/sys/fs/btrfs/*/devices/*/dev"):\n        try:\n            bdev = open(bp, encoding="utf-8").read().strip()\n        except OSError:\n            return True\n        if underlying(bdev, devnums, names):\n            return True\n    seen_ns = set()\n    mi_list = ["/proc/self/mountinfo"] + sorted(glob.glob("/proc/[0-9]*/mountinfo"))\n    for mi in mi_list:\n        pid = mi.split("/")[2]\n        ns_link = "/proc/self/ns/mnt" if pid == "self" else f"/proc/{pid}/ns/mnt"\n        try:\n            ns = os.readlink(ns_link)\n        except OSError:\n            if pid == "self" or os.path.exists(f"/proc/{pid}"):\n                return True\n            continue\n        if ns in seen_ns:\n            continue\n        mounts = parse_mi(mi)\n        if mounts is None:\n            if pid == "self" or os.path.exists(f"/proc/{pid}"):\n                return True\n            continue\n        seen_ns.add(ns)\n        if any(mount_busy(m, devnums, names) for m in mounts):\n            return True\n    if not seen_ns:\n        return True\n    try:\n        sfd = os.open("/proc/swaps", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)\n        try:\n            if not stat.S_ISREG(os.fstat(sfd).st_mode):\n                return True\n            swaps = read_fd_all(sfd, 1048576).decode("utf-8").splitlines()\n        finally:\n            os.close(sfd)\n    except (OSError, UnicodeDecodeError):\n        return True\n    if not swaps or not swaps[0].startswith("Filename"):\n        return True\n    for line in swaps[1:]:\n        if not line.strip():\n            continue\n        f = line.split()\n        if len(f) < 5 or f[1] not in ("file", "partition"):\n            return True\n        name = unesc_oct(f[0])\n        if name.endswith(" (deleted)") or not os.path.lexists(name):\n            return True\n        resolved = os.path.realpath(name)\n        for bname in (os.path.basename(name), os.path.basename(resolved)):\n            if bname in names or re.fullmatch(r"mmcblk\\d+(boot\\d+|rpmb|p\\d+)?", bname):\n                return True\n        try:\n            sst = os.stat(resolved)\n        except OSError:\n            return True\n        if (f[1] == "partition" and not stat.S_ISBLK(sst.st_mode)) or (\n                f[1] == "file" and not stat.S_ISREG(sst.st_mode)):\n            return True\n        if path_busy(name, devnums, names):\n            return True\n    return False\n\n\ndef run_bdev(args):\n    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root", "LANG": "C.UTF-8"}\n    try:\n        p = subprocess.Popen(\n            args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,\n            stderr=subprocess.PIPE, text=True, env=env, start_new_session=True,\n        )\n    except OSError:\n        return 1, ""\n    try:\n        out, _err = p.communicate(timeout=15)\n        return p.returncode, (out or "").strip()\n    except subprocess.TimeoutExpired:\n        for sig in (signal.SIGTERM, signal.SIGKILL):\n            try:\n                os.killpg(p.pid, sig)\n            except (ProcessLookupError, PermissionError, OSError):\n                pass\n            g_end = time.monotonic() + 2.0\n            while time.monotonic() < g_end:\n                try:\n                    p.wait(timeout=0.05)\n                except subprocess.TimeoutExpired:\n                    pass\n                try:\n                    os.killpg(p.pid, 0)\n                except ProcessLookupError:\n                    break\n                except OSError:\n                    pass\n                time.sleep(0.02)\n            try:\n                os.killpg(p.pid, 0)\n            except ProcessLookupError:\n                break\n            except OSError:\n                continue\n        return 124, ""\n\n\ndef main():\n    if os.geteuid() != 0:\n        return 1\n    if len(sys.argv) > 2:\n        return 2\n    all_nodes = emmc_nodes()\n    if not all_nodes:\n        return 1\n    targets = all_nodes\n    if len(sys.argv) == 2 and sys.argv[1] != "--all":\n        if not re.fullmatch(r"mmcblk[0-9]+(boot[0-9]+|p[0-9]+)?", sys.argv[1]):\n            return 2\n        targets = [n for n in all_nodes if n[0] == sys.argv[1]]\n        if not targets:\n            return 1\n    devnums = {d for _, d in all_nodes}\n    names = {k for k, _ in all_nodes}\n    if busy(devnums, names):\n        return 1\n    bdev_bin = "/usr/sbin/blockdev" if os.path.exists("/usr/sbin/blockdev") else "/sbin/blockdev"\n    for k, expected_dev in targets:\n        dev_p = f"/dev/{k}"\n        try:\n            lst = os.lstat(dev_p)\n        except OSError:\n            return 1\n        if stat.S_ISLNK(lst.st_mode) or not stat.S_ISBLK(lst.st_mode):\n            return 1\n        if f"{os.major(lst.st_rdev)}:{os.minor(lst.st_rdev)}" != expected_dev:\n            return 1\n        rc1, _ = run_bdev([bdev_bin, "--setro", dev_p])\n        rc2, out2 = run_bdev([bdev_bin, "--getro", dev_p])\n        if rc1 != 0 or rc2 != 0 or out2 != "1":\n            return 1\n    return 0\n\n\nif __name__ == "__main__":\n    sys.exit(main())\n'


def _verify_all_emmc_ro_and_ignored():
    devices = _emmc_devices()
    if not devices:
        return False, "eMMC internal tidak terdeteksi (peta kosong/fail-closed)", 0
    count = 0
    for devnum, kname in sorted(devices.items(), key=lambda kv: kv[1]):
        dev = f"/dev/{kname}"
        try:
            lst = os.lstat(dev)
        except OSError:
            return False, f"Node eMMC {dev} hilang/tidak terbaca", 0
        if (stat.S_ISLNK(lst.st_mode) or not stat.S_ISBLK(lst.st_mode)
                or f"{os.major(lst.st_rdev)}:{os.minor(lst.st_rdev)}" != devnum):
            return False, f"Node eMMC {dev} symlink/bukan block device asli ({devnum})", 0
        if run_cmd(["blockdev", "--getro", dev], check=False, capture=True).strip() != "1":
            return False, f"eMMC {dev} belum Read-Only (getro != 1)", 0
        uout = run_cmd(["udevadm", "info", "--query=property", f"--name={dev}"],
                       check=False, capture=True)
        if uout.startswith(("[rc=", "ERROR:")) or "UDISKS_IGNORE=1" not in uout.splitlines():
            return False, f"UDISKS_IGNORE=1 belum aktif pada {dev}", 0
        count += 1
    return True, "OK", count


def cmd_protect_emmc(args):
    """Kunci eMMC internal read-only. HANYA kalau root di USB /dev/sdX."""
    if not _guard_mutation(args):
        return 1
    _rok, _rmsg, root_dev = _root_usb_status()
    print(f"Root device: {root_dev}")
    if not _rok:
        print(f"[ERROR] {_rmsg} Rule mmcblk DITOLAK biar tidak mengunci root sendiri.")
        return 1
    blocker = _emmc_mount_or_swap()
    if blocker:
        print(f"[ERROR] {blocker}; batalkan demi keamanan eMMC. Unmount/swapoff dulu.")
        return 1
    _fstab_blocker = _fstab_emmc_blocker()
    if _fstab_blocker:
        print(f"[ERROR] {_fstab_blocker}")
        print("Perbaiki entri itu dulu, protect-emmc dibatalkan.")
        return 1
    rule_path = "/etc/udev/rules.d/99-swadaya-protect-emmc.rules"
    rule_conflict = _competing_emmc_udev_rule(rule_path)
    if rule_conflict:
        print(f"[ERROR] {rule_conflict}; protect-emmc dibatalkan.")
        return 1
    if "--yes" not in args:
        print("[Dry-Run] Akan kunci blockdev --setro pada eMMC internal (type MMC/boot0; microSD type SD tidak dikunci) + udev UDISKS_IGNORE + mask udisks2.")
        return DRY_RUN_EXIT

    helper_dir = "/usr/local/lib/swadaya"
    helper = helper_dir + "/protect-emmc-one"
    try:
        _safe_mkdirs(helper_dir, mode=0o755)
        _safe_write_text(helper, _PROTECT_HELPER_PY, mode=0o755)
        _safe_mkdirs(os.path.dirname(rule_path))
        _safe_write_text(
            rule_path,
            'ACTION=="add|change", SUBSYSTEM=="block", KERNEL=="mmcblk*", ATTRS{type}=="MMC", ENV{UDISKS_IGNORE}="1"\n'
            'ACTION=="add|change", SUBSYSTEM=="block", KERNEL=="mmcblk*", RUN+="/usr/local/lib/swadaya/protect-emmc-one %k"\n',
        )
    except OSError as e:
        print(f"[ERROR] Helper/rule protect-emmc gagal ditulis aman: {e}")
        return 1

    _devices = _emmc_devices()
    if not _devices:
        print("[ERROR] eMMC internal tidak terdeteksi; protect-emmc GAGAL.")
        return 1
    for _devnum, kname in sorted(_devices.items(), key=lambda kv: kv[1]):
        dev = f"/dev/{kname}"
        try:
            lst = os.lstat(dev)
        except OSError:
            print(f"[ERROR] Node eMMC {dev} hilang.")
            return 1
        if (stat.S_ISLNK(lst.st_mode) or not stat.S_ISBLK(lst.st_mode)
                or f"{os.major(lst.st_rdev)}:{os.minor(lst.st_rdev)}" != _devnum):
            print(f"[ERROR] Node eMMC {dev} symlink/bukan block device valid ({_devnum}).")
            return 1
        if not must(["blockdev", "--setro", dev]):
            print(f"[ERROR] Gagal mengunci Read-Only pada {dev}!")
            return 1

    if not must(["udevadm", "control", "--reload-rules"]):
        print("[ERROR] udev reload-rules gagal.")
        return 1
    if not must(["udevadm", "trigger", "--subsystem-match=block"]):
        print("[ERROR] udev trigger gagal.")
        return 1
    if not must(["udevadm", "settle", "--timeout=30"], timeout=40):
        print("[ERROR] udevadm settle gagal; protect-emmc tidak diklaim sukses.")
        return 1

    try:
        _safe_mkdirs("/etc/systemd/system")
        _safe_write_text(
            "/etc/systemd/system/swadaya-protect-emmc.service",
            "[Unit]\nDescription=Kunci eMMC internal read-only (Swadaya)\n"
            "DefaultDependencies=no\nAfter=systemd-udevd.service\n"
            "Before=local-fs.target casaos.service casaos-local-storage.service "
            "casaos-gateway.service docker.service udisks2.service multi-user.target\n"
            "[Service]\nType=oneshot\nRemainAfterExit=yes\n"
            "ExecStart=/usr/local/lib/swadaya/protect-emmc-one --all\n"
            "[Install]\nWantedBy=multi-user.target\n",
        )
    except OSError as e:
        print(f"[ERROR] Service protect-emmc gagal ditulis: {e}")
        return 1
    if not (must(["systemctl", "daemon-reload"])
            and must(["systemctl", "enable", "--now", "swadaya-protect-emmc.service"])
            and _service_active_and_enabled("swadaya-protect-emmc.service")):
        print("[ERROR] Service protect-emmc persisten gagal diaktifkan/diverifikasi.")
        return 1

    if not must(["systemctl", "mask", "--now", "udisks2.service"]):
        print("[ERROR] udisks2 gagal di-mask persisten.")
        return 1
    _ud_en = run_cmd(["systemctl", "is-enabled", "udisks2.service"], check=False, capture=True).strip()
    _ud_act = run_cmd(["systemctl", "is-active", "udisks2.service"], check=False, capture=True).strip()
    _ud_act_val = _ud_act.splitlines()[-1].strip() if _ud_act else ""
    if _ud_en.splitlines()[-1].strip() != "masked" or _ud_act_val not in ("inactive", "failed"):
        print("[ERROR] udisks2 tidak terverifikasi masked dan inactive.")
        return 1

    rule_conflict = _competing_emmc_udev_rule(rule_path)
    if rule_conflict:
        print(f"[ERROR] {rule_conflict}")
        return 1
    ro_ok, ro_msg, locked = _verify_all_emmc_ro_and_ignored()
    if not ro_ok:
        print(f"[ERROR] Verifikasi akhir RO/UDISKS_IGNORE gagal: {ro_msg}")
        return 1
    blocker = _emmc_mount_or_swap() or _fstab_emmc_blocker()
    if blocker:
        print(f"[ERROR] Verifikasi akhir eMMC tidak bersih: {blocker}")
        return 1
    print(f"[OK] eMMC internal terverifikasi Read-Only & UDISKS_IGNORE=1 ({locked} node blok dikunci).")
    return 0


def cmd_self_test(_args):
    print("=== Self-Test Swadaya Extras ===")
    errors = 0

    def check(label, ok):
        nonlocal errors
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")
        if not ok:
            errors += 1

    check("arsitektur arm64", is_arm64())
    check("root", hasattr(os, "geteuid") and os.geteuid() == 0)
    check("direktori sistem milik root & mode aman", not _critical_dirs_blocker())
    check("boot.config tepat satu box", not _boot_config_box()[1])
    ok_hw, msg_hw = _verify_board_and_usb()
    check(f"board/USB/bootloader/eMMC/fstab ({msg_hw})", ok_hw)
    check("mountinfo terbaca", _parse_mountinfo() is not None)
    check("overlay parser escape", _overlay_dirs("lowerdir=/a\\,/b,upperdir=/u,workdir=/w") == ("/u", "/w", ["/a,/b"]))
    check("meminfo terbaca", os.path.exists("/proc/meminfo"))
    if errors:
        print(f"[ERROR] Self-test GAGAL: {errors} kegagalan.")
        return 1
    print("[OK] Self-test lolos semua pemeriksaan.")
    return 0


def main():
    banner()
    if len(sys.argv) < 2:
        print("Penggunaan: python3 swadaya_extras.py <subcommand> [opsi] [--yes]")
        print("Subcommand: motd, governor, zram, expand-rootfs, fail2ban, unattended-upgrades, "
              "health, speedtest-lan, install-extra, schedule-reboot, flash-protect, protect-emmc, self-test")
        sys.exit(1)

    subcmd = sys.argv[1]
    args = sys.argv[2:]
    _allowed = {
        "motd": (0, 0), "governor": (0, 1), "zram": (0, 1),
        "expand-rootfs": (0, 0), "fail2ban": (0, 0),
        "unattended-upgrades": (0, 0), "health": (0, 0),
        "speedtest-lan": (0, 0), "install-extra": (1, 1),
        "schedule-reboot": (0, 0), "flash-protect": (0, 0),
        "protect-emmc": (0, 0), "self-test": (0, 0),
    }
    if subcmd in _allowed:
        _rest = [a for a in args if a != "--yes"]
        _lo, _hi = _allowed[subcmd]
        if (args.count("--yes") > 1 or not (_lo <= len(_rest) <= _hi)
                or any(a.startswith("-") for a in _rest)
                or (subcmd in ("health", "self-test") and "--yes" in args)
                or (subcmd == "governor" and "--yes" in args and not _rest)
                or (subcmd == "zram" and _rest and (_rest != ["status"] or "--yes" in args))):
            print(f"[ERROR] Argumen {subcmd} tidak valid: {args}", file=sys.stderr)
            sys.exit(2)

    if "--yes" in args and subcmd not in ["health", "self-test"]:
        if not _guard_mutation(args):
            sys.exit(1)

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
        _rc = commands[subcmd](args)
        sys.exit(_rc if isinstance(_rc, int) else 1)
    print(f"Subcommand tidak dikenal: {subcmd}")
    sys.exit(1)


if __name__ == "__main__":
    main()

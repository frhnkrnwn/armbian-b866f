#!/usr/bin/env python3
import glob
import hashlib
import hmac
import ipaddress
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

CONFIG_VERSION = "1.2.1"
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
    """True bila unit identitas menunjuk V2FA/parsialnya (wajib ditolak di B866F)."""
    return any("v2fa" in u or "b866v2" in u or u.startswith("b866-v2")
               for u in _identity_tokens(*texts))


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


def _b866f_identity_ok(compat, model, box):
    """Identitas B866F: DTB Didik (zte,b866f + s4_s905y4_kvim1s), DTB B866F mainline,
    atau DTB generic ap201/t95w2 murni dalam whitelist tanpa token board asing.
    """
    _b866f_explicit_compat = frozenset({
        "zte,b866f", "b866f", "amlogic,s905y4", "amlogic,ap201",
        "amlogic,s4", "s4_s905y4_kvim1s",
    })
    _b866f_explicit_model = frozenset({
        "zte", "b866f", "v1", "1", "stb", "s905y4", "amlogic", "meson", "s4",
    })
    if (not isinstance(compat, str) or not isinstance(model, str)
            or not isinstance(box, str)):
        return False, "Fail-closed: tipe device-tree/box tidak valid; ditolak."
    if not model.strip() or not compat.strip():
        return False, "Fail-closed: compatible/model device-tree kosong; ditolak."
    if any((ord(c) < 32 and c not in "\t\n\r ") or ord(c) >= 127
           for c in (compat + " " + model)):
        return False, "Fail-closed: device-tree memuat byte non-ASCII/kontrol; ditolak."
    if _has_malformed_identity_punct(compat) or _has_malformed_identity_punct(model):
        return False, "Fail-closed: device-tree memuat simbol suffix/pemisah gantung; ditolak."
    entries = compat.split()
    entry_set = set(entries)
    soc_mainline = "amlogic,s4" in entry_set
    soc_didik = ("zte,b866f" in entry_set and "s4_s905y4_kvim1s" in entry_set)
    if not (soc_mainline or soc_didik):
        return False, "Fail-closed: compatible bukan SoC Amlogic S4 B866F; ditolak."
    if _identity_conflict("b866f", compat, model):
        return False, "Fail-closed: terdeteksi V2FA/model asing/parsial/suffix; script khusus B866F ditolak."
    if ("amlogic,ap201" in entry_set
            and bool(entry_set & {"amlogic,ap222", "t95w2"})):
        return False, "Fail-closed: compatible kontradiktif ap201 vs ap222/t95w2; ditolak."
    model_toks = _identity_tokens(model)
    toks = _identity_tokens(compat, model)
    if not model_toks:
        return False, "Fail-closed: token model device-tree kosong; ditolak."
    if box == "b866f":
        if "t95w2" in toks or "amlogic,ap222" in entry_set:
            return False, "Fail-closed: DT t95w2/ap222 kontradiktif dengan box=b866f; ditolak."
        if "b866f" in toks:
            if "s4_s905y4_kvim1s" in entry_set and "zte,b866f" not in entry_set:
                return False, "Fail-closed: compatible kvim1s tanpa zte,b866f; ditolak."
            if entry_set <= _b866f_explicit_compat and set(model_toks) <= _b866f_explicit_model:
                return True, "OK"
            return False, "Fail-closed: token compatible/model di luar whitelist B866F; ditolak."
        if (soc_mainline and "amlogic,ap201" in entry_set
                and entry_set <= _GENERIC_AP201_COMPAT
                and set(model_toks) <= _GENERIC_AP201_MODEL):
            return True, "OK"
    elif box == "b866f_t95":
        if "b866f" in toks or "amlogic,ap201" in entry_set or not soc_mainline:
            return False, "Fail-closed: DT kontradiktif untuk box=b866f_t95; ditolak."
        if (bool(entry_set & {"amlogic,ap222", "t95w2"})
                and entry_set <= _GENERIC_T95_COMPAT
                and set(model_toks) <= _GENERIC_T95_MODEL):
            return True, "OK"
    return False, "Fail-closed: identitas DT tidak cocok box aktif; script khusus B866F ditolak."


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


def is_root():
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _verify_board_and_usb():
    if not is_root():
        return False, "Fail-closed: wajib dijalankan sebagai root (UID 0)."
    if platform.machine() not in ("aarch64", "arm64"):
        return False, f"Fail-closed: arsitektur tidak didukung ({platform.machine()}), wajib aarch64."
    compat = _read_dt_ascii("/sys/firmware/devicetree/base/compatible")
    model = _read_dt_ascii("/sys/firmware/devicetree/base/model")
    if compat is None or model is None:
        return False, "Fail-closed: /sys/firmware/devicetree/base/{compatible,model} tidak terbaca atau non-ASCII."
    _box, _box_bad = _boot_config_box()
    if _box_bad:
        return False, "Fail-closed: boot.config malformed/konflik box=; script khusus B866F ditolak."
    _ok_id, _msg_id = _b866f_identity_ok(compat, model, _box)
    if not _ok_id:
        return False, _msg_id
    _root_ok, _root_msg, _root_src = _root_usb_status()
    if not _root_ok:
        return False, _root_msg
    _bl_ok, _bl_msg = _bootloader_root_ok(_root_src)
    if not _bl_ok:
        return False, _bl_msg
    blocker = _emmc_mount_or_swap()
    if blocker:
        return False, f"Fail-closed: {blocker}; unmount/swapoff eMMC dulu sebelum mutasi."
    blocker = _fstab_emmc_blocker()
    if blocker:
        return False, f"Fail-closed: {blocker}; perbaiki fstab/unit mount dulu sebelum mutasi."
    blocker = _competing_emmc_udev_rule()
    if blocker:
        return False, f"Fail-closed: {blocker}; hapus rule udev perusak proteksi eMMC dulu."
    blocker = _critical_dirs_blocker()
    if blocker:
        return False, f"Fail-closed: {blocker}."
    return True, "OK"


_check_env_dry_run = False


def _env_fail_code():
    """3 bila check_env berhenti di dry-run tanpa --yes, selain itu 1."""
    return DRY_RUN_EXIT if _check_env_dry_run else 1


def check_env(action_name, require_yes=True, has_yes=None):
    global _check_env_dry_run
    _check_env_dry_run = False
    if platform.machine() not in ("aarch64", "arm64"):
        print(f"[ERROR] {action_name} khusus arsitektur aarch64 (ZTE B866F).")
        return False
    if not is_root():
        print(f"[ERROR] {action_name} membutuhkan hak akses root.")
        return False
    ok_hw, msg_hw = _verify_board_and_usb()
    if not ok_hw:
        print(f"[ERROR] {action_name}: {msg_hw}")
        return False
    yes_confirmed = (sys.argv.count("--yes") == 1) if has_yes is None else bool(has_yes)
    if require_yes and not yes_confirmed:
        _check_env_dry_run = True
        print(f"[INFO] Mode dry-run / simulasi untuk: {action_name}")
        print("[INFO] Tambahkan argumen '--yes' untuk eksekusi nyata.")
        return False
    return True


INSTALLER_SHA256 = {
    "https://get.docker.com": "c9e2607b313b7a208027fa225b9d0454e72c9ff4cd0e2c5f7a9edd8eb6a890e4",
    "https://get.casaos.io": "4a9e7c4ba4159aa7516c7c1acb3f017235868f80a6c2ce2922a9ee00a6837536",
    "https://raw.githubusercontent.com/AdguardTeam/AdGuardHome/master/scripts/install.sh": "717e17eebc6e1c2a116c693d0bce15b69b2c99a105879db0abdbba25c34f0697",
    "https://tailscale.com/install.sh": "361bef21cb4bd5d6a5d09d00863231dec9da07a0d17a8cd9f39bc55e62628558",
    "https://repo.jellyfin.org/install-debuntu.sh": "7f6d6b08d4160c901528b30e5ff7bc6214ba83f030fc573a0ff3e0793792c91a",
}

_PROTECT_HELPER_SHA256 = "62ff7952da86e00ea74a5e1bb39ae1d95f4e154ca9d2789e993578cf4c1273e2"


def run_cmd(cmd, check=True, timeout=300):
    """(ok, stdout, stderr); ok False pada rc!=0, tidak pernah sukses palsu."""
    if _apt_mutation_blocked(cmd):
        print("[ERROR] mutasi paket/boot dibatalkan: hold kernel/boot gagal atau perintah terlarang.")
        return False, "", "kernel hold gagal / perintah terlarang"
    print(f"[EXEC] {' '.join(map(str, cmd)) if isinstance(cmd, (list, tuple)) else cmd}")
    rc, out, err = _run_group(cmd, timeout)
    if rc != 0 and check:
        print(f"[ERROR] Perintah gagal ({rc}): {' '.join(map(str, cmd))}"
              + (f" - {err[-500:]}" if err else ""))
    return rc == 0, out, err


def report(ok, label):
    print(f"[SUCCESS] {label} berhasil." if ok else f"[ERROR] {label} GAGAL, lihat pesan di atas.")
    return ok


def _alloc_root_script(data):
    """Tulis file installer sementara di /root mode 0700 via dir_fd O_NOFOLLOW."""
    dir_fd, _parent, _base = _open_parent_dirfd("/root/.probe", require_root_owned=True)
    fd = None
    name = ""
    try:
        pst = os.fstat(dir_fd)
        if (is_root() and pst.st_uid != 0) or (pst.st_mode & 0o022):
            raise OSError("/root bukan milik root atau group/other-writable")
        for _ in range(20):
            cand = f".swadaya-cfg-inst-{secrets.token_hex(8)}.sh"
            try:
                fd = os.open(cand, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                             | os.O_NOFOLLOW | os.O_CLOEXEC, 0o700, dir_fd=dir_fd)
                name = cand
                break
            except FileExistsError:
                continue
        if fd is None:
            raise OSError("gagal alokasi file installer sementara di /root")
        with os.fdopen(fd, "wb") as fh:
            fd = None
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(name, 0o700, dir_fd=dir_fd)
        os.fsync(dir_fd)
        return "/root/" + name
    except BaseException:
        if fd is not None:
            os.close(fd)
        if name:
            try:
                os.unlink(name, dir_fd=dir_fd)
            except OSError:
                pass
        raise
    finally:
        os.close(dir_fd)


def run_verified_installer(url, shell="sh", args=None):
    """Unduh+verifikasi SHA256 pin + snapshot kernel/boot sebelum & sesudah."""
    if shell not in ("sh", "bash"):
        print(f"[ERROR] Shell installer tidak diizinkan: {shell!r}")
        return False
    expected = INSTALLER_SHA256.get(url)
    if expected is None or not url.startswith("https://"):
        print("[ERROR] Installer ditolak: URL bukan allowlist HTTPS terpin.")
        return False
    if not _ensure_kernel_hold():
        print("[ERROR] Installer dibatalkan: hold kernel/boot gagal dipasang/diverifikasi.")
        return False
    ks_before, bs_before = _mutation_snapshots()
    if ks_before is None or bs_before is None:
        print("[ERROR] Installer dibatalkan: snapshot kernel/boot tidak terverifikasi.")
        return False
    tmp_path = None
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "swadaya-config"})
        opener = urllib.request.build_opener(_HttpsOnlyRedirect)
        with opener.open(req, timeout=60) as resp:
            if not resp.geturl().lower().startswith("https://"):
                print("[ERROR] Installer ditolak: URL akhir bukan HTTPS.")
                return False
            _deadline = time.monotonic() + 120
            _chunks = []
            _total = 0
            while True:
                if time.monotonic() > _deadline:
                    raise TimeoutError("unduh installer melewati deadline total 120 detik")
                _chunk = resp.read(65536)
                if not _chunk:
                    break
                _total += len(_chunk)
                _chunks.append(_chunk)
                if _total > 2 * 1024 * 1024:
                    break
            data = b"".join(_chunks)
        if len(data) > 2 * 1024 * 1024 or not data.startswith(b"#!"):
            print("[ERROR] Installer ditolak: ukuran/shebang tidak wajar.")
            return False
        if not hmac.compare_digest(hashlib.sha256(data).hexdigest(), expected):
            print("[ERROR] Installer ditolak: SHA256 tidak cocok pin (upstream berubah? audit dulu).")
            return False
        tmp_path = _alloc_root_script(data)
        ok, _, _ = run_cmd([shell, tmp_path] + (args or []), timeout=1800)
        ks_after, bs_after = _mutation_snapshots()
        if ks_after != ks_before or bs_after != bs_before:
            print("[ERROR] Sesudah installer paket/file kernel/boot berubah atau tak terverifikasi; batalkan klaim sukses.")
            return False
        post_blocker = _emmc_mount_or_swap() or _fstab_emmc_blocker()
        if post_blocker or not _ensure_kernel_hold():
            print(f"[ERROR] Sesudah installer eMMC/kernel-hold tidak terverifikasi ({post_blocker or 'kernel-hold gagal'}).")
            return False
        return ok
    except Exception as e:
        print(f"[ERROR] Installer gagal diunduh/diverifikasi: {e}")
        return False
    finally:
        if tmp_path:
            try:
                _dfd_u, _pu, _bu = _open_parent_dirfd(tmp_path, require_root_owned=True)
                try:
                    os.unlink(_bu, dir_fd=_dfd_u)
                finally:
                    os.close(_dfd_u)
            except OSError:
                pass


def _service_active_and_enabled(unit):
    ok_a, act, _ = run_cmd(["systemctl", "is-active", unit], check=False, timeout=30)
    ok_e, en, _ = run_cmd(["systemctl", "is-enabled", unit], check=False, timeout=30)
    return (ok_a and act.strip() == "active"
            and (ok_e or en.strip() == "static")
            and en.strip() in ("enabled", "enabled-runtime", "static"))


def lan_iface(retries=4):
    """Iface LAN kabel ber-carrier tunggal; retry lawan flap sesaat."""
    for attempt in range(max(1, retries)):
        cands = []
        for pat in ("/sys/class/net/eth*", "/sys/class/net/end*"):
            for path in sorted(glob.glob(pat)):
                if os.path.exists(path + "/wireless"):
                    continue
                try:
                    with open(path + "/type", encoding="utf-8") as fh:
                        if fh.read().strip() != "1":
                            continue
                    with open(path + "/carrier", encoding="utf-8") as fh:
                        carrier = fh.read().strip()
                    with open(path + "/operstate", encoding="utf-8") as fh:
                        oper = fh.read().strip()
                except OSError:
                    continue
                if carrier == "1" and oper in ("up", "unknown"):
                    cands.append(os.path.basename(path))
        if len(cands) == 1:
            return cands[0]
        if len(cands) > 1:
            return None
        if attempt + 1 < retries:
            time.sleep(1)
    return None


def get_uptime():
    try:
        with open("/proc/uptime", "r", encoding="utf-8") as f:
            uptime_seconds = float(f.readline().split()[0])
            days = int(uptime_seconds // 86400)
            hours = int((uptime_seconds % 86400) // 3600)
            minutes = int((uptime_seconds % 3600) // 60)
            return f"{days}d {hours}h {minutes}m"
    except Exception:
        return "Unknown"


def get_temp():
    for p in ("/sys/class/thermal/thermal_zone0/temp",
              "/sys/devices/virtual/thermal/thermal_zone0/temp"):
        if os.path.exists(p):
            try:
                with open(p, "r", encoding="utf-8") as f:
                    val = float(f.read().strip())
                    if val > 1000:
                        val = val / 1000.0
                    return f"{val:.1f}°C"
            except Exception:
                pass
    return "N/A"


def get_lan_speed():
    iface = lan_iface(retries=1)
    if not iface:
        return "N/A (eth*/end* tidak ditemukan)"
    try:
        with open(f"/sys/class/net/{iface}/speed", "r", encoding="utf-8") as f:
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
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            for line in f:
                if "MemTotal" in line:
                    mem_total = f"{int(line.split()[1]) // 1024} MB"
                elif "MemAvailable" in line:
                    mem_avail = f"{int(line.split()[1]) // 1024} MB"
    except Exception:
        pass
    print(f"RAM            : Total {mem_total}, Available {mem_avail}")

    total, used, free = shutil.disk_usage("/")
    print(f"Disk (Root)    : Total {total // (2**30)}GB, Used {used // (2**30)}GB, Free {free // (2**30)}GB")

    _, ip_out, _ = run_cmd(["hostname", "-I"], check=False, timeout=10)
    print(f"IP Address     : {ip_out if ip_out else 'N/A'}")
    print(f"Ethernet Speed : {get_lan_speed()}")
    print(f"CPU Temp       : {get_temp()}")
    print(f"Uptime         : {get_uptime()}")
    return 0


def _unit_conflict(unit):
    """True bila unit aktif/akan aktif/tak terverifikasi (fail-closed)."""
    _ok_a, active, _ = run_cmd(["systemctl", "is-active", unit], check=False, timeout=10)
    _ok_e, enabled, _ = run_cmd(["systemctl", "is-enabled", unit], check=False, timeout=10)
    active, enabled = active.strip(), enabled.strip()
    if active in ("active", "activating", "reloading", "deactivating"):
        return True
    if enabled in ("enabled", "enabled-runtime"):
        return True
    if active not in ("inactive", "failed"):
        return True
    if enabled in ("disabled", "masked", "not-found", "masked-runtime"):
        return False
    return True


def _cancel_networkd_if_nm():
    """True bila manager jaringan lain aktif/akan aktif/tak terverifikasi."""
    for unit in ("NetworkManager", "dhcpcd", "connman"):
        if _unit_conflict(unit):
            print(f"[ERROR] {unit} aktif/terjadwal/tak terverifikasi — penulisan "
                  "systemd-networkd DIBATALKAN (perebutan IP/routing).")
            return True
    return False


_NET_ROLLBACK_DIR = "/var/lib/swadaya-network-rollback"
_NET_ROLLBACK_STATE = _NET_ROLLBACK_DIR + "/state.json"
_NET_ROLLBACK_SECONDS = 180
_NET_ROLLBACK_BOOT_UNIT = "/etc/systemd/system/swadaya-network-rollback-boot.service"


def _atomic_write_text(path, text, mode=0o644):
    _safe_write_text(path, text, mode=mode)


def _mono_now():
    """Jam monotonik sejak boot (kebal loncatan NTP pada STB tanpa RTC)."""
    clk = getattr(time, "CLOCK_BOOTTIME", None)
    if clk is not None:
        try:
            return float(time.clock_gettime(clk))
        except OSError:
            pass
    return float(time.monotonic())


def _current_boot_id():
    """ID boot kernel saat ini; '' bila gagal dibaca."""
    try:
        bid = _read_regular_text("/proc/sys/kernel/random/boot_id", max_bytes=128).strip().lower()
    except OSError:
        return ""
    return bid if re.fullmatch(r"[0-9a-f-]{32,40}", bid) else ""


def _rollback_lock():
    """File lock eksklusif non-blocking via dir_fd O_NOFOLLOW."""
    import fcntl
    dfd = None
    fd = None
    try:
        _safe_mkdirs(_NET_ROLLBACK_DIR, mode=0o700)
        p_dfd, _pp, base = _open_parent_dirfd(_NET_ROLLBACK_DIR)
        try:
            dfd = os.open(base, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=p_dfd)
        finally:
            os.close(p_dfd)
        os.fchmod(dfd, 0o700)
        dst = os.fstat(dfd)
        if dst.st_uid != os.geteuid() or (dst.st_mode & 0o777) != 0o700:
            return None
        fd = os.open("lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=dfd)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            fd = None
            return None
    except OSError:
        if fd is not None:
            os.close(fd)
        return None
    finally:
        if dfd is not None:
            os.close(dfd)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        return None
    return fd


def _fsync_rollback_dir():
    p_dfd, _pp, base = _open_parent_dirfd(_NET_ROLLBACK_DIR)
    try:
        dfd = os.open(base, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=p_dfd)
    finally:
        os.close(p_dfd)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def _read_rollback_state():
    import math as _math
    state = json.loads(_read_regular_text(_NET_ROLLBACK_STATE))
    if not isinstance(state, dict):
        raise ValueError("state bukan objek")
    if state.get("target") != "/etc/systemd/network/10-eth0.network":
        raise ValueError("target state tidak cocok")
    if not re.fullmatch(r"swadaya-network-rollback-[0-9a-f]{12}", state.get("unit", "")):
        raise ValueError("unit state tidak valid")
    if not re.fullmatch(r"[0-9a-f-]{32,40}", state.get("boot_id", "")):
        raise ValueError("boot_id state tidak valid")
    dmono = state.get("deadline_mono")
    if (isinstance(dmono, bool) or not isinstance(dmono, (int, float))
            or not _math.isfinite(dmono) or dmono <= 0):
        raise ValueError("deadline_mono state tidak valid")
    if not isinstance(state.get("existed"), bool):
        raise ValueError("existed state tidak valid")
    if state.get("existed") and not re.fullmatch(r"[0-9a-f]{64}", state.get("sha256", "")):
        raise ValueError("sha256 snapshot tidak valid")
    if not state.get("existed") and state.get("sha256", "") != "":
        raise ValueError("sha256 non-existed harus kosong")
    if not re.fullmatch(r"[0-9a-f]{64}", state.get("new_sha256", "")):
        raise ValueError("new_sha256 state tidak valid")
    mode = state.get("mode", 0o644)
    if not isinstance(mode, int) or isinstance(mode, bool) or not (0 <= mode <= 0o7777):
        raise ValueError("mode snapshot tidak valid")
    return state


def _schedule_network_rollback_locked(target_path, new_content):
    """Jadwalkan rollback persisten ber-deadline MONOTONIK (pemanggil WAJIB pegang lock_fd)."""
    try:
        if target_path != "/etc/systemd/network/10-eth0.network":
            return None
        if os.path.lexists(_NET_ROLLBACK_STATE):
            print("[ERROR] Rollback network sebelumnya masih pending; konfirmasi/tunggu dulu.")
            return None
        dst = os.lstat(_NET_ROLLBACK_DIR)
        if dst.st_uid != os.geteuid() or (dst.st_mode & 0o777) != 0o700:
            print("[ERROR] Direktori rollback bukan milik root mode 700.")
            return None
        boot_id = _current_boot_id()
        if not boot_id:
            print("[ERROR] boot_id kernel tidak terbaca; rollback monotonik tidak bisa dijamin.")
            return None
        existed = os.path.lexists(target_path)
        if existed and (os.path.islink(target_path) or not os.path.isfile(target_path)):
            return None
        orig_mode = (os.lstat(target_path).st_mode & 0o7777) if existed else 0o644
        snapshot = _NET_ROLLBACK_DIR + "/snapshot.network"
        if os.path.lexists(snapshot):
            if os.path.islink(snapshot):
                return None
            os.unlink(snapshot)
        sha = ""
        if existed:
            original = _read_regular_text(target_path)
            _atomic_write_text(snapshot, original, mode=0o600)
            if _read_regular_text(snapshot) != original:
                return None
            sha = hashlib.sha256(original.encode("utf-8")).hexdigest()
        unit = f"swadaya-network-rollback-{secrets.token_hex(6)}"
        script = _NET_ROLLBACK_DIR + "/rollback.sh"
        _atomic_write_text(script, f"""#!/bin/sh
set -u
PATH='/usr/sbin:/usr/bin:/sbin:/bin'
export PATH
umask 077
TARGET='{target_path}'
SNAPSHOT='{snapshot}'
STATE='{_NET_ROLLBACK_STATE}'
LOCK='{_NET_ROLLBACK_DIR}/lock'
EXISTED='{1 if existed else 0}'
exec 9>"$LOCK" || exit 1
flock -w 240 9 || exit 1
[ -f "$STATE" ] && [ ! -L "$STATE" ] || exit 0
[ -L "$TARGET" ] && exit 1
[ -L "$(dirname "$TARGET")" ] && exit 1
if [ "$EXISTED" = "1" ]; then
  [ -f "$SNAPSHOT" ] && [ ! -L "$SNAPSHOT" ] || exit 1
  echo '{sha}  '"$SNAPSHOT" | sha256sum -c - >/dev/null 2>&1 || exit 1
  TMP=$(mktemp "$(dirname "$TARGET")/.rollback.XXXXXX") || exit 1
  cp "$SNAPSHOT" "$TMP" && chmod {orig_mode:04o} "$TMP" && sync "$TMP" && mv "$TMP" "$TARGET" || {{ rm -f "$TMP"; exit 1; }}
  echo '{sha}  '"$TARGET" | sha256sum -c - >/dev/null 2>&1 || exit 1
elif [ -e "$SNAPSHOT" ] || [ -L "$SNAPSHOT" ]; then
  exit 1
else
  rm -f "$TARGET"
  [ ! -e "$TARGET" ] && [ ! -L "$TARGET" ] || exit 1
fi
sync
if [ "${{SWADAYA_ROLLBACK_BOOT:-0}}" != "1" ]; then
  timeout 60 systemctl restart systemd-networkd || exit 1
fi
rm -f "$STATE" "$SNAPSHOT"
sync
""", mode=0o700)
        _atomic_write_text(_NET_ROLLBACK_BOOT_UNIT,
            "[Unit]\nDescription=Swadaya network rollback belum terkonfirmasi\n"
            "DefaultDependencies=no\nAfter=local-fs.target\n"
            "Before=systemd-networkd.service network-pre.target\n"
            f"ConditionPathExists={_NET_ROLLBACK_STATE}\n"
            "[Service]\nType=oneshot\n"
            "Environment=SWADAYA_ROLLBACK_BOOT=1\n"
            f"ExecStart=/bin/sh {script}\n"
            "[Install]\nWantedBy=multi-user.target\n")
        ok_r, _, _ = run_cmd(["systemctl", "daemon-reload"], check=False, timeout=30)
        ok_e, _, _ = run_cmd(["systemctl", "enable", "swadaya-network-rollback-boot.service"],
                             check=False, timeout=30)
        # Hitung deadline_mono TEPAT sebelum menulis state & menjalankan systemd-run
        # agar daemon-reload/enable lambat di USB tidak memangkas jendela timer.
        deadline_mono = _mono_now() + float(_NET_ROLLBACK_SECONDS)
        _atomic_write_text(_NET_ROLLBACK_STATE, json.dumps({
            "unit": unit,
            "target": target_path,
            "existed": existed,
            "sha256": sha,
            "mode": orig_mode,
            "boot_id": boot_id,
            "deadline_mono": deadline_mono,
            "new_sha256": hashlib.sha256((new_content or "").encode("utf-8")).hexdigest(),
        }), mode=0o600)
        ok = False
        if ok_r and ok_e:
            ok, _, _ = run_cmd([
                "systemd-run", "--property=AccuracySec=1s",
                f"--on-active={_NET_ROLLBACK_SECONDS}s",
                f"--unit={unit}", "--description=Swadaya network rollback",
                "/bin/sh", script,
            ], check=False, timeout=30)
        if not (ok_r and ok_e and ok):
            run_cmd(["systemctl", "stop", unit + ".timer"], check=False, timeout=15)
            for path in (_NET_ROLLBACK_STATE, snapshot, script):
                try:
                    if os.path.lexists(path):
                        os.unlink(path)
                except OSError:
                    pass
            _fsync_rollback_dir()
            return None
        _fsync_rollback_dir()
        return unit
    except (OSError, ValueError):
        return None


def _schedule_network_rollback(target_path, new_content=None):
    """Wrapper ber-lock untuk pemanggil langsung / tes."""
    lock_fd = _rollback_lock()
    if lock_fd is None:
        print("[ERROR] Rollback/konfirmasi network lain sedang berjalan.")
        return None
    try:
        return _schedule_network_rollback_locked(target_path, new_content or "")
    finally:
        os.close(lock_fd)


def _cancel_network_rollback():
    lock_fd = _rollback_lock()
    if lock_fd is None:
        print("[ERROR] Rollback sedang berjalan; konfirmasi ditolak.")
        return False
    need_sync_rollback = False
    try:
        try:
            state = _read_rollback_state()
        except Exception:
            print("[ERROR] State rollback tidak terbaca/valid.")
            return False
        cur_boot = _current_boot_id()
        if not cur_boot or state["boot_id"] != cur_boot:
            print("[ERROR] Boot ID berubah sejak jadwal; rollback boot wajib jalan, konfirmasi ditolak.")
            return False
        if _mono_now() + 2.0 >= state["deadline_mono"]:
            print("[ERROR] Deadline monotonik konfirmasi lewat/mepet; rollback dibiarkan jalan.")
            return False
        try:
            current = _read_regular_text(state["target"])
        except OSError:
            print("[ERROR] Config network aktif tidak terbaca; konfirmasi ditolak.")
            return False
        if hashlib.sha256(current.encode("utf-8")).hexdigest() != state["new_sha256"]:
            print("[ERROR] Config aktif bukan config baru yang dijadwalkan; konfirmasi ditolak.")
            return False
        unit = state["unit"]
        run_cmd(["systemctl", "stop", unit + ".timer"], check=False, timeout=30)
        _, active, _ = run_cmd(["systemctl", "is-active", unit + ".service"], check=False, timeout=10)
        if active.strip() not in ("inactive", "failed"):
            print("[ERROR] Rollback berjalan/tak terverifikasi; konfirmasi ditolak.")
            return False
        _, job_out, _ = run_cmd(["systemctl", "show", "--property=Job", "--value", unit + ".service"],
                                check=False, timeout=10)
        if job_out.strip() not in ("", "0"):
            print("[ERROR] Job rollback sudah mengantre di systemd; konfirmasi ditolak.")
            return False
        _, tactive, _ = run_cmd(["systemctl", "is-active", unit + ".timer"], check=False, timeout=10)
        if tactive.strip() not in ("inactive", "failed"):
            print("[ERROR] Timer rollback masih aktif/tak terverifikasi; TIDAK dikonfirmasi.")
            return False
        # Sesudah titik ini timer SUDAH mati dan service TIDAK mengantre:
        # bila verifikasi akhir/unlink gagal, kita WAJIB jalankan rollback sinkron
        # agar state.json tidak menggantung tanpa timer aktif!
        if _current_boot_id() != state["boot_id"] or _mono_now() >= state["deadline_mono"]:
            print("[ERROR] Deadline monotonik lewat saat menghentikan timer; menjalankan rollback sekarang.")
            need_sync_rollback = True
            return False
        for path in (_NET_ROLLBACK_STATE, _NET_ROLLBACK_DIR + "/snapshot.network",
                     _NET_ROLLBACK_DIR + "/rollback.sh"):
            try:
                if os.path.lexists(path):
                    os.unlink(path)
            except OSError as e:
                print(f"[ERROR] Gagal hapus {path}: {e}; menjalankan rollback sekarang.")
                need_sync_rollback = (path == _NET_ROLLBACK_STATE)
                return False
            if os.path.lexists(path):
                print(f"[ERROR] {path} masih ada sesudah hapus; menjalankan rollback sekarang.")
                need_sync_rollback = (path == _NET_ROLLBACK_STATE)
                return False
        _fsync_rollback_dir()
        return True
    finally:
        if lock_fd is not None:
            os.close(lock_fd)
            lock_fd = None
        if need_sync_rollback:
            _rollback_network_now()


def _verify_network_any(iface_name):
    ok, addr_out, _ = run_cmd(["ip", "-j", "addr", "show", "dev", iface_name],
                              check=False, timeout=10)
    ok_r, route_out, _ = run_cmd(["ip", "-4", "-j", "route", "show", "default",
                                  "dev", iface_name], check=False, timeout=10)
    if not ok or not ok_r:
        return False
    try:
        ifaces = json.loads(addr_out)
        routes = json.loads(route_out)
    except (ValueError, TypeError):
        return False
    if not isinstance(ifaces, list) or len(ifaces) != 1:
        return False
    flags = ifaces[0].get("flags") or []
    addrs = [a for a in (ifaces[0].get("addr_info") or [])
             if a.get("family") == "inet" and a.get("scope") == "global"
             and not str(a.get("local", "")).startswith("169.254.")]
    return ("UP" in flags and "LOWER_UP" in flags and bool(addrs)
            and isinstance(routes, list)
            and any(r.get("gateway") for r in routes))


def _rollback_network_now():
    script = _NET_ROLLBACK_DIR + "/rollback.sh"
    try:
        unit = _read_rollback_state()["unit"]
    except Exception:
        unit = ""
    _had_state = os.path.lexists(_NET_ROLLBACK_STATE)
    if unit:
        run_cmd(["systemctl", "stop", unit + ".timer"], check=False, timeout=30)
        _wait_deadline = _mono_now() + 90.0
        while _mono_now() < _wait_deadline:
            _, active, _ = run_cmd(["systemctl", "is-active", unit + ".service"],
                                   check=False, timeout=10)
            if active.strip() not in ("active", "activating", "reloading", "deactivating"):
                break
            time.sleep(1)
    if not os.path.lexists(_NET_ROLLBACK_STATE):
        if not _had_state:
            print("[ERROR] State rollback tidak ada; rollback tidak bisa dibuktikan.")
            return False
    elif not os.path.exists(script) or os.path.islink(script):
        print("[ERROR] Script rollback network hilang/symlink; pulihkan manual.")
        return False
    else:
        ok, _, err = run_cmd(["/bin/sh", script], check=False, timeout=240)
        if os.path.lexists(_NET_ROLLBACK_STATE):
            print(f"[ERROR] Rollback network gagal/state masih pending: {err}")
            return False
        if not ok:
            print(f"[ERROR] Script rollback rc gagal walau state hilang: {err}")
            return False
    _verify_deadline = _mono_now() + 60.0
    while _mono_now() < _verify_deadline:
        iface_name = lan_iface(retries=1)
        _, active, _ = run_cmd(["systemctl", "is-active", "systemd-networkd"],
                               check=False, timeout=10)
        if active.strip() == "active" and iface_name and _verify_network_any(iface_name):
            print("[INFO] Rollback network terverifikasi (networkd aktif, IP+route ada).")
            return True
        time.sleep(1)
    print("[ERROR] Rollback network TIDAK terverifikasi; periksa IP/route manual.")
    return False


def _iface_mac(iface_name):
    """(match_line, mac): emit PermanentMACAddress HANYA bila MAC OUI pabrik permanen asli.

    Pada STB Amlogic S4, U-Boot sering mengacak MAC locally-administered tiap
    boot dan file .link systemd menurunkan MAC persistent dari machine-id
    (assign != '0' atau cur_mac != perm_mac atau bit locally-administered 0x02).
    Dalam kasus itu jangan pin PermanentMACAddress= agar IP statis tetap cocok
    lintas reboot.
    """
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", iface_name or ""):
        return None, ""
    try:
        with open(f"/sys/class/net/{iface_name}/address", encoding="utf-8") as fh:
            cur_mac = fh.read().strip().lower()
    except OSError:
        return None, ""
    if not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", cur_mac or ""):
        return None, ""
    cur_first = int(cur_mac.split(":")[0], 16)
    if cur_mac == "00:00:00:00:00:00" or (cur_first & 1):
        return None, ""
    try:
        with open(f"/sys/class/net/{iface_name}/addr_assign_type", encoding="utf-8") as fh:
            assign = fh.read().strip()
    except OSError:
        assign = ""
    ok, out, _ = run_cmd(["ethtool", "-P", iface_name], check=False, timeout=10)
    m = re.search(r"([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", out or "")
    _perm = m.group(0).lower() if (ok and m) else ""
    if (_perm and assign == "0" and _perm == cur_mac
            and (int(_perm.split(":")[0], 16) & 0x03) == 0):
        return f"PermanentMACAddress={_perm}", cur_mac
    return "", cur_mac


def _competing_network_files(iface_name, target_path):
    """Config yang benar-benar bisa preempt/bentrok dengan 10-eth0.network untuk iface ini."""
    import fnmatch as _fnm

    try:
        with open(f"/sys/class/net/{iface_name}/address", encoding="utf-8") as _mfh:
            _cur_mac = _mfh.read().strip().lower()
    except OSError:
        _cur_mac = ""

    def _is_masked_link(path):
        return os.path.islink(path) and os.readlink(path) == "/dev/null"

    def _parse_networkd_unit_with_dropins(main_path, unit_base):
        """(ok_read, names, macs, has_match, link_name) gabungan file utama + drop-in .d."""
        texts = []
        try:
            texts.append(_read_regular_text(main_path, allow_usrmerge=True))
        except OSError:
            return False, [], [], True, ""
        drop_confs = {}
        for dbase in net_dirs:
            for dp in sorted(glob.glob(f"{dbase}/{unit_base}.d/*.conf")):
                drop_confs.setdefault(os.path.basename(dp), dp)
        for _cb, dp in sorted(drop_confs.items()):
            if _is_masked_link(dp):
                continue
            try:
                texts.append(_read_regular_text(dp, allow_usrmerge=True))
            except OSError:
                return False, [], [], True, ""
        section = ""
        names, macs, has_match, link_name = [], [], False, ""
        for text in texts:
            section = ""
            for raw in text.splitlines():
                line = raw.strip()
                if line.startswith("[") and line.endswith("]"):
                    section = line[1:-1].strip().lower()
                    continue
                if not line or line.startswith(("#", ";")) or "=" not in line:
                    continue
                key, val = [x.strip() for x in line.split("=", 1)]
                klow = key.lower()
                if section == "match":
                    has_match = True
                    if klow in ("name", "originalname"):
                        if not val:
                            names.clear()
                        else:
                            names += val.split()
                    elif klow in ("macaddress", "permanentmacaddress"):
                        if not val:
                            macs.clear()
                        else:
                            macs += [v.lower() for v in val.split()]
                elif section == "link" and klow == "name":
                    link_name = val
        return True, names, macs, has_match, link_name

    def _glob_applies(patterns, value):
        pos = [p for p in patterns if not p.startswith("!")]
        neg = [p[1:] for p in patterns if p.startswith("!")]
        if any(_fnm.fnmatchcase(value, p) for p in neg):
            return False if not pos else None
        if pos:
            return True if any(_fnm.fnmatchcase(value, p) for p in pos) else (None if neg else False)
        return True

    def _match_applies_parsed(ok_read, names, macs, has_match):
        if not ok_read or not has_match:
            return True
        if names and _glob_applies(names, iface_name) is False:
            return False
        if macs:
            if not _cur_mac:
                return True
            if _glob_applies(macs, _cur_mac) is False:
                _perm_line, _ = _iface_mac(iface_name)
                if _perm_line and _perm_line.startswith("PermanentMACAddress="):
                    _pmac = _perm_line.split("=", 1)[1]
                    if _glob_applies(macs, _pmac) is False:
                        return False
                return True
        return True

    hits = []
    target_base = os.path.basename(target_path)
    net_dirs = ["/etc/systemd/network", "/run/systemd/network",
                "/usr/local/lib/systemd/network", "/usr/lib/systemd/network"]
    if os.path.exists("/lib/systemd/network") and not (
            os.path.islink("/lib") and os.readlink("/lib") in ("usr/lib", "/usr/lib")):
        net_dirs.append("/lib/systemd/network")
    seen_net_bases = set()
    for base in net_dirs:
        for path in sorted(glob.glob(base + "/*.network")):
            pbase = os.path.basename(path)
            if pbase in seen_net_bases:
                continue
            seen_net_bases.add(pbase)
            if _is_masked_link(path) or os.path.abspath(path) == os.path.abspath(target_path):
                continue
            if pbase < target_base:
                ok_r, nms, mcs, hm, _ln = _parse_networkd_unit_with_dropins(path, pbase)
                if _match_applies_parsed(ok_r, nms, mcs, hm):
                    hits.append(path)
        for drop_pat in (f"{base}/{target_base}.d/*.conf", f"{base}/-.network.d/*.conf"):
            for path in sorted(glob.glob(drop_pat)):
                if not _is_masked_link(path):
                    hits.append(path)
    for pat in ("/etc/netplan/*.yaml", "/etc/netplan/*.yml"):
        for path in sorted(glob.glob(pat)):
            if _is_masked_link(path):
                continue
            try:
                text = _read_regular_text(path)
            except OSError:
                hits.append(path)
                continue
            stripped_yaml = "\n".join(
                ln.split("#", 1)[0] for ln in text.splitlines()
                if not ln.lstrip().startswith("#")
            )
            np_pats = [m.group(1) for m in re.finditer(
                r'(?m)^\s*name\s*:\s*["\']?([^"\'#\s,]+)["\']?', stripped_yaml
            )]
            if (any(_fnm.fnmatchcase(iface_name, p) for p in np_pats)
                    or bool(re.search(r"(?<![A-Za-z0-9_-])" + re.escape(iface_name) + r"(?![A-Za-z0-9_-])", stripped_yaml))
                    or (_cur_mac and _cur_mac in stripped_yaml.lower())):
                hits.append(path)
    for pat in ("/etc/NetworkManager/system-connections/*", "/etc/network/interfaces.d/*"):
        for path in sorted(glob.glob(pat)):
            if _is_masked_link(path):
                continue
            try:
                text = _read_regular_text(path)
            except OSError:
                hits.append(path)
                continue
            if (bool(re.search(r"(?<![A-Za-z0-9_-])" + re.escape(iface_name) + r"(?![A-Za-z0-9_-])", text))
                    or (_cur_mac and _cur_mac in text.lower())):
                hits.append(path)
    for path in ("/etc/network/interfaces", "/etc/dhcpcd.conf"):
        if not os.path.lexists(path) or _is_masked_link(path):
            continue
        try:
            text = _read_regular_text(path)
        except OSError:
            hits.append(path)
            continue
        if re.search(r"(?m)^\s*(iface|interface)\s+" + re.escape(iface_name) + r"\b", text):
            hits.append(path)
    seen_link_bases = set()
    for base in net_dirs:
        for path in sorted(glob.glob(base + "/*.link")):
            lbase = os.path.basename(path)
            if lbase in seen_link_bases:
                continue
            seen_link_bases.add(lbase)
            if _is_masked_link(path):
                continue
            ok_r, nms, mcs, hm, link_name = _parse_networkd_unit_with_dropins(path, lbase)
            # File .link systemd (MACAddressPolicy=persistent, NamePolicy=keep kernel)
            # adalah konfigurasi layer-link yang sah; hanya blokir bila file .link
            # rusak/symlink atau me-rename interface (Name=<lain>).
            if not ok_r or (_match_applies_parsed(ok_r, nms, mcs, hm)
                            and link_name and link_name != iface_name):
                hits.append(path)
    return hits


def _verify_network(iface_name, expected_ip=None, expected_prefix=None,
                    expected_gateway=None, dhcp=False):
    """Verifikasi keras sesudah restart networkd; False = rollback."""
    ok, addr_out, _ = run_cmd(["ip", "-j", "addr", "show", "dev", iface_name],
                              check=False, timeout=10)
    if not ok:
        return False
    ok_r, route_out, _ = run_cmd(["ip", "-4", "-j", "route", "show", "default"],
                                 check=False, timeout=10)
    if not ok_r:
        return False
    try:
        ifaces = json.loads(addr_out)
        routes = json.loads(route_out)
    except (ValueError, TypeError):
        return False
    if not isinstance(ifaces, list) or len(ifaces) != 1:
        return False
    iface = ifaces[0]
    if iface.get("ifname") != iface_name:
        return False
    flags = iface.get("flags") or []
    if "UP" not in flags or "LOWER_UP" not in flags:
        return False
    if iface.get("operstate") not in ("UP", "UNKNOWN"):
        return False
    addrs = [a for a in (iface.get("addr_info") or [])
             if a.get("family") == "inet" and a.get("scope") == "global"]
    if dhcp:
        ip_ok = (bool(addrs)
                 and any(a.get("dynamic") is True
                         and not str(a.get("local", "")).startswith("169.254.")
                         for a in addrs)
                 and all(a.get("dynamic") is True for a in addrs))
    else:
        bad_flags = ("tentative", "dadfailed", "deprecated")
        ip_ok = (len(addrs) == 1
                 and addrs[0].get("local") == expected_ip
                 and (expected_prefix is None or addrs[0].get("prefixlen") == expected_prefix)
                 and addrs[0].get("dynamic") is not True
                 and not any(f in (addrs[0].get("flags") or []) for f in bad_flags)
                 and addrs[0].get("preferred_life_time") != 0)
    if not ip_ok or not isinstance(routes, list) or len(routes) != 1:
        return False
    route = routes[0]
    if route.get("dev") != iface_name or "linkdown" in (route.get("flags") or []):
        return False
    gw = route.get("gateway")
    if dhcp:
        return bool(gw) and route.get("protocol") == "dhcp"
    if gw != expected_gateway or route.get("protocol") == "dhcp":
        return False
    ok_g, get_out, _ = run_cmd(["ip", "-j", "route", "get", expected_gateway],
                               check=False, timeout=10)
    if not ok_g:
        return False
    try:
        got = json.loads(get_out)
    except (ValueError, TypeError):
        return False
    return (isinstance(got, list) and len(got) == 1
            and got[0].get("dev") == iface_name
            and got[0].get("prefsrc") == expected_ip)


def _apply_network_config(target_path, backup_path, content, label,
                          expected_ip=None, expected_gateway=None,
                          expected_prefix=None, dhcp=False,
                          iface_name=None, expected_dns=None):
    """Tulis config networkd ber-lock anti-race + rollback monotonik persisten + verifikasi."""
    if os.path.islink(target_path) or os.path.islink(backup_path):
        print("[ERROR] Config/backup network berupa symlink; perubahan DIBATALKAN.")
        return False
    iface_pre = iface_name or lan_iface()
    if not iface_pre or iface_pre != lan_iface():
        print("[ERROR] Interface LAN ber-carrier tunggal tidak ditemukan; perubahan network DIBATALKAN.")
        return False
    competing = _competing_network_files(iface_pre, target_path)
    if competing:
        print(f"[ERROR] File .network pesaing untuk {iface_pre}: {competing}; "
              "perubahan DIBATALKAN (config bisa ditimpa diam-diam).")
        return False
    _, enabled, _ = run_cmd(["systemctl", "is-enabled", "systemd-networkd"],
                            check=False, timeout=10)
    if enabled.strip() != "enabled":
        print("[ERROR] systemd-networkd tidak enabled saat boot; perubahan DIBATALKAN.")
        return False
    if expected_dns:
        _, res_act, _ = run_cmd(["systemctl", "is-active", "systemd-resolved"],
                                check=False, timeout=10)
        if res_act.strip() != "active":
            print("[ERROR] systemd-resolved tidak aktif (dibutuhkan untuk verifikasi DNS link); perubahan DIBATALKAN.")
            return False

    # Pegang lock_fd sepanjang backup -> schedule -> tulis target -> restart networkd
    # agar timer rollback / proses kedua TIDAK pernah balapan memotong di tengah!
    lock_fd = _rollback_lock()
    if lock_fd is None:
        print("[ERROR] Rollback/konfirmasi network lain sedang berjalan; perubahan DIBATALKAN.")
        return False
    ok_restart = False
    _schedule_t0 = _mono_now()
    try:
        if os.path.lexists(_NET_ROLLBACK_STATE):
            print("[ERROR] Rollback network sebelumnya masih pending; konfirmasi/tunggu dulu.")
            return False
        if os.path.lexists(target_path):
            try:
                _atomic_write_text(backup_path, _read_regular_text(target_path), mode=0o600)
                print(f"[INFO] Konfigurasi lama dibackup ke {backup_path}")
            except OSError as e:
                print(f"[ERROR] Backup config lama gagal: {e}; perubahan DIBATALKAN.")
                return False
        _schedule_t0 = _mono_now()
        unit = _schedule_network_rollback_locked(target_path, content)
        if not unit:
            print("[ERROR] Rollback otomatis gagal dijadwalkan; perubahan network DIBATALKAN.")
            return False
        print(f"[INFO] Rollback otomatis aktif {_NET_ROLLBACK_SECONDS} detik (deadline monotonik). "
              "Sesudah tersambung lagi WAJIB konfirmasi: network --confirm --yes")
        try:
            _safe_mkdirs(os.path.dirname(target_path))
            _atomic_write_text(target_path, content)
        except OSError as e:
            print(f"[ERROR] Gagal menulis konfigurasi networkd: {e}; rollback dijalankan.")
            os.close(lock_fd)
            lock_fd = None
            _rollback_network_now()
            return False
        _budget = _schedule_t0 + _NET_ROLLBACK_SECONDS - 45.0
        _restart_timeout = max(5.0, min(60.0, _budget - _mono_now()))
        ok_restart, _, _ = run_cmd(["systemctl", "restart", "systemd-networkd"],
                                   check=False, timeout=_restart_timeout)
    finally:
        if lock_fd is not None:
            os.close(lock_fd)

    _budget = _schedule_t0 + _NET_ROLLBACK_SECONDS - 45.0
    verified = False
    samples = 0
    _apply_deadline = min(_mono_now() + 75.0, _budget)
    if ok_restart and lan_iface() == iface_pre:
        while _mono_now() < _apply_deadline:
            if _verify_network(iface_pre, expected_ip, expected_prefix,
                               expected_gateway, dhcp=dhcp):
                samples += 1
                if samples >= 2:
                    verified = True
                    break
                time.sleep(min(3.0, max(0.0, _apply_deadline - _mono_now())))
                continue
            samples = 0
            time.sleep(1.0)
    if verified and not os.path.lexists(_NET_ROLLBACK_STATE):
        print("[ERROR] State rollback hilang (timer sudah jalan); tidak diklaim sukses.")
        verified = False
    if verified:
        _, ctl, _ = run_cmd(["networkctl", "status", iface_pre, "--no-pager"],
                            check=False, timeout=15)
        if f"Network File: {target_path}" not in ctl:
            print("[ERROR] networkctl tidak menunjukkan file target; rollback.")
            verified = False
        elif _competing_network_files(iface_pre, target_path):
            print("[ERROR] File .network pesaing muncul sesudah restart; rollback.")
            verified = False
        elif expected_dns:
            ok_dns, dns_out, _ = run_cmd(["resolvectl", "dns", iface_pre],
                                         check=False, timeout=15)
            _dns_lines = [ln.strip() for ln in dns_out.splitlines() if ln.strip()]
            _dns_tokens = []
            _dns_shape_ok = len(_dns_lines) == 1 and bool(re.match(
                r"Link \d+ \(" + re.escape(iface_pre) + r"\):", _dns_lines[0]))
            if _dns_shape_ok:
                _dns_tokens = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
                                         _dns_lines[0].split(":", 1)[1])
            if not ok_dns or not _dns_shape_ok or _dns_tokens != [expected_dns]:
                print("[ERROR] DNS efektif link tidak cocok; rollback.")
                verified = False
    if verified:
        try:
            st_now = _read_rollback_state()
            if _mono_now() + 10.0 >= st_now["deadline_mono"]:
                print("[ERROR] Sisa waktu konfirmasi terlalu mepet (<10 dtk); rollback demi mencegah putus mendadak.")
                verified = False
        except Exception:
            verified = False
    if not ok_restart or not verified:
        print("[ERROR] Network baru tidak terverifikasi; rollback ke config lama dijalankan sekarang.")
        _rollback_network_now()
        return False
    try:
        _remain = max(0, int(_read_rollback_state()["deadline_mono"] - _mono_now()))
    except Exception:
        _remain = 0
    print(f"[SUCCESS] {label} terverifikasi. Konfirmasi dalam {_remain} detik: network --confirm --yes")
    return True


def cmd_network(args):
    if args.count("--yes") > 1 or any(a.startswith("--yes=") for a in args):
        print("[ERROR] Flag --yes duplikat/tidak valid.")
        return 2
    has_yes = "--yes" in args
    modes = [a for a in args if a in ("--confirm", "--dhcp", "--static")]
    rest = [a for a in args if a not in ("--confirm", "--dhcp", "--static", "--yes")]
    if len(modes) > 1:
        print("[ERROR] Mode network konflik; pilih satu: --confirm/--dhcp/--static.")
        return 2
    if modes and modes[0] in ("--confirm", "--dhcp") and rest:
        print(f"[ERROR] Argumen tak dikenal untuk {modes[0]}: {rest}")
        return 2
    if not modes and args:
        print(f"[ERROR] Argumen network tak dikenal: {args}")
        return 2
    target_path = "/etc/systemd/network/10-eth0.network"
    backup_path = target_path + ".bak-swadaya"
    if modes != ["--confirm"]:
        print("=== NETWORK CONFIGURATION ===")
        _, ip_out, _ = run_cmd(["ip", "a"], check=False, timeout=5)
        print("--- Current IP Addresses ---")
        print(ip_out)
        _, route_out, _ = run_cmd(["ip", "route"], check=False, timeout=5)
        print("--- Current Routes ---")
        print(route_out)

    if modes == ["--confirm"]:
        if not os.path.lexists(_NET_ROLLBACK_STATE):
            print("[ERROR] Tidak ada rollback network yang menunggu konfirmasi.")
            return 1
        iface_name = lan_iface()
        if not iface_name or not _verify_network_any(iface_name):
            print("[ERROR] Network saat ini tidak terverifikasi; konfirmasi ditolak.")
            return 1
        if not check_env("Konfirmasi network (batalkan rollback)", require_yes=True, has_yes=has_yes):
            return _env_fail_code()
        if not _cancel_network_rollback():
            return 1
        print("[SUCCESS] Network dikonfirmasi, rollback otomatis dibatalkan terverifikasi.")
        return 0

    if modes == ["--dhcp"]:
        iface_name = lan_iface()
        if not iface_name:
            print("[ERROR] Interface LAN ber-carrier tunggal tidak ditemukan.")
            return 1
        mac_line, _mac = _iface_mac(iface_name)
        if mac_line is None:
            print("[ERROR] MAC interface tidak valid; DHCP dibatalkan.")
            return 1
        if not check_env("Kembalikan DHCP", require_yes=True, has_yes=has_yes):
            return _env_fail_code()
        if _cancel_networkd_if_nm():
            return 1
        content = "[Match]\nName=" + iface_name + "\n" + (mac_line + "\n" if mac_line else "") + "\n[Network]\nDHCP=yes\n"
        print("[INFO] Ditulis konfigurasi DHCP standar (backup lama tidak dipulihkan).")
        return 0 if _apply_network_config(target_path, backup_path, content,
                                          "Kembali ke DHCP", dhcp=True,
                                          iface_name=iface_name) else 1

    if modes == ["--static"]:
        if len(rest) != 3:
            print("[ERROR] Format: network --static <IP/CIDR> <Gateway> <DNS> --yes")
            return 2
        ip_addr, gateway, dns = rest
        try:
            iface = ipaddress.ip_interface(ip_addr)
            gw = ipaddress.ip_address(gateway)
            dns_ip = ipaddress.ip_address(dns)
            if iface.version != 4 or gw.version != 4 or dns_ip.version != 4:
                raise ValueError("hanya IPv4 yang didukung")
            if not (8 <= iface.network.prefixlen <= 30):
                raise ValueError(f"prefix /{iface.network.prefixlen} di luar 8-30")
            if iface.ip in (iface.network.network_address, iface.network.broadcast_address):
                raise ValueError("IP adalah alamat network/broadcast")
            if gw in (iface.network.network_address, iface.network.broadcast_address):
                raise ValueError("gateway adalah alamat network/broadcast")
            if iface.ip.is_loopback or iface.ip.is_link_local or iface.ip.is_multicast or iface.ip.is_unspecified:
                raise ValueError("IP loopback/link-local/multicast/unspecified ditolak")
            if gw not in iface.network:
                raise ValueError(f"gateway {gateway} di luar subnet {iface.network}")
            if iface.ip == gw:
                raise ValueError("IP STB sama dengan gateway")
            if dns_ip.is_loopback or dns_ip.is_link_local or dns_ip.is_multicast or dns_ip.is_unspecified:
                raise ValueError("DNS loopback/link-local/multicast/unspecified ditolak")
        except ValueError as e:
            print(f"[ERROR] Format IP statis tidak valid: {e}")
            return 1
        iface_name = lan_iface()
        if not iface_name:
            print("[ERROR] Interface LAN ber-carrier tunggal tidak ditemukan.")
            return 1
        mac_line, _mac = _iface_mac(iface_name)
        if mac_line is None:
            print("[ERROR] MAC interface tidak valid; statis dibatalkan.")
            return 1
        if not check_env("Set Static IP", require_yes=True, has_yes=has_yes):
            return _env_fail_code()
        if _cancel_networkd_if_nm():
            return 1
        networkd_conf = (
            "[Match]\nName=" + iface_name + "\n" + (mac_line + "\n" if mac_line else "")
            + f"\n[Network]\nAddress={iface.ip}/{iface.network.prefixlen}\nGateway={gw}\nDNS={dns_ip}\n"
        )
        print(f"[INFO] Menulis konfigurasi ke {target_path} (match {iface_name}+MAC persis)")
        if _apply_network_config(target_path, backup_path, networkd_conf,
                                 f"IP statis {ip_addr}", expected_ip=str(iface.ip),
                                 expected_gateway=str(gw),
                                 expected_prefix=iface.network.prefixlen,
                                 iface_name=iface_name, expected_dns=str(dns_ip)):
            print("[INFO] Kalau koneksi SSH putus, sambung lagi ke IP baru itu lalu konfirmasi.")
            return 0
        return 1
    return 0


def cmd_hostname(args):
    if args.count("--yes") > 1 or any(a.startswith("-") and a != "--yes" for a in args):
        print("[ERROR] Argumen hostname tidak valid.")
        return 2
    had_yes = "--yes" in args
    args = [a for a in args if a != "--yes"]
    if had_yes and len(args) != 1:
        print("[ERROR] Format: hostname <nama> --yes")
        return 2
    if len(args) < 1:
        print(f"Hostname saat ini: {platform.node()}")
        return 0
    new_host = args[0]
    if (len(args) != 1 or new_host.isdigit()
            or not re.fullmatch(r"[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", new_host)):
        print(f"[ERROR] Hostname tidak valid (RFC-1123, bukan angka semua): {new_host}")
        return 1
    if not check_env("Set Hostname", require_yes=True, has_yes=had_yes):
        return _env_fail_code()
    print(f"[INFO] Mengubah hostname menjadi: {new_host}")
    try:
        if os.path.islink("/etc/hostname") or os.path.islink("/etc/hosts"):
            print("[ERROR] /etc/hostname atau /etc/hosts berupa symlink; ditolak.")
            return 1
        old_hostname = _read_regular_text("/etc/hostname") if os.path.lexists("/etc/hostname") else None
        old_hosts = _read_regular_text("/etc/hosts") if os.path.lexists("/etc/hosts") else None
        _safe_write_text("/etc/hostname", new_host + "\n")
        lines = []
        replaced = False
        if old_hosts is not None:
            for line in old_hosts.splitlines(keepends=True):
                if re.match(r"127\.0\.1\.1(\s|$)", line):
                    if not replaced:
                        lines.append(f"127.0.1.1 {new_host}\n")
                        replaced = True
                else:
                    lines.append(line)
        if not replaced:
            if lines and not lines[-1].endswith("\n"):
                lines[-1] += "\n"
            lines.append(f"127.0.1.1 {new_host}\n")
        _safe_write_text("/etc/hosts", "".join(lines))
        ok, _, _ = run_cmd(["hostnamectl", "set-hostname", new_host], timeout=30)
        ok = ok and _read_regular_text("/etc/hostname").strip() == new_host
        ok2, out2, _ = run_cmd(["hostnamectl", "--static"], check=False, timeout=15)
        ok = ok and ok2 and out2.strip() == new_host
        if not ok:
            for _p, _old in (("/etc/hostname", old_hostname), ("/etc/hosts", old_hosts)):
                try:
                    if _old is None:
                        if os.path.lexists(_p) and not os.path.islink(_p):
                            os.unlink(_p)
                    else:
                        _safe_write_text(_p, _old)
                except OSError:
                    pass
        return 0 if report(ok, f"Hostname {new_host}") else 1
    except Exception as e:
        print(f"[ERROR] Gagal mengubah hostname: {e}")
        return 1


def _wait_ntp_sync(deadline_seconds=30):
    """True bila NTPSynchronized=yes dalam deadline total monotonik."""
    if (isinstance(deadline_seconds, bool)
            or not isinstance(deadline_seconds, (int, float))
            or not (0 < deadline_seconds <= 300)):
        return False
    _deadline = time.monotonic() + deadline_seconds
    while True:
        _remain = _deadline - time.monotonic()
        if _remain <= 0:
            return False
        ok, out, _ = run_cmd(
            ["timedatectl", "show", "--property=NTPSynchronized", "--value"],
            check=False, timeout=max(1.0, min(5.0, _remain)),
        )
        if ok and out.strip() == "yes":
            return True
        _remain = _deadline - time.monotonic()
        if _remain <= 0:
            return False
        time.sleep(min(2.0, _remain))


def cmd_timezone(args):
    if args.count("--yes") > 1 or any(a.startswith("-") and a != "--yes" for a in args):
        print("[ERROR] Argumen timezone tidak valid.")
        return 2
    had_yes = "--yes" in args
    args = [a for a in args if a != "--yes"]
    if len(args) > 1 or (had_yes and len(args) != 1):
        print("[ERROR] Format: timezone <zona> --yes")
        return 2
    if len(args) < 1:
        _, tz_out, _ = run_cmd(["timedatectl", "show", "--property=Timezone", "--value"],
                               check=False, timeout=15)
        print(f"Timezone saat ini: {tz_out}")
        return 0
    tz = args[0]
    zi_path = "/usr/share/zoneinfo/" + tz
    if (not re.fullmatch(r"[A-Za-z0-9_+\-]+(?:/[A-Za-z0-9_+\-]+)*", tz)
            or ".." in tz or not os.path.isfile(zi_path)):
        print(f"[ERROR] Zona waktu tidak dikenal: {tz}")
        return 2
    if not check_env("Set Timezone", require_yes=True, has_yes=had_yes):
        return _env_fail_code()
    ok, _, _ = run_cmd(["timedatectl", "set-timezone", tz], timeout=30)
    ok2, out2, _ = run_cmd(["timedatectl", "show", "--property=Timezone", "--value"],
                           check=False, timeout=15)
    lt_ok = False
    try:
        if os.path.islink("/etc/localtime"):
            lt_ok = os.path.realpath("/etc/localtime") == os.path.realpath(zi_path)
        elif os.path.isfile("/etc/localtime"):
            lt_ok = _read_regular_bytes("/etc/localtime", 262144) == _read_regular_bytes(zi_path, 262144)
    except OSError:
        lt_ok = False
    ok = ok and ok2 and out2.strip() == tz and lt_ok
    if not ok:
        return 0 if report(False, f"Timezone {tz}") else 1
    ok_ntp, ntp_out, _ = run_cmd(
        ["timedatectl", "show", "--property=NTP", "--value"],
        check=False, timeout=15,
    )
    if not ok_ntp or ntp_out.strip() != "yes":
        ok_set, _, _ = run_cmd(["timedatectl", "set-ntp", "true"], timeout=30)
        if not ok_set:
            print("[ERROR] Timezone terpasang tapi NTP gagal diaktifkan.")
            return 1
    if not _wait_ntp_sync(30):
        print("[ERROR] Timezone terpasang tapi jam belum sinkron NTP dalam 30 detik; periksa jaringan/NTP lalu ulangi.")
        return 1
    return 0 if report(True, f"Timezone {tz} + NTP sinkron") else 1


def cmd_ssh(args):
    if args.count("--yes") > 1 or args.count("--enable") > 1 or any(a not in ("--enable", "--yes") for a in args):
        print("[ERROR] Format: ssh [--enable --yes]")
        return 2
    had_yes = "--yes" in args
    if "--enable" in args:
        if not check_env("Enable SSH", require_yes=True, has_yes=had_yes):
            return _env_fail_code()
        ok, _, _ = run_cmd(["systemctl", "enable", "--now", "ssh"], timeout=60)
        ok = ok and _service_active_and_enabled("ssh")
        return 0 if report(ok, "SSH daemon") else 1
    if had_yes:
        print("[ERROR] --yes hanya berlaku bersama --enable.")
        return 2
    success, out, _ = run_cmd(["systemctl", "is-active", "ssh"], check=False, timeout=15)
    print(f"SSH Status: {out}")
    return 0 if success else 1


def cmd_update(has_yes=None):
    if not check_env("System Update/Upgrade", require_yes=True, has_yes=has_yes):
        return _env_fail_code()
    ks0, bs0 = _mutation_snapshots()
    if ks0 is None or bs0 is None:
        print("[ERROR] Snapshot kernel/boot tidak terverifikasi; update dibatalkan.")
        return 1
    print("[INFO] Melakukan apt update & upgrade...")
    ok1, _, _ = run_cmd(["apt-get", "-o", "APT::Update::Error-Mode=any", "update"], timeout=600)
    ok2 = (run_cmd(["apt-get", "upgrade", "-y",
                    "-o", "Dpkg::Options::=--force-confdef",
                    "-o", "Dpkg::Options::=--force-confold"], timeout=900)[0]
           if ok1 else False)
    ok3, audit, _ = run_cmd(["dpkg", "--audit"], check=False, timeout=60)
    ok = ok1 and ok2 and ok3 and not audit.strip()
    ks1, bs1 = _mutation_snapshots()
    if ks1 != ks0 or bs1 != bs0:
        print("[ERROR] Paket/file kernel/boot berubah atau tak terverifikasi selama upgrade!")
        ok = False
    ok_g, msg_g = _verify_board_and_usb()
    if not ok_g:
        print(f"[ERROR] Guard akhir gagal sesudah update: {msg_g}")
        ok = False
    if ok:
        _oku, _upg, _ = run_cmd(["apt", "list", "--upgradable"], check=False, timeout=60)
        if not _oku:
            print("[ERROR] Daftar paket upgradable tidak terverifikasi.")
            ok = False
        else:
            _kept = [ln for ln in _upg.splitlines() if "/" in ln and "Listing" not in ln]
            if _kept:
                print(f"[WARNING] Upgrade parsial, {len(_kept)} paket tertahan (pin kernel/boot):")
                for ln in _kept[:20]:
                    print("  " + ln)
                ok = False
    return 0 if report(ok, "Pembaruan sistem") else 1


def install_docker(has_yes=None):
    if not check_env("Install Docker", require_yes=True, has_yes=has_yes):
        return _env_fail_code()
    print("[INFO] Mengunduh+verifikasi skrip resmi Docker...")
    ok = run_verified_installer("https://get.docker.com")
    if ok:
        ok_e, _, _ = run_cmd(["systemctl", "enable", "--now", "docker"], check=False, timeout=60)
        ok_v, ver, _ = run_cmd(["docker", "--version"], check=False, timeout=30)
        ok = ok_e and ok_v and "Docker version" in ver and _service_active_and_enabled("docker")
        if not ok:
            print("[ERROR] Installer Docker selesai tapi docker/service tidak terverifikasi aktif+enabled.")
    ok_g, msg_g = _verify_board_and_usb()
    if not ok_g:
        print(f"[ERROR] Guard akhir gagal: {msg_g}")
        ok = False
    return 0 if report(ok, "Install Docker") else 1


def _udisks_masked():
    _ok, out, _ = run_cmd(["systemctl", "is-enabled", "udisks2.service"], check=False, timeout=30)
    _, active_out, _ = run_cmd(["systemctl", "is-active", "udisks2.service"], check=False, timeout=30)
    return out.strip() == "masked" and active_out.strip() in ("inactive", "failed")


def _mask_udisks_verified():
    ok, _, err = run_cmd(["systemctl", "mask", "--now", "udisks2.service"], check=False, timeout=60)
    if not ok or not _udisks_masked():
        print(f"[ERROR] udisks2 gagal di-mask/stop terverifikasi: {err}; CasaOS DIBATALKAN.")
        return False
    return True


def _casaos_emmc_preconditions():
    """Rule protect-emmc + SHA256 helper + eMMC bersih + blockdev RO + UDISKS_IGNORE terverifikasi."""
    rule = "/etc/udev/rules.d/99-swadaya-protect-emmc.rules"
    try:
        st = os.lstat(rule)
        if stat.S_ISLNK(st.st_mode) or st.st_uid != 0 or (st.st_mode & 0o022):
            print("[ERROR] Rule protect-emmc symlink/bukan milik root/writable.")
            return False
        lines = [ln.strip() for ln in _read_regular_text(rule).splitlines()
                 if ln.strip() and not ln.strip().startswith("#")]
    except OSError:
        print("[ERROR] Rule protect-emmc belum terpasang (swadaya_extras.py protect-emmc --yes).")
        return False
    _expected_rule = {
        'ACTION=="add|change", SUBSYSTEM=="block", KERNEL=="mmcblk*", ATTRS{type}=="MMC", ENV{UDISKS_IGNORE}="1"',
        'ACTION=="add|change", SUBSYSTEM=="block", KERNEL=="mmcblk*", RUN+="/usr/local/lib/swadaya/protect-emmc-one %k"',
    }
    if set(lines) != _expected_rule or len(lines) != 2:
        print("[ERROR] Rule protect-emmc tidak persis dua baris kanonis yang diharapkan.")
        return False
    helper = "/usr/local/lib/swadaya/protect-emmc-one"
    try:
        hst = os.lstat(helper)
        if stat.S_ISLNK(hst.st_mode) or hst.st_uid != 0 or (hst.st_mode & 0o022) or not (hst.st_mode & 0o100):
            print("[ERROR] Helper protect-emmc tidak valid/writable.")
            return False
        hbytes = _read_regular_bytes(helper, max_bytes=262144)
        svc_text = _read_regular_text("/etc/systemd/system/swadaya-protect-emmc.service")
    except OSError:
        print("[ERROR] Helper/service protect-emmc belum terpasang atau tidak terbaca.")
        return False
    if not hmac.compare_digest(hashlib.sha256(hbytes).hexdigest(), _PROTECT_HELPER_SHA256):
        print("[ERROR] Hash helper protect-emmc tidak cocok versi teraudit; jalankan ulang protect-emmc --yes.")
        return False
    if "--setrw" in svc_text:
        print("[ERROR] Service protect-emmc memuat --setrw; CasaOS DIBATALKAN.")
        return False
    _exec_lines = [ln.strip() for ln in svc_text.splitlines()
                   if ln.strip().startswith(("ExecStart=", "ExecStartPre=", "ExecStartPost="))]
    if _exec_lines != ["ExecStart=/usr/local/lib/swadaya/protect-emmc-one --all"]:
        print("[ERROR] ExecStart service protect-emmc tidak sesuai.")
        return False

    udev_conflict = _competing_emmc_udev_rule(rule)
    if udev_conflict:
        print(f"[ERROR] {udev_conflict}; CasaOS DIBATALKAN.")
        return False

    blocker = _fstab_emmc_blocker()
    if blocker:
        print(f"[ERROR] {blocker}; CasaOS DIBATALKAN.")
        return False
    _, svc_en, _ = run_cmd(["systemctl", "is-enabled", "swadaya-protect-emmc.service"],
                           check=False, timeout=15)
    if svc_en.strip() != "enabled":
        print("[ERROR] Service protect-emmc persisten belum enabled (reboot belum aman).")
        return False
    blocker = _emmc_mount_or_swap()
    if blocker:
        print(f"[ERROR] {blocker}; CasaOS DIBATALKAN.")
        return False
    ok_h, _, err_h = run_cmd([helper, "--all"], check=False, timeout=60)
    if not ok_h:
        print(f"[ERROR] Helper protect-emmc gagal mengunci eMMC: {err_h}; CasaOS DIBATALKAN.")
        return False
    devices = _emmc_devices()
    if not devices:
        print("[ERROR] eMMC internal tidak terdeteksi; CasaOS DIBATALKAN.")
        return False
    for devnum, kname in sorted(devices.items()):
        dev_p = f"/dev/{kname}"
        try:
            lst = os.lstat(dev_p)
        except OSError:
            print(f"[ERROR] Node {dev_p} tidak terbaca; CasaOS DIBATALKAN.")
            return False
        if (stat.S_ISLNK(lst.st_mode) or not stat.S_ISBLK(lst.st_mode)
                or f"{os.major(lst.st_rdev)}:{os.minor(lst.st_rdev)}" != devnum):
            print(f"[ERROR] Node {dev_p} bukan block device asli ({devnum}); CasaOS DIBATALKAN.")
            return False
        ok_ro, ro_out, _ = run_cmd(["blockdev", "--getro", dev_p], check=False, timeout=30)
        if not ok_ro or ro_out.strip() != "1":
            print(f"[ERROR] eMMC {kname} belum read-only terverifikasi; CasaOS DIBATALKAN.")
            return False
        ok_u, udev_out, _ = run_cmd(["udevadm", "info", "--query=property", f"--name={dev_p}"],
                                    check=False, timeout=30)
        if not ok_u or "UDISKS_IGNORE=1" not in udev_out.splitlines():
            print(f"[ERROR] UDISKS_IGNORE belum teraplikasi ke {kname}; CasaOS DIBATALKAN.")
            return False
    return True


def install_casaos(has_yes=None):
    print("[WARNING] CasaOS membutuhkan resource RAM yang besar.")
    print("[WARNING] Installer CasaOS bisa memasang NetworkManager yang bentrok dengan systemd-networkd/IP statis.")
    print("[WARNING] udisks2 sengaja tetap masked sesudah CasaOS; fitur storage CasaOS terbatas demi eMMC.")
    if not check_env("Install CasaOS", require_yes=True, has_yes=has_yes):
        return _env_fail_code()
    if not _casaos_emmc_preconditions():
        return 1
    if not _mask_udisks_verified():
        return 1
    if not _casaos_emmc_preconditions():
        return 1
    print("[INFO] Mengunduh+verifikasi installer CasaOS...")
    ok = run_verified_installer("https://get.casaos.io", shell="bash")
    if not _udisks_masked() and not _mask_udisks_verified():
        print("[ERROR] udisks2 gagal di-mask ulang sesudah CasaOS; periksa manual SEKARANG.")
        return 1
    if _unit_conflict("NetworkManager"):
        print("[WARNING] Installer mengaktifkan NetworkManager; mask ulang...")
        run_cmd(["systemctl", "mask", "--now", "NetworkManager"], check=False, timeout=60)
        if _unit_conflict("NetworkManager"):
            print("[ERROR] NetworkManager masih aktif/terjadwal; tidak diklaim sukses.")
            return 1
        run_cmd(["systemctl", "restart", "systemd-networkd"], check=False, timeout=60)
        ok = False
    if not _casaos_emmc_preconditions():
        print("[ERROR] Sesudah CasaOS prasyarat eMMC dilanggar installer; tidak diklaim sukses.")
        return 1
    if ok and not _service_active_and_enabled("casaos"):
        print("[ERROR] Installer CasaOS selesai tapi service casaos tidak aktif/enabled; tidak diklaim sukses.")
        ok = False
    ok_g, msg_g = _verify_board_and_usb()
    if not ok_g:
        print(f"[ERROR] Guard akhir gagal: {msg_g}")
        ok = False
    return 0 if report(ok, "Install CasaOS") else 1


def install_adguard(has_yes=None):
    if not check_env("Install AdGuard Home", require_yes=True, has_yes=has_yes):
        return _env_fail_code()
    conf_path = "/etc/systemd/resolved.conf.d/swadaya-adguard.conf"
    ag_bin_path = "/opt/AdGuardHome/AdGuardHome"
    if (os.path.islink("/opt") or os.path.islink("/opt/AdGuardHome")
            or os.path.islink(ag_bin_path)):
        print("[ERROR] Path /opt/AdGuardHome berupa symlink; AdGuard DIBATALKAN.")
        return 1
    ag_bin_existed = os.path.isfile(ag_bin_path)
    ok_aga, ag_act0, _ = run_cmd(["systemctl", "is-active", "AdGuardHome"], check=False, timeout=15)
    ag_was_active = (ok_aga and ag_act0.strip() == "active")
    ok_age, ag_en0, _ = run_cmd(["systemctl", "is-enabled", "AdGuardHome"], check=False, timeout=15)
    ag_was_enabled = (ok_age and ag_en0.strip() in ("enabled", "enabled-runtime"))
    try:
        conf_old = _read_regular_text(conf_path) if os.path.lexists(conf_path) else None
        if os.path.islink("/etc/resolv.conf"):
            resolv_state = ("link", os.readlink("/etc/resolv.conf"))
        elif os.path.lexists("/etc/resolv.conf"):
            resolv_state = ("file", _read_regular_text("/etc/resolv.conf"))
        else:
            resolv_state = ("absent", None)
        eff_resolv_old = _read_resolv_effective_text("/etc/resolv.conf")
    except OSError as e:
        print(f"[ERROR] Snapshot DNS gagal ({e}); AdGuard DIBATALKAN tanpa perubahan.")
        return 1

    ok_ss0, ss_out0, ss_err0 = run_cmd(["ss", "-tulnp"], check=False, timeout=15)
    if not ok_ss0 or "[TRUNCATED]" in ss_out0 or "[TRUNCATED]" in ss_err0:
        print("[ERROR] Port 53 tidak terverifikasi; AdGuard DIBATALKAN.")
        return 1
    _stub_was_listening = False
    _ag_was_dns53 = False
    for _pr, _ad, _procs in _ss_listeners(ss_out0, 53):
        if not _procs or not set(_procs) <= {"systemd-resolve", "AdGuardHome"}:
            print(f"[ERROR] Port 53 dipakai layanan lain/tak terverifikasi: {_pr} {_ad} {_procs}; AdGuard DIBATALKAN.")
            return 1
        if "systemd-resolve" in _procs:
            _stub_was_listening = True
        if "AdGuardHome" in _procs:
            _ag_was_dns53 = True

    dns_answered_before = _host_resolv_dns_answers(stub_disabled=False, per_server_deadline=4)
    _, res_out, _ = run_cmd(["systemctl", "is-active", "systemd-resolved"], check=False, timeout=15)
    _, res_en, _ = run_cmd(["systemctl", "is-enabled", "systemd-resolved"], check=False, timeout=15)
    res_was_active = (res_out.strip() == "active")
    res_managed = (res_was_active or res_en.strip() in ("enabled", "enabled-runtime", "static"))

    dns_changed = False
    ag_dns = False

    def _rollback_dns(stop_adguard=False):
        ok_rb = True
        try:
            if stop_adguard and not _ag_was_dns53:
                ok_pre, so_pre, se_pre = run_cmd(["ss", "-tulnp"], check=False, timeout=15)
                ag_now_53 = (
                    not ok_pre or "[TRUNCATED]" in so_pre or "[TRUNCATED]" in se_pre
                    or any("AdGuardHome" in _p for _, _, _p in _ss_listeners(so_pre, 53))
                )
                if not ag_was_active or ag_now_53:
                    if not run_cmd(["systemctl", "stop", "AdGuardHome"], check=False, timeout=30)[0]:
                        ok_rb = False
                    _, ag_act_rb, _ = run_cmd(["systemctl", "is-active", "AdGuardHome"], check=False, timeout=15)
                    if ag_act_rb.strip() not in ("inactive", "failed", "not-found", ""):
                        ok_rb = False
                if not ag_was_enabled:
                    run_cmd(["systemctl", "disable", "AdGuardHome"], check=False, timeout=30)
                    _, ag_en_rb, _ = run_cmd(["systemctl", "is-enabled", "AdGuardHome"], check=False, timeout=15)
                    if ag_en_rb.strip() in ("enabled", "enabled-runtime"):
                        ok_rb = False
                ok_sa, so_a, se_a = run_cmd(["ss", "-tulnp"], check=False, timeout=15)
                if (not ok_sa or "[TRUNCATED]" in so_a or "[TRUNCATED]" in se_a
                        or any("AdGuardHome" in _p for _, _, _p in _ss_listeners(so_a, 53))
                        or (not ag_was_active
                            and any("AdGuardHome" in _p for _, _, _p in _ss_listeners(so_a, 3000)))):
                    print("[ERROR] Rollback DNS: AdGuardHome masih aktif/menahan port.")
                    ok_rb = False
            if dns_changed:
                if conf_old is None:
                    if os.path.lexists(conf_path):
                        if os.path.islink(conf_path):
                            return False
                        os.unlink(conf_path)
                else:
                    _atomic_write_text(conf_path, conf_old)
            if dns_changed or stop_adguard:
                kind, val = resolv_state
                if kind == "link":
                    _safe_replace_symlink(val, "/etc/resolv.conf")
                elif kind == "file":
                    _safe_write_text("/etc/resolv.conf", val, allow_replace_symlink=True)
                elif os.path.lexists("/etc/resolv.conf"):
                    if os.path.isdir("/etc/resolv.conf") and not os.path.islink("/etc/resolv.conf"):
                        return False
                    os.unlink("/etc/resolv.conf")
                    if os.path.lexists("/etc/resolv.conf"):
                        return False
            if dns_changed:
                if res_was_active:
                    ok_r, _, _ = run_cmd(["systemctl", "restart", "systemd-resolved"], check=False, timeout=30)
                    if not ok_r:
                        print("[ERROR] Rollback DNS: systemd-resolved gagal restart.")
                        ok_rb = False
                else:
                    run_cmd(["systemctl", "stop", "systemd-resolved"], check=False, timeout=30)
                if _stub_was_listening:
                    ok_s, s_out, s_err = run_cmd(["ss", "-tulnp"], check=False, timeout=15)
                    if (not ok_s or "[TRUNCATED]" in s_out or "[TRUNCATED]" in s_err
                            or not any("systemd-resolve" in _p for _, _, _p in _ss_listeners(s_out, 53))):
                        print("[ERROR] Rollback DNS: stub systemd-resolved tidak kembali listen 53.")
                        ok_rb = False
            if (dns_changed or stop_adguard) and dns_answered_before:
                if not _host_resolv_dns_answers(stub_disabled=False, per_server_deadline=5):
                    print("[ERROR] Rollback DNS: resolv.conf host tidak menjawab query DNS.")
                    ok_rb = False
            if ok_rb and (dns_changed or stop_adguard):
                print("[INFO] Konfigurasi DNS dipulihkan (rollback).")
            return ok_rb
        except OSError as e:
            print(f"[ERROR] Rollback DNS gagal: {e}. Periksa /etc/resolv.conf manual.")
            return False

    if _stub_was_listening and not res_was_active:
        print("[ERROR] Stub systemd-resolve listen :53 tetapi service tidak active; AdGuard DIBATALKAN.")
        return 1
    if res_managed:
        print("[INFO] systemd-resolved: matikan DNSStubListener biar port 53 bebas buat AdGuard.")
        try:
            eff_has_stub = bool(
                re.search(r"(?m)^\s*nameserver\s+127\.0\.0\.53(?:\s|$)", eff_resolv_old)
            )
            stub_link = (
                resolv_state[0] == "link"
                and ("stub-resolv.conf" in resolv_state[1] or eff_has_stub)
            )
            stub_file = (resolv_state[0] == "file" and eff_has_stub)
            stub_absent = (resolv_state[0] == "absent")
            upstream_ns = []
            if stub_link or stub_file or stub_absent:
                up_text = _read_regular_text("/run/systemd/resolve/resolv.conf")
                upstream_ns = _extract_nonstub_nameservers(up_text)
                if not upstream_ns:
                    raise OSError("upstream DNS /run/systemd/resolve/resolv.conf tidak memiliki nameserver valid")
            _safe_mkdirs("/etc/systemd/resolved.conf.d")
            dns_changed = True
            _atomic_write_text(conf_path, "[Resolve]\nDNSStubListener=no\n")
            if stub_link or stub_absent:
                _safe_replace_symlink("/run/systemd/resolve/resolv.conf", "/etc/resolv.conf")
            elif stub_file:
                _new_resolv = re.sub(
                    r"(?m)^\s*nameserver\s+127\.0\.0\.53(?:\s.*)?$",
                    "\n".join(upstream_ns), resolv_state[1], count=1,
                )
                _new_resolv = re.sub(r"(?m)^\s*nameserver\s+127\.0\.0\.53(?:\s.*)?\n?", "", _new_resolv)
                _atomic_write_text("/etc/resolv.conf", _new_resolv)
            if res_was_active:
                ok_res, _, _ = run_cmd(["systemctl", "restart", "systemd-resolved"], check=False, timeout=30)
                if not ok_res:
                    raise OSError("systemd-resolved gagal restart")
            ok_ss1, ss_out1, ss_err1 = run_cmd(["ss", "-tulnp"], check=False, timeout=15)
            if (not ok_ss1 or "[TRUNCATED]" in ss_out1 or "[TRUNCATED]" in ss_err1
                    or any("systemd-resolve" in _p for _, _, _p in _ss_listeners(ss_out1, 53))):
                raise OSError("stub systemd-resolved masih listen 53")
            if stub_link or stub_file or stub_absent:
                cur_res = _read_resolv_effective_text("/etc/resolv.conf")
                if not _extract_nonstub_nameservers(cur_res):
                    raise OSError("resolv.conf kehilangan nameserver aktif sesudah mematikan stub")
        except OSError as e:
            print(f"[ERROR] Gagal atur systemd-resolved: {e}. AdGuard DIBATALKAN.")
            _rollback_dns()
            return 1

    if ag_bin_existed:
        print("[INFO] AdGuard Home sudah terpasang, lewati installer.")
        ok = True
    else:
        print("[INFO] Mengunduh+verifikasi installer resmi AdGuard Home...")
        ok = run_verified_installer(
            "https://raw.githubusercontent.com/AdguardTeam/AdGuardHome/master/scripts/install.sh",
            args=["-v"],
        )
    if ok:
        ok_en, _, _ = run_cmd(["systemctl", "enable", "--now", "AdGuardHome"], check=False, timeout=60)
        ok_ss2, ss_out2, ss_err2 = run_cmd(["ss", "-tulnp"], check=False, timeout=15)
        if not ok_en or not _service_active_and_enabled("AdGuardHome") or not ok_ss2 or "[TRUNCATED]" in ss_out2 or "[TRUNCATED]" in ss_err2:
            ok = False
        else:
            l53 = _ss_listeners(ss_out2, 53)
            l3000 = _ss_listeners(ss_out2, 3000)
            foreign53 = any(not _procs or set(_procs) != {"AdGuardHome"} for _, _, _procs in l53)
            protos53 = {_pr for _pr, _ad, _procs in l53 if set(_procs) == {"AdGuardHome"}}
            udp53_addrs = [_ad for _pr, _ad, _procs in l53 if _pr == "udp" and set(_procs) == {"AdGuardHome"}]
            ag_dns = (not foreign53 and protos53 == {"tcp", "udp"} and bool(udp53_addrs))
            wizard = any(_pr == "tcp" and set(_procs) == {"AdGuardHome"} for _pr, _ad, _procs in l3000)
            if foreign53 or not (ag_dns or wizard):
                print("[ERROR] AdGuardHome tidak aktif/listen eksklusif DNS 53 (UDP+TCP) atau wizard 3000; rollback DNS.")
                ok = False
            elif not ag_dns:
                try:
                    cur_res = _read_resolv_effective_text("/etc/resolv.conf")
                    if (not _extract_nonstub_nameservers(cur_res)
                            or not _host_resolv_dns_answers(stub_disabled=dns_changed, per_server_deadline=5)):
                        raise OSError("nameserver host tidak menjawab query DNS")
                except OSError:
                    print("[ERROR] DNS host tidak menjawab query selama wizard :3000; rollback DNS.")
                    ok = False
                else:
                    print("[INFO] AdGuardHome aktif di wizard :3000; selesaikan setup web agar DNS :53 jalan.")
            else:
                _targets = _dns_query_targets_from_addrs(udp53_addrs)
                if (not _targets
                        or not any(_dns_udp_query_ok(_t, 10) for _t in _targets[:3])
                        or not _host_resolv_dns_answers(stub_disabled=dns_changed, per_server_deadline=5)):
                    print("[ERROR] AdGuardHome listen 53 tapi query DNS/resolv.conf tidak dijawab valid; rollback DNS.")
                    ok = False
    if not ok:
        if not _rollback_dns(stop_adguard=True):
            print("[ERROR] Rollback DNS GAGAL; periksa /etc/resolv.conf manual SEKARANG.")
        report(False, "Install AdGuard Home")
        return 1
    if not ag_dns:
        print("[INFO] AdGuard terpasang tapi BELUM aktif sebagai DNS; selesaikan wizard :3000 lalu jalankan ulang.")
        return 1
    ok_g, msg_g = _verify_board_and_usb()
    if not ok_g:
        print(f"[ERROR] Guard akhir gagal: {msg_g}")
        return 1
    return 0 if report(True, "Install AdGuard Home") else 1


def install_tailscale(has_yes=None):
    if not check_env("Install Tailscale", require_yes=True, has_yes=has_yes):
        return _env_fail_code()
    print("[INFO] Mengunduh+verifikasi installer Tailscale...")
    ok = run_verified_installer("https://tailscale.com/install.sh")
    if ok:
        ok_e, _, _ = run_cmd(["systemctl", "enable", "--now", "tailscaled"], check=False, timeout=60)
        okv, ver, _ = run_cmd(["tailscale", "version"], check=False, timeout=30)
        ok = ok_e and okv and bool(ver.strip()) and _service_active_and_enabled("tailscaled")
    ok_g, msg_g = _verify_board_and_usb()
    if not ok_g:
        print(f"[ERROR] Guard akhir gagal: {msg_g}")
        ok = False
    return 0 if report(ok, "Install Tailscale") else 1


def _apt_install_verified(*pkgs):
    """apt-get update + install dengan snapshot kernel/boot sebelum & sesudah."""
    ks0, bs0 = _mutation_snapshots()
    if ks0 is None or bs0 is None:
        print("[ERROR] Snapshot kernel/boot tidak terverifikasi; apt dibatalkan.")
        return False
    if not run_cmd(["apt-get", "-o", "APT::Update::Error-Mode=any", "update"], timeout=600)[0]:
        return False
    ok, _, _ = run_cmd(
        ["apt-get", "install", "-y", "--no-install-recommends",
         "-o", "Dpkg::Options::=--force-confdef",
         "-o", "Dpkg::Options::=--force-confold", *pkgs],
        timeout=900,
    )
    ks1, bs1 = _mutation_snapshots()
    if ks1 != ks0 or bs1 != bs0:
        print("[ERROR] Paket/file kernel/boot berubah atau tak terverifikasi sesudah apt!")
        return False
    ok_g, msg_g = _verify_board_and_usb()
    if not ok_g:
        print(f"[ERROR] Guard USB/eMMC gagal sesudah apt: {msg_g}")
        return False
    return ok and _ensure_kernel_hold()


def install_samba(has_yes=None):
    if not check_env("Install Samba", require_yes=True, has_yes=has_yes):
        return _env_fail_code()
    ok = _apt_install_verified("samba")
    if ok:
        ok_e, _, _ = run_cmd(["systemctl", "enable", "--now", "smbd"], check=False, timeout=60)
        ok = ok_e and _service_active_and_enabled("smbd")
    return 0 if report(ok, "Install Samba") else 1


def install_syncthing(has_yes=None):
    if not check_env("Install Syncthing", require_yes=True, has_yes=has_yes):
        return _env_fail_code()
    ok = _apt_install_verified("syncthing")
    if ok:
        ok_e, _, _ = run_cmd(["systemctl", "enable", "--now", "syncthing@root"], check=False, timeout=60)
        ok = ok_e and _service_active_and_enabled("syncthing@root")
        if ok:
            print("[INFO] Syncthing jalan sebagai root (syncthing@root), GUI default 127.0.0.1:8384; akses via SSH tunnel.")
    return 0 if report(ok, "Install Syncthing") else 1


def install_jellyfin(has_yes=None):
    print("[WARNING] Jellyfin melakukan transcode video dapat membebani CPU S905Y4 & RAM 2GB.")
    print("[WARNING] Disarankan menggunakan mode Direct-Play murni tanpa transcode.")
    if not check_env("Install Jellyfin", require_yes=True, has_yes=has_yes):
        return _env_fail_code()
    if not _apt_install_verified("apt-transport-https", "gnupg"):
        report(False, "Install Jellyfin")
        return 1
    print("[INFO] Menambahkan repo Jellyfin (installer terverifikasi SHA256)...")
    ok = run_verified_installer("https://repo.jellyfin.org/install-debuntu.sh", shell="bash", args=["-y"])
    if ok:
        ok_e, _, _ = run_cmd(["systemctl", "enable", "--now", "jellyfin"], check=False, timeout=60)
        ok = ok_e and _service_active_and_enabled("jellyfin")
    return 0 if report(ok, "Install Jellyfin") else 1


def cmd_install(args):
    if args.count("--yes") > 1 or any(a.startswith("-") and a != "--yes" for a in args):
        print("[ERROR] Format: install <app> --yes")
        return 2
    has_yes = "--yes" in args
    args = [a for a in args if a != "--yes"]
    if len(args) > 1:
        print("[ERROR] Format: install <app> --yes")
        return 2
    if not args:
        print("Pilihan install: docker, casaos, adguard, tailscale, samba, syncthing, jellyfin")
        return 1
    target = args[0].lower()
    mapping = {
        "docker": install_docker,
        "casaos": install_casaos,
        "adguard": install_adguard,
        "tailscale": install_tailscale,
        "samba": install_samba,
        "syncthing": install_syncthing,
        "jellyfin": install_jellyfin,
    }
    if target in mapping:
        _rc = mapping[target](has_yes=has_yes)
        return _rc if isinstance(_rc, int) else 1
    print(f"[ERROR] Modul '{target}' tidak dikenal.")
    return 1


def cmd_services():
    print("=== SERVICES STATUS ===")
    svcs = ["docker", "AdGuardHome", "tailscaled", "ssh"]
    bad = 0
    for s in svcs:
        ok, out, _ = run_cmd(["systemctl", "is-active", s], check=False, timeout=15)
        print(f"Service {s:15}: {out}")
        if not ok or out.strip() != "active":
            bad += 1
    return 1 if bad else 0


def cmd_kernel_check():
    print("=== KERNEL RELEASE CHECK (devmfc) ===")
    url = "https://api.github.com/repos/devmfc/debian-on-amlogic/releases/latest"
    req = urllib.request.Request(url, headers={"User-Agent": "swadaya-config"})
    try:
        opener = urllib.request.build_opener(_HttpsOnlyRedirect)
        with opener.open(req, timeout=30) as resp:
            if resp.status != 200:
                print(f"[ERROR] GitHub API status {resp.status}")
                return 1
            data = json.loads(resp.read(1048576).decode("utf-8"))
            if not isinstance(data, dict) or not data.get("tag_name"):
                print("[ERROR] Respons GitHub API tidak valid/tanpa tag.")
                return 1
            print(f"Latest Release Tag : {data.get('tag_name')}")
            print(f"Release Name       : {data.get('name')}")
            print(f"Published At       : {data.get('published_at')}")
            print("[INFO] Ini hanya informasi. Fitur ini tidak melakukan auto-install kernel.")
            print("[INFO] Jaga eMMC agar tetap aman dan tidak tertimpa.")
            return 0
    except Exception as e:
        print(f"[ERROR] Gagal menghubungi GitHub API: {e}")
        return 1


def cmd_backup(has_yes=None):
    _all_targets = ["/etc/systemd/network", "/etc/hostname", "/etc/hosts", "/etc/ssh/sshd_config"]
    if any(os.path.islink(t) for t in _all_targets):
        print("[ERROR] Target backup berupa symlink; ditolak, tidak dilewati diam-diam.")
        return 1
    if not check_env("Backup Config", require_yes=True, has_yes=has_yes):
        return _env_fail_code()
    ok, res = _create_verified_backup_archive("/root", _all_targets)
    if not ok:
        print(f"[ERROR] Backup gagal: {res}")
        report(False, "Backup config")
        return 1
    report(True, "Backup config")
    print(f"[INFO] Backup tersimpan di {res}")
    return 0


def cmd_reboot(poweroff=False, has_yes=None):
    action = "Poweroff" if poweroff else "Reboot"
    if os.path.lexists(_NET_ROLLBACK_STATE):
        print(f"[ERROR] Rollback network masih pending; konfirmasi dulu (network --confirm --yes), {action.lower()} diblokir.")
        return 1
    if not check_env(action, require_yes=True, has_yes=has_yes):
        return _env_fail_code()
    lock_fd = _rollback_lock()
    if lock_fd is None:
        print(f"[ERROR] Operasi/rollback network sedang berjalan; {action.lower()} diblokir.")
        return 1
    try:
        if os.path.lexists(_NET_ROLLBACK_STATE):
            print(f"[ERROR] Rollback network masih pending; konfirmasi dulu (network --confirm --yes), {action.lower()} diblokir.")
            return 1
        cmd = ["poweroff"] if poweroff else ["reboot"]
        ok, _, _ = run_cmd(cmd, timeout=30)
        return 0 if ok else 1
    finally:
        os.close(lock_fd)


def cmd_selftest():
    print("=== SWADAYA CONFIG SELF-TEST ===")
    errors = 0

    def check(label, ok):
        nonlocal errors
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")
        if not ok:
            errors += 1

    check("arsitektur aarch64", platform.machine() in ("aarch64", "arm64"))
    check("root", is_root())
    check("direktori sistem milik root & mode aman", not _critical_dirs_blocker())
    check("boot.config tepat satu box kanonis", not _boot_config_box()[1])
    ok_hw, msg_hw = _verify_board_and_usb()
    check(f"board/USB/bootloader/eMMC/fstab ({msg_hw})", ok_hw)
    check("mountinfo terbaca", _parse_mountinfo() is not None)
    check("overlay super_options parser", _overlay_dirs("lowerdir=/a\\,/b,upperdir=/u,workdir=/w") == ("/u", "/w", ["/a,/b"]))
    check("loop/dm fail-closed", _underlying_emmc("7:999", {}) == "")
    check("clock monotonik tersedia", _mono_now() > 0)
    if errors:
        print(f"[ERROR] Self-test GAGAL: {errors} kegagalan.")
        return 1
    print("[SUCCESS] Self-test lolos semua pemeriksaan.")
    return 0


def menu_run(fn, *a, **kw):
    confirm = input("Eksekusi nyata (bukan dry-run)? Ketik YA: ").strip()
    if confirm != "YA":
        print("Dibatalkan.")
        return DRY_RUN_EXIT
    rc = fn(*a, **kw)
    return rc if isinstance(rc, int) else 1


def interactive_menu():
    last_rc = 0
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
        print("14. Konfirmasi Network (batalkan rollback otomatis)")
        print(" 0. Keluar")
        choice = input("Pilih menu [0-14]: ").strip()

        if choice == "1":
            last_rc = cmd_info()
        elif choice == "2":
            cmd_network([])
            mode = input("Set IP statis? [s=statis, d=DHCP, Enter=lewati]: ").strip().lower()
            if mode == "s":
                ip = input("IP/CIDR (contoh 192.168.100.50/24): ").strip()
                gw = input("Gateway (contoh 192.168.100.1): ").strip()
                dns = input("DNS (contoh 192.168.100.1): ").strip()
                if ip and gw and dns:
                    last_rc = menu_run(cmd_network, ["--static", ip, gw, dns, "--yes"])
            elif mode == "d":
                last_rc = menu_run(cmd_network, ["--dhcp", "--yes"])
        elif choice == "3":
            h = input("Masukkan hostname baru: ").strip()
            if h:
                last_rc = menu_run(cmd_hostname, [h, "--yes"])
        elif choice == "4":
            last_rc = menu_run(cmd_timezone, ["Asia/Jakarta", "--yes"])
        elif choice == "5":
            last_rc = menu_run(cmd_ssh, ["--enable", "--yes"])
        elif choice == "6":
            last_rc = menu_run(cmd_update, has_yes=True)
        elif choice == "7":
            print("Pilihan: docker, casaos, adguard, tailscale, samba, syncthing, jellyfin")
            app = input("Masukkan nama aplikasi: ").strip()
            if app:
                last_rc = menu_run(cmd_install, [app, "--yes"])
        elif choice == "8":
            last_rc = cmd_services()
        elif choice == "9":
            last_rc = cmd_kernel_check()
        elif choice == "10":
            last_rc = menu_run(cmd_backup, has_yes=True)
        elif choice == "11":
            last_rc = cmd_selftest()
        elif choice in ("12", "13"):
            last_rc = menu_run(cmd_reboot, choice == "13", has_yes=True)
        elif choice == "14":
            last_rc = menu_run(cmd_network, ["--confirm", "--yes"])
        elif choice == "0":
            print("Keluar. Terima kasih.")
            return last_rc
        else:
            print("Pilihan tidak valid.")
            last_rc = 2


def main():
    if len(sys.argv) < 2:
        if not sys.stdin.isatty():
            print("[ERROR] Tanpa argumen membutuhkan terminal interaktif (TTY). Lihat --help.", file=sys.stderr)
            sys.exit(2)
        return interactive_menu()

    subcmd = sys.argv[1].lower()
    args = sys.argv[2:]

    if subcmd in ("--help", "-h", "help"):
        print(f"Swadaya Config v{CONFIG_VERSION} - pengganti armbian-config buat B866F")
        print("Tanpa argumen: menu interaktif.")
        print("Perintah: info | network [--static IP/CIDR GW DNS | --dhcp | --confirm] | hostname <nama> |")
        print("          timezone <zona> | ssh [--enable] | update | install <app> |")
        print("          services | kernel-check | backup | self-test | reboot | poweroff")
        print("App: docker, casaos, adguard, tailscale, samba, syncthing, jellyfin")
        print("Eksekusi asli butuh root arm64 + --yes. Tanpa --yes = dry-run.")
        return 0
    if subcmd in ("info", "services", "kernel-check", "self-test") and args:
        print(f"[ERROR] {subcmd} tidak menerima argumen: {args}", file=sys.stderr)
        return 2
    if subcmd in ("update", "backup", "reboot", "poweroff") and args not in ([], ["--yes"]):
        print(f"[ERROR] {subcmd} hanya menerima --yes opsional: {args}", file=sys.stderr)
        return 2
    has_yes = "--yes" in args
    if subcmd == "info":
        return cmd_info()
    if subcmd == "network":
        return cmd_network(args)
    if subcmd == "hostname":
        return cmd_hostname(args)
    if subcmd == "timezone":
        return cmd_timezone(args)
    if subcmd == "ssh":
        return cmd_ssh(args)
    if subcmd == "update":
        return cmd_update(has_yes=has_yes)
    if subcmd == "install":
        return cmd_install(args)
    if subcmd == "services":
        return cmd_services()
    if subcmd == "kernel-check":
        return cmd_kernel_check()
    if subcmd == "backup":
        return cmd_backup(has_yes=has_yes)
    if subcmd == "reboot":
        return cmd_reboot(False, has_yes=has_yes)
    if subcmd == "poweroff":
        return cmd_reboot(True, has_yes=has_yes)
    if subcmd == "self-test":
        return cmd_selftest()
    print(f"Perintah tidak dikenal: {subcmd}", file=sys.stderr)
    print("Gunakan tanpa argumen untuk masuk menu interaktif.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    _rc = main()
    sys.exit(_rc if isinstance(_rc, int) else 1)

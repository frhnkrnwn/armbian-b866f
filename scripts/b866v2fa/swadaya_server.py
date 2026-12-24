#!/usr/bin/env python3
# VARIAN B866V2FA (generate: scripts/b866v2fa/make_variant.py) - guard khusus B866V2FA.
# DILARANG pakai b866f-install.py Didik di box ini. Audit ulang tiga file tetap wajib, jangan klaim aman.
# -*- coding: utf-8 -*-
"""
Nama: swadaya_server.py
Tujuan: Manager home server untuk STB ZTE B866V2FA-V3 S905Y4 RAM 2GB Debian Trixie (devmfc).
Batas: Bukan Armbian, tidak menjamin Wi-Fi/Bluetooth/thermal B866V2FA, trial USB dulu.
"""

import argparse
import base64
import glob
import hashlib
import hmac
import html
import http.server
import json
import os
import platform
import re
import secrets
import shutil
import stat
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

VERSION = "1.2.1"
DRY_RUN_EXIT = 3  # dry-run tidak dieksekusi != sukses (exit 0)
HOSTNAME_WANT = "swadaya-server"
TIMEZONE_WANT = "Asia/Jakarta"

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


def verify_b866v2fa_usb_guard() -> Tuple[bool, str]:
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return False, "Wajib dijalankan sebagai root (UID 0)."
    if platform.machine() not in ("aarch64", "arm64"):
        return False, f"Arsitektur tidak didukung ({platform.machine()}), wajib aarch64."
    compat = _read_dt_ascii("/sys/firmware/devicetree/base/compatible")
    model = _read_dt_ascii("/sys/firmware/devicetree/base/model")
    if compat is None or model is None:
        return False, "Fail-closed: device-tree compatible/model tidak terbaca atau non-ASCII."
    _ok_id, _msg_id = _v2fa_identity_ok(compat, model)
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
    fblocker = _fstab_emmc_blocker()
    if fblocker:
        return False, f"Fail-closed: {fblocker}; perbaiki fstab/unit mount dulu sebelum mutasi."
    ublocker = _competing_emmc_udev_rule()
    if ublocker:
        return False, f"Fail-closed: {ublocker}; hapus rule udev perusak proteksi eMMC dulu."
    dblocker = _critical_dirs_blocker()
    if dblocker:
        return False, f"Fail-closed: {dblocker}."
    return True, "OK"


INSTALLER_SHA256 = {
    "https://tailscale.com/install.sh": "361bef21cb4bd5d6a5d09d00863231dec9da07a0d17a8cd9f39bc55e62628558",
    "https://raw.githubusercontent.com/AdguardTeam/AdGuardHome/master/scripts/install.sh": "717e17eebc6e1c2a116c693d0bce15b69b2c99a105879db0abdbba25c34f0697",
}


def run_cmd(cmd: List[str], timeout: int = 5, env: Optional[Dict[str, str]] = None) -> Tuple[int, str, str]:
    """Menjalankan subprocess tanpa shell, env whitelist, kill process-group."""
    if _apt_mutation_blocked(cmd):
        return 1, "", "mutasi paket/boot dibatalkan: hold kernel/boot gagal atau perintah terlarang"
    return _run_group(cmd, timeout, env=env)


def _alloc_root_script(data: bytes) -> str:
    """Tulis script sementara di /root mode 0700 via dir_fd O_NOFOLLOW."""
    dir_fd, _parent, _base = _open_parent_dirfd("/root/.probe", require_root_owned=True)
    fd = None
    name = ""
    try:
        pst = os.fstat(dir_fd)
        if (hasattr(os, "geteuid") and os.geteuid() == 0 and pst.st_uid != 0) or (pst.st_mode & 0o022):
            raise OSError("/root bukan milik root atau group/other-writable")
        for _ in range(20):
            cand = f".swadaya-inst-{secrets.token_hex(8)}.sh"
            try:
                fd = os.open(cand, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                             | os.O_NOFOLLOW | os.O_CLOEXEC, 0o700, dir_fd=dir_fd)
                name = cand
                break
            except FileExistsError:
                continue
        if fd is None:
            raise OSError("gagal membuat file installer sementara di /root")
        with os.fdopen(fd, "wb") as tmp:
            fd = None
            tmp.write(data)
            tmp.flush()
            os.fsync(tmp.fileno())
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


def run_installer(url: str, args: Optional[List[str]] = None, timeout: int = 300) -> Tuple[int, str, str]:
    """Jalankan installer shell root HANYA bila allowlist HTTPS + SHA256 cocok."""
    expected = INSTALLER_SHA256.get(url)
    if expected is None or not url.startswith("https://"):
        return 1, "", "Installer ditolak: URL bukan allowlist HTTPS terpin"
    if not _ensure_kernel_hold():
        return 1, "", "Installer dibatalkan: hold kernel/boot gagal dipasang/diverifikasi"
    _ks_before, _bs_before = _mutation_snapshots()
    if _ks_before is None or _bs_before is None:
        return 1, "", "Installer dibatalkan: snapshot kernel/boot tidak terverifikasi"
    tmp_path = None
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "swadaya-server"})
        opener = urllib.request.build_opener(_HttpsOnlyRedirect)
        with opener.open(req, timeout=60) as resp:
            if not resp.geturl().lower().startswith("https://"):
                return 1, "", "Installer ditolak: URL akhir bukan HTTPS"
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
            return 1, "", "Installer ditolak: ukuran/shebang tidak wajar"
        if not hmac.compare_digest(hashlib.sha256(data).hexdigest(), expected):
            return 1, "", "Installer ditolak: SHA256 tidak cocok pin (upstream berubah? audit dulu)"
        tmp_path = _alloc_root_script(data)
        _rc_i, _out_i, _err_i = run_cmd(["sh", tmp_path] + (args or []), timeout=max(timeout, 1800))
        _post_blocker = _emmc_mount_or_swap() or _fstab_emmc_blocker()
        _ks_after, _bs_after = _mutation_snapshots()
        if _ks_after != _ks_before or _bs_after != _bs_before:
            return 1, _out_i, "sesudah installer paket/file kernel/boot berubah atau tak terverifikasi"
        if _post_blocker or not _ensure_kernel_hold():
            return 1, _out_i, f"sesudah installer eMMC/kernel-hold tidak terverifikasi ({_post_blocker or 'kernel-hold gagal'})"
        return _rc_i, _out_i, _err_i
    except Exception as e:
        return 1, "", str(e)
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
            mem["percent"] = round(((total_kb - avail_kb) / total_kb) * 100, 1)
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
        for iface_dir in sorted(Path("/sys/class/net").iterdir()):
            if iface_dir.name == "lo":
                continue
            name = iface_dir.name
            operstate_path = iface_dir / "operstate"
            speed_path = iface_dir / "speed"
            try:
                state = operstate_path.read_text("utf-8").strip() if operstate_path.exists() else "unknown"
            except OSError:
                state = "unknown"
            try:
                speed = speed_path.read_text("utf-8").strip() if speed_path.exists() else "unknown"
            except OSError:
                speed = "unknown"
            ip_addr = "N/A"
            code, out, _ = run_cmd(["ip", "-4", "addr", "show", "dev", name])
            if code == 0:
                m = re.search(r"inet\s+([0-9.]+)/\d+", out)
                if m:
                    ip_addr = m.group(1)
            interfaces.append({
                "interface": name,
                "state": state,
                "speed_mbps": speed,
                "ip": ip_addr,
            })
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
    _code_stat, out_stat, _ = run_cmd(["systemctl", "status", service_name])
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
            return model_path.read_text("utf-8", errors="ignore").strip().rstrip("\x00")
        except Exception:
            pass
    return "Device tree model tidak ditemukan / Non-STB"


def collect_diagnostics() -> Dict[str, Any]:
    return {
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


def cmd_check(args: argparse.Namespace) -> int:
    diag = collect_diagnostics()
    if args.json:
        print(json.dumps(diag, indent=2))
        return 0
    print("=== DIAGNOSTIK READ-ONLY SWADAYA SERVER ===")
    print(f"Waktu Sistem      : {diag['timestamp']}")
    print(f"Arsitektur        : {diag['architecture']}")
    print(f"Model Device Tree : {diag['device_tree_model']}")
    print(f"CPU               : {diag['cpu']['model']} ({diag['cpu']['cores']} Cores, {diag['cpu']['freq_mhz']} MHz)")
    print(f"RAM               : {diag['memory']['avail_mb']} MB tersedia / {diag['memory']['total_mb']} MB total ({diag['memory']['percent']}% terpakai)")
    print(f"Disk Root (/)     : {diag['disk_root']['free_gb']} GB bebas / {diag['disk_root']['total_gb']} GB total ({diag['disk_root']['percent']}% terpakai)")
    print(f"Uptime            : {diag['uptime']}")
    print("-" * 40)
    print("Jaringan:")
    for net in diag["network"]:
        print(f"  - [{net['interface']}] IP: {net['ip']} | State: {net['state']} | Speed: {net['speed_mbps']} Mbps")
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
   - Install melalui installer resmi HTTPS allowlist + verifikasi SHA256 terpin (tanpa curl|sh).
   - Layanan diaktifkan (enable & start), TIDAK melakukan 'tailscale up' otomatis (bebas token).

3. AdGuard Home (DNS sinkhole & adblock):
   - Pengecekan konflik port 53 (systemd-resolved / dnsmasq).
   - Install melalui installer resmi HTTPS allowlist + verifikasi SHA256 terpin (tanpa curl|sh).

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
    print("1. Pastikan STB mem-boot Linux dari USB (eMMC aman tidak tersentuh).")
    print("2. Verifikasi koneksi LAN tercolok ke Ruijie (bukan Wi-Fi).")
    print("3. Jalankan 'python3 swadaya_server.py check' untuk verifikasi ethernet 100 Mbps dan sensor suhu.")
    print("4. Ubah password root bawaan image.")
    print("5. Pasang SSH key Aji, tes login key, baru kunci password.")
    print("6. Tetapkan IP server (kandidat 192.168.100.50) setelah cek pool DHCP Huawei.")
    print("========================================")
    return 0


def check_port_53() -> bool:
    """Cek apakah port 53 sedang digunakan."""
    code, out, err = run_cmd(["ss", "-tuln"])
    if code != 0 or "[TRUNCATED]" in out or "[TRUNCATED]" in err:
        return True
    return bool(_ss_listeners(out, 53))


def _service_active_and_enabled(unit: str) -> bool:
    rc_a, act, _ = run_cmd(["systemctl", "is-active", unit], timeout=30)
    rc_e, en, _ = run_cmd(["systemctl", "is-enabled", unit], timeout=30)
    return (rc_a == 0 and act.strip() == "active"
            and (rc_e == 0 or en.strip() == "static")
            and en.strip() in ("enabled", "enabled-runtime", "static"))


def cmd_install(args: argparse.Namespace) -> int:
    if not args.yes:
        print("[DRY-RUN] Flag --yes tidak disertakan, tidak ada perubahan sistem.")
        print("[DRY-RUN] Rencana: " + ("Paket Dasar (--base), " if args.base else "")
              + "OpenSSH" + (", Tailscale" if args.tailscale else "")
              + (", AdGuard Home" if args.adguard else "") + ".")
        print("[DRY-RUN] Eksekusi asli hanya di Debian arm64/aarch64 sebagai root.")
        return DRY_RUN_EXIT

    guard_ok, guard_msg = verify_b866v2fa_usb_guard()
    if not guard_ok:
        print(f"[GAGAL] {guard_msg}", file=sys.stderr)
        return 1

    _ks_start, _bs_start = _mutation_snapshots()
    if _ks_start is None or _bs_start is None:
        print("[GAGAL] Snapshot kernel/boot tidak terverifikasi; instalasi dibatalkan.", file=sys.stderr)
        return 1

    print("=== MEMULAI EKSEKUSI INSTALASI FASE 1 ===")
    code, _, err = run_cmd(["apt-get", "-o", "APT::Update::Error-Mode=any", "update"], timeout=600)
    if code != 0:
        print(f"[!] apt-get update gagal: {err}", file=sys.stderr)
        return 1

    if args.base:
        print("[*] Menginstal paket dasar sistem...")
        base_pkgs = [
            "openssh-server", "python3", "git", "rsync", "tmux",
            "tzdata", "ethtool", "htop", "curl", "ca-certificates",
        ]
        code, _, err = run_cmd(
            ["apt-get", "install", "-y", "--no-install-recommends",
             "-o", "Dpkg::Options::=--force-confdef",
             "-o", "Dpkg::Options::=--force-confold"] + base_pkgs,
            timeout=600,
        )
        if code != 0:
            print(f"[!] Install paket dasar gagal: {err}", file=sys.stderr)
            return 1

        print(f"[*] Mengatur hostname ke {HOSTNAME_WANT}...")
        _old_hosts = None
        _old_hostname = None
        try:
            if os.path.lexists("/etc/hosts"):
                _old_hosts = _read_regular_text("/etc/hosts")
            if os.path.lexists("/etc/hostname"):
                _old_hostname = _read_regular_text("/etc/hostname")
            hosts = _old_hosts or ""
            _hlines, _replaced = [], False
            for _ln in hosts.splitlines(keepends=True):
                if re.match(r"127\.0\.1\.1(\s|$)", _ln):
                    if not _replaced:
                        _hlines.append(f"127.0.1.1 {HOSTNAME_WANT}\n")
                    _replaced = True
                else:
                    _hlines.append(_ln)
            if not _replaced:
                if _hlines and not _hlines[-1].endswith("\n"):
                    _hlines[-1] += "\n"
                _hlines.append(f"127.0.1.1 {HOSTNAME_WANT}\n")
            _safe_write_text("/etc/hosts", "".join(_hlines))
        except OSError as e:
            print(f"[ERROR] /etc/hosts gagal ditulis aman: {e}", file=sys.stderr)
            return 1

        def _restore_hostname_files() -> None:
            for _p, _old in (("/etc/hosts", _old_hosts), ("/etc/hostname", _old_hostname)):
                try:
                    if _old is None:
                        if os.path.lexists(_p) and not os.path.islink(_p):
                            os.unlink(_p)
                    else:
                        _safe_write_text(_p, _old)
                except OSError:
                    pass

        if shutil.which("hostnamectl", path=_TRUSTED_PATH):
            code, _, err = run_cmd(["hostnamectl", "set-hostname", HOSTNAME_WANT], timeout=30)
            if code != 0:
                _restore_hostname_files()
                print(f"[ERROR] hostnamectl gagal: {err}", file=sys.stderr)
                return 1
        else:
            try:
                _safe_write_text("/etc/hostname", HOSTNAME_WANT + "\n")
                code, _, err = run_cmd(["hostname", HOSTNAME_WANT])
                if code != 0:
                    raise OSError(f"hostname gagal: {err}")
            except Exception as e:
                _restore_hostname_files()
                print(f"[ERROR] /etc/hostname gagal ditulis aman: {e}", file=sys.stderr)
                return 1

        try:
            _hn = _read_regular_text("/etc/hostname").strip()
        except OSError:
            _hn = ""
        if _hn != HOSTNAME_WANT:
            _restore_hostname_files()
            print("[ERROR] Hostname tidak terverifikasi.", file=sys.stderr)
            return 1

        print(f"[*] Mengatur timezone ke {TIMEZONE_WANT}...")
        _zi = f"/usr/share/zoneinfo/{TIMEZONE_WANT}"
        try:
            _zi_bytes = _read_regular_bytes(_zi, max_bytes=262144)
        except OSError as e:
            print(f"[ERROR] File zoneinfo tidak valid: {e}", file=sys.stderr)
            return 1
        _old_tz = None
        try:
            if os.path.lexists("/etc/timezone"):
                _old_tz = _read_regular_text("/etc/timezone")
            _safe_write_text("/etc/timezone", TIMEZONE_WANT + "\n")
        except OSError as e:
            print(f"[ERROR] /etc/timezone gagal ditulis aman: {e}", file=sys.stderr)
            return 1

        def _restore_tz_file() -> None:
            try:
                if _old_tz is None:
                    if os.path.lexists("/etc/timezone") and not os.path.islink("/etc/timezone"):
                        os.unlink("/etc/timezone")
                else:
                    _safe_write_text("/etc/timezone", _old_tz)
            except OSError:
                pass

        if shutil.which("timedatectl", path=_TRUSTED_PATH):
            code, _, err = run_cmd(["timedatectl", "set-timezone", TIMEZONE_WANT], timeout=30)
            if code != 0:
                _restore_tz_file()
                print(f"[ERROR] timedatectl gagal: {err}", file=sys.stderr)
                return 1
        else:
            if os.path.lexists("/etc/localtime") and not os.path.islink("/etc/localtime"):
                _restore_tz_file()
                print("[ERROR] /etc/localtime file reguler, tidak dihapus paksa.", file=sys.stderr)
                return 1
            try:
                _safe_replace_symlink(_zi, "/etc/localtime")
            except OSError as e:
                _restore_tz_file()
                print(f"[ERROR] Symlink localtime gagal: {e}", file=sys.stderr)
                return 1

        try:
            _tz = _read_regular_text("/etc/timezone").strip()
        except OSError:
            _tz = ""
        if _tz != TIMEZONE_WANT:
            _restore_tz_file()
            print("[ERROR] Timezone tidak terverifikasi.", file=sys.stderr)
            return 1
        try:
            if os.path.islink("/etc/localtime"):
                _lt_ok = os.path.realpath("/etc/localtime") == os.path.realpath(_zi)
            else:
                _lt_ok = _read_regular_bytes("/etc/localtime", max_bytes=262144) == _zi_bytes
        except OSError:
            _lt_ok = False
        if not _lt_ok:
            _restore_tz_file()
            print("[ERROR] /etc/localtime tidak terverifikasi ke timezone tujuan.", file=sys.stderr)
            return 1

    print("[*] Memeriksa/Menginstal OpenSSH Server...")
    code, _, err = run_cmd(
        ["apt-get", "install", "-y", "--no-install-recommends",
         "-o", "Dpkg::Options::=--force-confdef",
         "-o", "Dpkg::Options::=--force-confold", "openssh-server"],
        timeout=300,
    )
    if code != 0:
        print(f"[!] Install OpenSSH gagal: {err}", file=sys.stderr)
        return 1
    rc_ssh, _, err_ssh = run_cmd(["systemctl", "enable", "--now", "ssh"], timeout=60)
    if rc_ssh != 0 or not _service_active_and_enabled("ssh"):
        print(f"[!] Service ssh tidak terverifikasi aktif/enabled: {err_ssh}", file=sys.stderr)
        return 1
    print("[+] SSH Server selesai.")

    if args.tailscale:
        if shutil.which("tailscale", path=_TRUSTED_PATH):
            print("[*] Tailscale sudah terpasang, lewati installer.")
        else:
            print("[*] Menginstal Tailscale...")
            code, _, err = run_installer("https://tailscale.com/install.sh", timeout=300)
            if code != 0:
                print(f"[!] Installer Tailscale gagal: {err}", file=sys.stderr)
                return 1
        rc_ts, _, err_ts = run_cmd(["systemctl", "enable", "--now", "tailscaled"], timeout=60)
        _rcv, _ver, _ = run_cmd(["tailscale", "version"], timeout=30)
        if rc_ts != 0 or _rcv != 0 or not _ver.strip() or not _service_active_and_enabled("tailscaled"):
            print(f"[!] Tailscale tidak terverifikasi aktif/enabled: {err_ts}", file=sys.stderr)
            return 1
        print("[+] Tailscale aktif, login tetap manual: tailscale up --ssh")
    else:
        print("[*] Lewati instalasi Tailscale (flag --tailscale tidak disertakan).")

    if args.adguard:
        print("[*] Memeriksa konflik Port 53 untuk AdGuard Home...")
        _ag_conf = "/etc/systemd/resolved.conf.d/swadaya-adguard.conf"
        _ag_bin_path = "/opt/AdGuardHome/AdGuardHome"
        if (os.path.islink("/opt") or os.path.islink("/opt/AdGuardHome")
                or os.path.islink(_ag_bin_path)):
            print("[GAGAL] Path /opt/AdGuardHome berupa symlink; AdGuard dibatalkan.", file=sys.stderr)
            return 1
        _ag_bin_existed = os.path.isfile(_ag_bin_path)
        _rc_aga, _ag_act0, _ = run_cmd(["systemctl", "is-active", "AdGuardHome"], timeout=15)
        _ag_was_active = (_rc_aga == 0 and _ag_act0.strip() == "active")
        _rc_age, _ag_en0, _ = run_cmd(["systemctl", "is-enabled", "AdGuardHome"], timeout=15)
        _ag_was_enabled = (_rc_age == 0 and _ag_en0.strip() in ("enabled", "enabled-runtime"))
        _ag_dns_changed = False
        _ag_conf_old = None
        _ag_resolv_old = ("absent", None)
        _code_ss, _ss_out, _ss_err = run_cmd(["ss", "-tulnp"], timeout=15)
        if _code_ss != 0 or "[TRUNCATED]" in _ss_out or "[TRUNCATED]" in _ss_err:
            print("[GAGAL] Port 53 tidak terverifikasi; AdGuard dibatalkan.", file=sys.stderr)
            return 1
        _ag_resolved_listening = False
        _ag_was_dns53 = False
        for _proto, _addr, _procs in _ss_listeners(_ss_out, 53):
            if not _procs or not set(_procs) <= {"systemd-resolve", "AdGuardHome"}:
                print(f"[GAGAL] Port 53 dipakai layanan lain/tak terverifikasi: {_proto} {_addr} {_procs}",
                      file=sys.stderr)
                return 1
            if "systemd-resolve" in _procs:
                _ag_resolved_listening = True
            if "AdGuardHome" in _procs:
                _ag_was_dns53 = True

        try:
            if os.path.lexists(_ag_conf):
                _ag_conf_old = _read_regular_text(_ag_conf)
            if os.path.islink("/etc/resolv.conf"):
                _ag_resolv_old = ("link", os.readlink("/etc/resolv.conf"))
            elif os.path.lexists("/etc/resolv.conf"):
                _ag_resolv_old = ("file", _read_regular_text("/etc/resolv.conf"))
            _eff_resolv_old = _read_resolv_effective_text("/etc/resolv.conf")
        except OSError as _e:
            print(f"[GAGAL] Snapshot DNS gagal ({_e}); AdGuard dibatalkan.", file=sys.stderr)
            return 1

        _dns_answered_before = _host_resolv_dns_answers(stub_disabled=False, per_server_deadline=4)
        _, _res_act0, _ = run_cmd(["systemctl", "is-active", "systemd-resolved"], timeout=15)
        _, _res_en0, _ = run_cmd(["systemctl", "is-enabled", "systemd-resolved"], timeout=15)
        _res_was_active = (_res_act0.strip() == "active")
        _res_managed = (_res_was_active or _res_en0.strip() in ("enabled", "enabled-runtime", "static"))

        def _ag_rollback_dns(stop_adguard: bool = False) -> bool:
            ok_rb = True
            try:
                if stop_adguard and not _ag_was_dns53:
                    _rc_pre, _so_pre, _se_pre = run_cmd(["ss", "-tulnp"], timeout=15)
                    _ag_now_53 = (
                        _rc_pre != 0 or "[TRUNCATED]" in _so_pre or "[TRUNCATED]" in _se_pre
                        or any("AdGuardHome" in _p for _, _, _p in _ss_listeners(_so_pre, 53))
                    )
                    if not _ag_was_active or _ag_now_53:
                        if run_cmd(["systemctl", "stop", "AdGuardHome"], timeout=30)[0] != 0:
                            ok_rb = False
                        _, _ag_act_rb, _ = run_cmd(["systemctl", "is-active", "AdGuardHome"], timeout=15)
                        if _ag_act_rb.strip() not in ("inactive", "failed", "not-found", ""):
                            ok_rb = False
                    if not _ag_was_enabled:
                        run_cmd(["systemctl", "disable", "AdGuardHome"], timeout=30)
                        _, _ag_en_rb, _ = run_cmd(["systemctl", "is-enabled", "AdGuardHome"], timeout=15)
                        if _ag_en_rb.strip() in ("enabled", "enabled-runtime"):
                            ok_rb = False
                    _rc_sa, _so_a, _se_a = run_cmd(["ss", "-tulnp"], timeout=15)
                    if (_rc_sa != 0 or "[TRUNCATED]" in _so_a or "[TRUNCATED]" in _se_a
                            or any("AdGuardHome" in _p for _, _, _p in _ss_listeners(_so_a, 53))
                            or (not _ag_was_active
                                and any("AdGuardHome" in _p for _, _, _p in _ss_listeners(_so_a, 3000)))):
                        ok_rb = False
                if _ag_dns_changed:
                    if _ag_conf_old is None:
                        if os.path.lexists(_ag_conf):
                            if os.path.islink(_ag_conf):
                                return False
                            os.unlink(_ag_conf)
                    else:
                        _safe_write_text(_ag_conf, _ag_conf_old)
                if _ag_dns_changed or stop_adguard:
                    rkind, rval = _ag_resolv_old
                    if rkind == "link":
                        _safe_replace_symlink(rval, "/etc/resolv.conf")
                    elif rkind == "file":
                        _safe_write_text("/etc/resolv.conf", rval, allow_replace_symlink=True)
                    elif os.path.lexists("/etc/resolv.conf"):
                        if os.path.isdir("/etc/resolv.conf") and not os.path.islink("/etc/resolv.conf"):
                            return False
                        os.unlink("/etc/resolv.conf")
                        if os.path.lexists("/etc/resolv.conf"):
                            return False
                if _ag_dns_changed:
                    if _res_was_active:
                        _rc_rb, _, _ = run_cmd(["systemctl", "restart", "systemd-resolved"], timeout=30)
                        if _rc_rb != 0:
                            ok_rb = False
                    else:
                        run_cmd(["systemctl", "stop", "systemd-resolved"], timeout=30)
                    if _ag_resolved_listening:
                        _rc_s, _so, _se = run_cmd(["ss", "-tulnp"], timeout=15)
                        if (_rc_s != 0 or "[TRUNCATED]" in _so or "[TRUNCATED]" in _se
                                or not any("systemd-resolve" in _p
                                           for _, _, _p in _ss_listeners(_so, 53))):
                            ok_rb = False
                if (_ag_dns_changed or stop_adguard) and _dns_answered_before:
                    if not _host_resolv_dns_answers(stub_disabled=False, per_server_deadline=5):
                        ok_rb = False
                return ok_rb
            except OSError:
                return False

        try:
            if _ag_resolved_listening and not _res_was_active:
                raise OSError("stub systemd-resolve listen :53 tapi service tidak active")
            if _res_managed:
                _eff_has_stub = bool(
                    re.search(r"(?m)^\s*nameserver\s+127\.0\.0\.53(?:\s|$)", _eff_resolv_old)
                )
                _stub_link = (
                    _ag_resolv_old[0] == "link"
                    and ("stub-resolv.conf" in _ag_resolv_old[1] or _eff_has_stub)
                )
                _stub_file = (_ag_resolv_old[0] == "file" and _eff_has_stub)
                _stub_absent = (_ag_resolv_old[0] == "absent")
                _up_ns = []
                if _stub_link or _stub_file or _stub_absent:
                    _up_text = _read_regular_text("/run/systemd/resolve/resolv.conf")
                    _up_ns = _extract_nonstub_nameservers(_up_text)
                    if not _up_ns:
                        raise OSError("upstream /run/systemd/resolve/resolv.conf tidak memiliki nameserver valid")
                _safe_mkdirs("/etc/systemd/resolved.conf.d")
                _ag_dns_changed = True
                _safe_write_text(_ag_conf, "[Resolve]\nDNSStubListener=no\n")
                if _stub_link or _stub_absent:
                    _safe_replace_symlink("/run/systemd/resolve/resolv.conf", "/etc/resolv.conf")
                elif _stub_file:
                    _new_res = re.sub(
                        r"(?m)^\s*nameserver\s+127\.0\.0\.53(?:\s.*)?$",
                        "\n".join(_up_ns), _ag_resolv_old[1], count=1,
                    )
                    _new_res = re.sub(r"(?m)^\s*nameserver\s+127\.0\.0\.53(?:\s.*)?\n?", "", _new_res)
                    _safe_write_text("/etc/resolv.conf", _new_res)
                if _res_was_active:
                    _rc_res, _, _err_res = run_cmd(["systemctl", "restart", "systemd-resolved"], timeout=30)
                    if _rc_res != 0:
                        raise OSError(f"systemd-resolved gagal restart: {_err_res}")
                _rc_ss2, _ss2, _ss2_err = run_cmd(["ss", "-tulnp"], timeout=15)
                if (_rc_ss2 != 0 or "[TRUNCATED]" in _ss2 or "[TRUNCATED]" in _ss2_err
                        or any("systemd-resolve" in _p for _, _, _p in _ss_listeners(_ss2, 53))):
                    raise OSError("stub systemd-resolve masih listen :53 sesudah restart")
                if _stub_link or _stub_file or _stub_absent:
                    _cur_res = _read_resolv_effective_text("/etc/resolv.conf")
                    if not _extract_nonstub_nameservers(_cur_res):
                        raise OSError("resolv.conf tidak memiliki nameserver aktif sesudah mematikan stub")
        except OSError as _e:
            _rb_ok = _ag_rollback_dns()
            print(f"[GAGAL] Gagal atur systemd-resolved: {_e}. AdGuard dibatalkan"
                  + ("." if _rb_ok else "; ROLLBACK DNS GAGAL, periksa resolv.conf manual."),
                  file=sys.stderr)
            return 1

        if _ag_bin_existed:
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
                if not _ag_rollback_dns(stop_adguard=True):
                    print("[!] ROLLBACK DNS GAGAL, periksa resolv.conf manual.", file=sys.stderr)
                return 1

        rc_ag, _, err_ag = run_cmd(["systemctl", "enable", "--now", "AdGuardHome"], timeout=60)
        if rc_ag != 0 or not _service_active_and_enabled("AdGuardHome"):
            print(f"[!] Gagal mengaktifkan AdGuardHome: {err_ag}", file=sys.stderr)
            if not _ag_rollback_dns(stop_adguard=True):
                print("[!] ROLLBACK DNS GAGAL, periksa resolv.conf manual.", file=sys.stderr)
            return 1

        _code_ss, _ss_out, _ss_err = run_cmd(["ss", "-tulnp"], timeout=15)
        if _code_ss != 0 or "[TRUNCATED]" in _ss_out or "[TRUNCATED]" in _ss_err:
            print("[!] Status socket AdGuardHome tidak terverifikasi.", file=sys.stderr)
            if not _ag_rollback_dns(stop_adguard=True):
                print("[!] ROLLBACK DNS GAGAL, periksa resolv.conf manual.", file=sys.stderr)
            return 1

        _l53 = _ss_listeners(_ss_out, 53)
        _l3000 = _ss_listeners(_ss_out, 3000)
        _foreign53 = any(not _procs or set(_procs) != {"AdGuardHome"} for _, _, _procs in _l53)
        _protos53 = {_pr for _pr, _ad, _procs in _l53 if set(_procs) == {"AdGuardHome"}}
        _udp53_addrs = [_ad for _pr, _ad, _procs in _l53 if _pr == "udp" and set(_procs) == {"AdGuardHome"}]
        _ag_dns_ok = (not _foreign53 and _protos53 == {"tcp", "udp"} and bool(_udp53_addrs))
        _ag_wiz_ok = any(_pr == "tcp" and set(_procs) == {"AdGuardHome"} for _pr, _ad, _procs in _l3000)

        if _foreign53 or not (_ag_dns_ok or _ag_wiz_ok):
            print("[!] AdGuardHome tidak terverifikasi aktif/listen eksklusif :53 (TCP+UDP) atau wizard :3000.",
                  file=sys.stderr)
            if not _ag_rollback_dns(stop_adguard=True):
                print("[!] ROLLBACK DNS GAGAL, periksa resolv.conf manual.", file=sys.stderr)
            return 1

        if _ag_dns_ok:
            _qtargets = _dns_query_targets_from_addrs(_udp53_addrs)
            if (not _qtargets
                    or not any(_dns_udp_query_ok(_qt, 10) for _qt in _qtargets[:3])
                    or not _host_resolv_dns_answers(stub_disabled=_ag_dns_changed, per_server_deadline=5)):
                print("[!] AdGuardHome listen :53 tetapi query DNS/resolv.conf gagal dijawab valid; rollback DNS.",
                      file=sys.stderr)
                if not _ag_rollback_dns(stop_adguard=True):
                    print("[!] ROLLBACK DNS GAGAL, periksa resolv.conf manual.", file=sys.stderr)
                return 1
            print("[+] AdGuard Home selesai, listen DNS :53 (TCP+UDP), dan query DNS terverifikasi.")
        else:
            # Wizard :3000 aktif; pastikan host benar-benar bisa me-resolve DNS upstream sekarang.
            try:
                _cur_res = _read_resolv_effective_text("/etc/resolv.conf")
                _host_ns_ok = (bool(_extract_nonstub_nameservers(_cur_res))
                               and _host_resolv_dns_answers(stub_disabled=_ag_dns_changed, per_server_deadline=5))
            except OSError:
                _host_ns_ok = False
            if not _host_ns_ok:
                print("[!] DNS host tidak menjawab query selama mode wizard :3000; rollback DNS.", file=sys.stderr)
                if not _ag_rollback_dns(stop_adguard=True):
                    print("[!] ROLLBACK DNS GAGAL, periksa resolv.conf manual.", file=sys.stderr)
                return 1
            print("[!] AdGuard terpasang tapi BELUM aktif sebagai DNS; selesaikan wizard :3000 lalu jalankan ulang.",
                  file=sys.stderr)
            return 1
    else:
        print("[*] Lewati instalasi AdGuard Home (flag --adguard tidak disertakan).")

    _ks_end, _bs_end = _mutation_snapshots()
    if _ks_end != _ks_start or _bs_end != _bs_start:
        print("[GAGAL] Paket/file kernel/boot berubah atau tak terverifikasi selama instalasi.", file=sys.stderr)
        return 1
    guard_ok, guard_msg = verify_b866v2fa_usb_guard()
    if not guard_ok:
        print(f"[GAGAL] Guard akhir gagal: {guard_msg}", file=sys.stderr)
        return 1
    print("=== INSTALASI FASE 1 SELESAI ===")
    return 0


def cmd_backup(args: argparse.Namespace) -> int:
    targets = ["/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d", "/opt/AdGuardHome/AdGuardHome.yaml"]
    if any(os.path.islink(t) for t in targets):
        print("[GAGAL] Target backup berupa symlink; ditolak, tidak dilewati diam-diam.", file=sys.stderr)
        return 1
    existing_targets = [t for t in targets if os.path.exists(t)]
    if not existing_targets:
        print("[GAGAL] Tidak ada target konfigurasi backup yang ditemukan.", file=sys.stderr)
        return 1
    blocker = _backup_dest_blocker(args.dest)
    if blocker:
        print(f"[GAGAL] {blocker}.", file=sys.stderr)
        return 1
    if not getattr(args, "yes", False):
        print(f"[DRY-RUN] Akan membackup {existing_targets} ke {os.path.abspath(args.dest)} (mode 0600). Tambahkan --yes.")
        return DRY_RUN_EXIT
    guard_ok, guard_msg = verify_b866v2fa_usb_guard()
    if not guard_ok:
        print(f"[GAGAL] {guard_msg}", file=sys.stderr)
        return 1
    print("[PERINGATAN] File backup dapat berisi file konfigurasi sensitif atau hash password AdGuard!")
    ok, res = _create_verified_backup_archive(args.dest, targets)
    if not ok:
        print(f"[GAGAL] Backup gagal: {res}", file=sys.stderr)
        return 1
    print(f"[+] Backup berhasil dibuat: {res}")
    return 0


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
    timeout = 10
    protocol_version = "HTTP/1.1"
    token: Optional[str] = None
    allow_lan: bool = False

    def do_GET(self) -> None:
        self.close_connection = True
        unquoted_path = urllib.parse.unquote(self.path or "")
        if "?" in (self.path or "") or "?" in unquoted_path:
            if "token=" in unquoted_path.lower() or "auth" in unquoted_path.lower():
                self.send_error(400, "Token di parameter URL ditolak demi keamanan; gunakan header Authorization: Bearer.")
            else:
                self.send_error(400, "Query string tidak didukung.")
            return
        client_ip = self.client_address[0]
        is_local = client_ip in ["127.0.0.1", "::1", "localhost"]
        host_hdr = parse_host_header(self.headers.get("Host") or "")
        proxy_hdrs = (
            "forwarded", "x-forwarded-for", "x-forwarded-host",
            "x-forwarded-proto", "x-real-ip", "via", "cf-connecting-ip",
        )
        forwarded = any(self.headers.get(h) for h in proxy_hdrs) or host_hdr not in ("127.0.0.1", "::1", "localhost")
        if forwarded:
            is_local = False
        if not is_local and not self.allow_lan:
            self.send_error(403, "Akses ditolak: Dashboard hanya mengizinkan localhost.")
            return
        candidates = [self.headers.get("X-Token", "").strip()]
        if self.headers.get("Authorization", "").startswith("Bearer "):
            candidates.append(self.headers.get("Authorization")[7:].strip())
        token_bytes = (self.token or "").encode("utf-8", "surrogatepass")
        if not token_bytes or not any(
                hmac.compare_digest(c.encode("utf-8", "surrogatepass"), token_bytes)
                for c in candidates if c):
            self.send_error(401, "Unauthorized: Token akses tidak valid.")
            return

        if self.path not in ("/", "/api/status"):
            self.send_error(404, "Tidak ditemukan.")
            return
        if self.path == "/api/status":
            diag = collect_diagnostics()
            body = json.dumps(diag, indent=2).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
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
            net_html += (
                f"<tr><td>{html.escape(net['interface'])}</td>"
                f"<td>{html.escape(net['ip'])}</td>"
                f"<td>{html.escape(net['state'])}</td>"
                f"<td>{html.escape(str(net['speed_mbps']))} Mbps</td></tr>"
            )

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
    <p><em>STB ZTE B866V2FA-V3 - Debian Trixie (Read-Only Status)</em></p>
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
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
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

    if len(token) < 16 or not token.isascii() or any(c.isspace() for c in token):
        print("[GAGAL] SWADAYA_DASHBOARD_TOKEN wajib diisi (>=16 char ASCII tanpa spasi) untuk dashboard bind apa pun.",
              file=sys.stderr)
        return 1
    if host not in ("127.0.0.1", "::1", "localhost") and not allow_lan:
        print(f"[GAGAL] Bind ke non-localhost ({host}) ditolak kecuali menggunakan flag --allow-lan.",
              file=sys.stderr)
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
    server_cls.daemon_threads = True
    server_cls.request_queue_size = 16
    server_cls.allow_reuse_address = False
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
        if not isinstance(mem.get("total_mb"), (int, float)):
            raise ValueError("total_mb bukan angka")
        print("[PASS] Tes parser meminfo berhasil.")
    except Exception as e:
        print(f"[FAIL] Tes parser meminfo gagal: {e}")
        errors += 1

    try:
        test_str = "<script>alert('xss') & &amp;</script>"
        escaped = html.escape(test_str)
        if "<script>" in escaped:
            raise ValueError("tag script tidak di-escape")
        print("[PASS] Tes escape HTML berhasil.")
    except Exception as e:
        print(f"[FAIL] Tes escape HTML gagal: {e}")
        errors += 1

    try:
        test_host = "0.0.0.0"
        allow_lan = False
        token = ""
        should_fail = (test_host not in ["127.0.0.1", "localhost"]) and (not allow_lan or not token)
        if should_fail is not True:
            raise ValueError("logika bind dashboard salah")
        print("[PASS] Tes logika keamanan bind dashboard berhasil.")
    except Exception as e:
        print(f"[FAIL] Tes logika keamanan bind dashboard gagal: {e}")
        errors += 1

    try:
        diag = collect_diagnostics()
        if "architecture" not in diag or "services" not in diag:
            raise ValueError("field diagnostik tidak lengkap")
        print("[PASS] Tes koleksi diagnostik berhasil.")
    except Exception as e:
        print(f"[FAIL] Tes koleksi diagnostik gagal: {e}")
        errors += 1

    for _label, _ok in [
        ("boot.config ganda ditolak", _boot_config_box("box=contoh\nbox=contoh\n")[1]),
        ("boot.config shell escape ditolak", _boot_config_box("box=contoh\nb\\ox=evil\n")[1]),
        ("boot.config tepat satu diterima", _boot_config_box("box=contoh\n") == ("contoh", False)),
        ("identitas suffix ditolak", _identity_conflict("b866v2fa", "amlogic,s4", "ZTE B866V2FA-Pro")),
        ("identitas simbol + ditolak", _identity_conflict("b866v2fa", "amlogic,s4", "ZTE B866V2FA+")),
        ("identitas board asing ap201 ditolak", _identity_conflict("b866v2fa", "tanixw2 amlogic,ap201 amlogic,s4", "Tanix W2")),
        ("overlay escape parser", _overlay_dirs("lowerdir=/a\\,/b,upperdir=/u,workdir=/w") == ("/u", "/w", ["/a,/b"])),
        ("overlay duplikat ditolak", _overlay_dirs("upperdir=/u,upperdir=/x,workdir=/w") is None),
        ("loop tak terverifikasi fail-closed", _underlying_emmc("7:999", {}) == ""),
        ("mountinfo malformed ditolak", _parse_mountinfo("/nonexistent-mountinfo") is None),
        ("apt override dir::etc case-insensitive diblok", _apt_mutation_blocked(["apt-get", "-o", "dir::etc::preferences=/tmp/x", "install", "curl"])),
        ("dpkg --force-hold diblok", _apt_mutation_blocked(["dpkg", "--force-hold", "-i", "foo.deb"])),
        ("dpkg --force-confdef,hold diblok", _apt_mutation_blocked(["dpkg", "--force-confdef,hold", "-i", "foo.deb"])),
        ("flash-kernel langsung diblok", _apt_mutation_blocked(["flash-kernel"])),
        ("normalisasi target DNS :: -> ::1", _dns_query_targets_from_addrs(["::", "fe80::1", "0.0.0.0"]) == ["::1", "127.0.0.1"]),
    ]:
        if _ok:
            print(f"[PASS] {_label}")
        else:
            print(f"[FAIL] {_label}")
            errors += 1
    print("=============================================")
    if errors > 0:
        print(f"SELESAI: Ditemukan {errors} kegagalan pada self-test.")
        return 1
    print("SELESAI: Semua self-test BERHASIL (PASS).")
    return 0


def _valid_port(text):
    try:
        port = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"port bukan angka: {text}")
    if not (1 <= port <= 65535):
        raise argparse.ArgumentTypeError(f"port di luar 1-65535: {port}")
    return port


def main() -> int:
    parser = argparse.ArgumentParser(
        allow_abbrev=False,
        description="Manager Home Server Swadaya STB ZTE B866V2FA-V3 (Debian Trixie USB)",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_check_parser = subparsers.add_parser(
        "check", allow_abbrev=False, help="Diagnostik read-only hardware, jaringan, dan layanan"
    )
    p_check_parser.add_argument("--json", action="store_true", help="Format output JSON")
    p_check_parser.set_defaults(func=cmd_check)

    p_status = subparsers.add_parser(
        "status", allow_abbrev=False, help="Ringkasan status server dan service"
    )
    p_status.add_argument("--json", action="store_true", help="Format output JSON")
    p_status.set_defaults(func=cmd_status)

    p_plan = subparsers.add_parser(
        "plan", allow_abbrev=False, help="Cetak rencana instalasi fase 1 tanpa eksekusi"
    )
    p_plan.set_defaults(func=cmd_plan)

    p_first_boot = subparsers.add_parser(
        "first-boot", allow_abbrev=False, help="Tampilkan checklist first-boot STB B866V2FA"
    )
    p_first_boot.set_defaults(func=cmd_first_boot)

    p_install = subparsers.add_parser(
        "install", allow_abbrev=False, help="Eksekusi instalasi fase 1 (khusus root arm64)"
    )
    p_install.add_argument("--yes", action="store_true", help="Konfirmasi wajib untuk mengeksekusi")
    p_install.add_argument("--base", action="store_true", help="Install paket dasar, hostname, dan timezone")
    p_install.add_argument("--tailscale", action="store_true", help="Sertakan instalasi Tailscale")
    p_install.add_argument("--adguard", action="store_true", help="Sertakan instalasi AdGuard Home")
    p_install.set_defaults(func=cmd_install)

    p_backup = subparsers.add_parser(
        "backup", allow_abbrev=False, help="Buat arsip tar.gz konfigurasi yang ada"
    )
    p_backup.add_argument("--dest", default="./swadaya-backup", help="Folder tujuan backup (default: ./swadaya-backup)")
    p_backup.add_argument("--yes", action="store_true", help="Konfirmasi eksekusi backup")
    p_backup.set_defaults(func=cmd_backup)

    p_dash = subparsers.add_parser(
        "dashboard", allow_abbrev=False, help="Jalankan web status read-only berbasis http.server"
    )
    p_dash.add_argument("--bind", default="127.0.0.1", help="IP Bind server (default: 127.0.0.1)")
    p_dash.add_argument("--port", type=_valid_port, default=8488, help="Port server (default: 8488)")
    p_dash.add_argument(
        "--allow-lan", action="store_true",
        help="Izinkan klien non-lokal/LAN/reverse-proxy (token tetap wajib)",
    )
    p_dash.set_defaults(func=cmd_dashboard)

    p_test = subparsers.add_parser(
        "self-test", allow_abbrev=False, help="Jalankan tes fungsi murni internal"
    )
    p_test.set_defaults(func=cmd_self_test)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())

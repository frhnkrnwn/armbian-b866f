#!/usr/bin/env python3
"""Generate varian B866V2FA dari script B866F (sumber tunggal di scripts/).

Guard dibalik fail-closed: wajib identitas B866V2FA (compatible/model
device-tree ATAU baris aktif box=b866v2fa di /boot/boot.config), tolak
B866F/model asing, wajib amlogic,s4 + root USB (cek root ada di tiap script;
extras ditambah cek root USB di sini). Installer Didik b866f-install.py
TETAP dilarang di V2FA dan tidak ikut varian ini.
Jalankan ulang tiap script B866F berubah; hasil di folder ini ikut di-commit.
"""
import pathlib, re, sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
OUT = pathlib.Path(__file__).resolve().parent
FILES = ["swadaya_server.py", "swadaya_config.py", "swadaya_extras.py"]

HELPER = '''
def _active_box():
    """Nilai box= aktif (bukan komentar) dari /boot/boot.config, '' bila tidak ada."""
    for line in _boot_config_text().splitlines():
        line = line.strip()
        if line.startswith("box="):
            return line[4:].strip().lower()
    return ""

def _is_b866f_only(*texts):
    """True bila identitas menunjuk B866F (bukan B866V2FA)."""
    norm = re.sub(r"[-_\\s]+", "", " ".join(texts).lower())
    return "b866f" in norm.replace("b866v2fa", "")

def _is_foreign_model(*texts):
    norm = re.sub(r"[-_\\s]+", "", " ".join(texts).lower())
    return any(t in norm for t in ("hg680p", "b860h", "dv8910", "mesongxl", "gxlp212"))

def _v2fa_identity_ok(compat, model):
    """(ok, pesan): wajib V2FA, tolak B866F/asing. Fail-closed."""
    box = _active_box()
    if _is_b866f_only(compat, model, box) or _is_foreign_model(compat, model, box):
        return False, "Fail-closed: terdeteksi B866F/model asing; script khusus B866V2FA ditolak."
    if not (_is_b866v2fa(compat, model) or box == "b866v2fa"):
        return False, "Fail-closed: identitas B866V2FA tidak terkonfirmasi (compat/model/box aktif); ditolak."
    return True, "OK"
'''

def transform(name, src):
    # Header varian
    src = src.replace("#!/usr/bin/env python3\n",
        "#!/usr/bin/env python3\n# VARIAN B866V2FA (generate: scripts/b866v2fa/make_variant.py) - guard khusus B866V2FA.\n"
        "# DILARANG pakai b866f-install.py Didik di box ini. Belum audit Gemini Carbon High terpisah.\n", 1)
    # Sisipkan helper sesudah _boot_config_text
    anchor = re.search(r"(def _boot_config_text\(\).*?\n(?:.*\n)*?    except OSError:\n        return \"\"\n)", src)
    assert anchor, f"{name}: _boot_config_text tidak ketemu"
    src = src[:anchor.end()] + HELPER + src[anchor.end():]
    # Balik guard penolakan V2FA -> wajib V2FA
    pat_return = re.compile(
        r'    if _is_b866v2fa\(compat, model, _boot_config_text\(\)\):\n'
        r'        return False, "Fail-closed: terdeteksi B866V2FA[^"]*"\n')
    pat_exit = re.compile(
        r'        if _is_b866v2fa\(compat, model, _boot_config_text\(\)\):\n'
        r'            sys\.exit\("\[ERROR\] Fail-closed: terdeteksi B866V2FA[^"]*"\)\n')
    if pat_return.search(src):
        src = pat_return.sub(
            '    _ok_id, _msg_id = _v2fa_identity_ok(compat, model)\n'
            '    if not _ok_id:\n        return False, _msg_id\n', src)
    elif pat_exit.search(src):
        src = pat_exit.sub(
            '        _ok_id, _msg_id = _v2fa_identity_ok(compat, model)\n'
            '        if not _ok_id:\n            sys.exit("[ERROR] " + _msg_id)\n'
            '        _root = root_device()\n'
            '        if not _root.startswith("/dev/sd") or "mmcblk" in _root:\n'
            '            sys.exit(f"[ERROR] Fail-closed: Rootfs bukan USB ({_root}); mutasi ditolak demi keamanan eMMC.")\n', src)
    else:
        raise SystemExit(f"{name}: pola guard V2FA tidak ketemu, transformasi batal")
    # Label model (hanya teks tampil, bukan logika)
    src = src.replace("ZTE B866F v1.1", "ZTE B866V2FA-V3").replace("ZT-B866F", "ZT-B866V2FA")
    src = src.replace("STB B866F", "STB B866V2FA").replace("(B866F)", "(B866V2FA)")
    src = src.replace("buat B866F", "buat B866V2FA").replace("khusus B866F", "khusus B866V2FA")
    assert "khusus B866F ditolak" not in src
    return src

for name in FILES:
    out = transform(name, (ROOT / "scripts" / name).read_text())
    (OUT / name).write_text(out)
    print(f"{name}: {len(out.splitlines())} baris -> scripts/b866v2fa/{name}")
print("OK - BELUM audit Gemini Carbon High terpisah, jangan klaim aman.")

#!/bin/bash
# Rakit image B866F dari devmfc Debian Trixie: patch boot.config box=b866f + tanam swadaya_server.py
# Butuh: curl, xz, python3+pyfatfs (venv), 7z buat verifikasi. Jalan di Linux/VM, bukan di STB.
set -euo pipefail
if [ "$(uname -m)" = "aarch64" ] && [ -e /sys/firmware/devicetree/base/compatible ]; then
    echo "GAGAL: Jangan jalankan build-image.sh langsung di atas STB live!" >&2
    exit 1
fi
URL="https://github.com/devmfc/debian-on-amlogic/releases/download/v6.18.64/Devmfc_Debian-Trixie_6.18.64-meson64_Minimal-26.11.22.img.xz"
EXPECTED_XZ_SHA256="${DEVMFC_XZ_SHA256:-}"
mkdir -p build && cd build
[ -f devmfc.img.xz ] || curl -L --fail --connect-timeout 20 --max-time 900 -o devmfc.img.xz "$URL"
if [ -n "$EXPECTED_XZ_SHA256" ]; then
    echo "${EXPECTED_XZ_SHA256}  devmfc.img.xz" | sha256sum -c -
else
    xz -t devmfc.img.xz
fi
[ -f devmfc.img ] || xz -dk devmfc.img.xz
read -r FAT_START FAT_COUNT < <(python3 - <<'PY'
import struct
mbr = open("devmfc.img", "rb").read(512)
assert mbr[510:512] == b"\x55\xaa", "MBR signature tidak valid"
entry = mbr[446:462]
ptype, lba_start, lba_count = entry[4], struct.unpack("<I", entry[8:12])[0], struct.unpack("<I", entry[12:16])[0]
assert ptype in (0x0b, 0x0c, 0x0e) and lba_start > 0 and lba_count > 0, f"Partisi 1 bukan FAT32 (type={hex(ptype)})"
print(lba_start, lba_count)
PY
)
dd if=devmfc.img of=boot.fat bs=512 skip="$FAT_START" count="$FAT_COUNT" status=none
cp boot.fat boot-patched.fat
python3 -m venv .venv && .venv/bin/pip install -q pyfatfs 'setuptools<81'
mkdir -p x/box-config
7z x -y -ox boot.fat boot.config >/dev/null
sed -i 's/\r$//' x/boot.config
sed -i -E 's/^box=/#box=/' x/boot.config
if grep -q '^#box=s905y4_generic' x/boot.config; then
    sed -i '0,/^#box=s905y4_generic/s//box=b866f/' x/boot.config
else
    printf '\nbox=b866f\n' >> x/boot.config
fi
[ "$(grep -Ec '^box=' x/boot.config)" -eq 1 ] && grep -qx 'box=b866f' x/boot.config
! grep -Eiq 'b866v2|v2fa' x/boot.config ../board/box-b866f.config ../board/box-b866f_t95.config
cp ../board/box-b866f.config x/box-config/box-b866f.config
cp ../board/box-b866f_t95.config x/box-config/box-b866f_t95.config
sed -i 's/\r$//' x/box-config/box-b866f.config x/box-config/box-b866f_t95.config
cp ../scripts/swadaya_server.py ../scripts/swadaya_config.py ../scripts/swadaya_extras.py x/
.venv/bin/python - <<'PY'
from pyfatfs.PyFatFS import PyFatFS
import pathlib
fs=PyFatFS("boot-patched.fat")
# Hook U-Boot B866F fatload aml_autoscript: wajib ada, boot.scr/u-boot.ext saja tidak cukup.
assert fs.exists("/aml_autoscript"), "aml_autoscript tidak ditemukan di FAT! Hook boot USB B866F tidak akan jalan."
# DTB ap201 (box=b866f) + t95w2 (fallback box=b866f_t95) wajib ada di FAT dan magic FDT valid.
for dtb_name in ("meson-s4-s905w2-ap201.dtb", "meson-s4-s905y4-t95w2.dtb"):
    hits=[f"/{d}/amlogic/{dtb_name}" for d in fs.listdir("/") if d.startswith("dtb-") and fs.exists(f"/{d}/amlogic/{dtb_name}")]
    assert hits, f"DTB {dtb_name} tidak ditemukan di FAT (/dtb-*/amlogic/)!"
    for p in hits:
        with fs.open(p,"rb") as fh: magic=fh.read(4)
        assert magic == b"\xd0\x0d\xfe\xed", f"Magic FDT DTB {p} tidak valid: {magic.hex()} (harus d00dfeed)"
if not fs.exists("/box-config"):
    fs.makedir("/box-config")
for src,dst in [("x/boot.config","/boot.config"),("x/box-config/box-b866f.config","/box-config/box-b866f.config"),("x/box-config/box-b866f_t95.config","/box-config/box-b866f_t95.config"),("x/swadaya_server.py","/swadaya_server.py"),("x/swadaya_config.py","/swadaya_config.py"),("x/swadaya_extras.py","/swadaya_extras.py")]:
    if fs.exists(dst): fs.remove(dst)  # pyfatfs wb di file lama bisa korup (FREE_CLUSTER)
    with fs.open(dst,"wb") as f: f.write(pathlib.Path(src).read_bytes())
fs.close()
PY
cp devmfc.img b866f-server.img
dd if=boot-patched.fat of=b866f-server.img bs=512 seek="$FAT_START" conv=notrunc status=none
xz -6 -c b866f-server.img > ../b866f-server-debian-trixie-6.18.64.img.xz
xz -t ../b866f-server-debian-trixie-6.18.64.img.xz
sha256sum ../b866f-server-debian-trixie-6.18.64.img.xz

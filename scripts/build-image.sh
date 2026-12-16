#!/bin/bash
# Rakit image B866F dari devmfc Debian Trixie: patch boot.config box=b866f + tanam swadaya_server.py
# Butuh: curl, xz, python3+pyfatfs (venv), 7z buat verifikasi. Jalan di Linux/VM, bukan di STB.
set -euo pipefail
URL="https://github.com/devmfc/debian-on-amlogic/releases/download/v6.18.64/Devmfc_Debian-Trixie_6.18.64-meson64_Minimal-26.11.22.img.xz"
mkdir -p build && cd build
[ -f devmfc.img.xz ] || curl -L --fail -o devmfc.img.xz "$URL"
[ -f devmfc.img ] || xz -dk devmfc.img.xz
dd if=devmfc.img of=boot.fat bs=512 skip=32768 count=524288 status=none
cp boot.fat boot-patched.fat
python3 -m venv .venv && .venv/bin/pip install -q pyfatfs 'setuptools<81'
mkdir -p x/box-config
7z x -y -ox boot.fat boot.config >/dev/null
sed -i 's/^#box=s905y4_generic/box=b866f/' x/boot.config
cp ../board/box-b866f.config x/box-config/box-b866f.config
cp ../board/box-b866f_t95.config x/box-config/box-b866f_t95.config
cp ../scripts/swadaya_server.py ../scripts/swadaya_config.py ../scripts/swadaya_extras.py x/
.venv/bin/python - <<'PY'
from pyfatfs.PyFatFS import PyFatFS
import pathlib
fs=PyFatFS("boot-patched.fat")
for src,dst in [("x/boot.config","/boot.config"),("x/box-config/box-b866f.config","/box-config/box-b866f.config"),("x/box-config/box-b866f_t95.config","/box-config/box-b866f_t95.config"),("x/swadaya_server.py","/swadaya_server.py"),("x/swadaya_config.py","/swadaya_config.py"),("x/swadaya_extras.py","/swadaya_extras.py")]:
    if fs.exists(dst): fs.remove(dst)  # pyfatfs wb di file lama bisa korup (FREE_CLUSTER)
    with fs.open(dst,"wb") as f: f.write(pathlib.Path(src).read_bytes())
fs.close()
PY
cp devmfc.img b866f-server.img
dd if=boot-patched.fat of=b866f-server.img bs=512 seek=32768 conv=notrunc status=none
xz -6 -c b866f-server.img > ../b866f-server-debian-trixie-6.18.64.img.xz
xz -t ../b866f-server-debian-trixie-6.18.64.img.xz
sha256sum ../b866f-server-debian-trixie-6.18.64.img.xz

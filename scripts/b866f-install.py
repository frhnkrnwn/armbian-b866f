#!/usr/bin/env python3
"""
b866f-install.py : pasang hook "boot dari USB" di env U-Boot ZTE B866F lewat ADB.

Syarat:
  - Android di B866F sudah root (Magisk/su) dan ADB aktif (USB atau jaringan).
  - PC punya `adb` dan Python 3.

Pemakaian:
  python3 b866f-install.py [-s SERIAL]            pasang hook (env asli dibackup dulu)
  python3 b866f-install.py [-s SERIAL] --restore BACKUP.img   kembalikan env asli
  python3 b866f-install.py [-s SERIAL] --status   lihat apakah hook sudah terpasang

Setelah hook terpasang, setiap boot U-Boot mencari file `aml_autoscript` di
flashdisk (partisi 1, FAT32). Kalau ada -> boot Armbian. Kalau flashdisk
dicabut -> Android boot seperti biasa.
"""
import argparse, os, struct, subprocess, sys, time, zlib

ENV_SIZE = 0x10000          # U-Boot B866F: 2 salinan env @0x0 dan @0x10000, masing-masing 64 KiB
TMP = "/data/local/tmp"
USBTRY = ('setenv bootargs ${bootargs} b866f=pre; if usb start 0; then setenv bootargs ${bootargs} b866f=usb0; '
          'else if usb start 1; then setenv bootargs ${bootargs} b866f=usb1; fi; fi; usb info; '
          'if fatload usb 0 ${loadaddr_kernel} aml_autoscript; then setenv bootargs ${bootargs} b866f=fat; '
          'autoscr ${loadaddr_kernel}; else if fatload usb 0:1 ${loadaddr_kernel} aml_autoscript; then '
          'setenv bootargs ${bootargs} b866f=fat01; autoscr ${loadaddr_kernel}; fi; fi;')
HOOK = b"run b866f_usbtry;"


def adb(args, *cmd, check=True, binary=False):
    full = ["adb"] + (["-s", args.serial] if args.serial else []) + list(cmd)
    r = subprocess.run(full, capture_output=True)
    if check and r.returncode != 0:
        sys.exit(f"GAGAL: {' '.join(full)}\n{r.stderr.decode(errors='replace')}")
    return r.stdout if binary else r.stdout.decode(errors="replace").replace("\r", "")


def su(args, cmd):
    return adb(args, "shell", f"su -c '{cmd}'")


def parse_env(blk):
    crc = struct.unpack("<I", blk[:4])[0]
    if zlib.crc32(blk[4:]) & 0xffffffff != crc:
        return None
    kv = [x for x in bytes(blk[4:]).split(b"\0") if x]
    return dict(x.split(b"=", 1) for x in kv if b"=" in x)


def build_env(env):
    data = b"\0".join(k + b"=" + v for k, v in env.items()) + b"\0\0"
    if len(data) > ENV_SIZE - 4:
        sys.exit("GAGAL: env terlalu besar")
    data = data.ljust(ENV_SIZE - 4, b"\0")
    return struct.pack("<I", zlib.crc32(data) & 0xffffffff) + data


def read_env(args, out):
    su(args, f"dd if=/dev/block/env of={TMP}/b866f_env.img bs=64k count=2 2>/dev/null; chmod 644 {TMP}/b866f_env.img")
    adb(args, "pull", f"{TMP}/b866f_env.img", out)
    d = open(out, "rb").read()
    if len(d) != 2 * ENV_SIZE:
        sys.exit(f"GAGAL: ukuran env {len(d)} (harus {2 * ENV_SIZE})")
    return d


def write_env(args, path):
    adb(args, "push", path, f"{TMP}/b866f_env_new.img")
    su(args, f"dd if={TMP}/b866f_env_new.img of=/dev/block/env bs=64k conv=fsync 2>/dev/null; sync")


def check_device(args):
    if "uid=0" not in su(args, "id"):
        sys.exit("GAGAL: tidak dapat root (su). Pastikan Android sudah di-root dan izinkan 'Shell' di Magisk.")
    plat = adb(args, "shell", "getprop ro.board.platform").strip()
    if plat != "s4":
        sys.exit(f"GAGAL: platform '{plat}', bukan Amlogic S4 (S905Y4). Installer ini khusus ZTE B866F.")
    # GUARD MODEL (tambahan Swadaya): platform s4 saja tidak cukup, B866V2FA juga s4.
    ident = " ".join(adb(args, "shell", f"getprop {p}").strip() for p in
                     ("ro.product.model", "ro.product.device", "ro.product.name",
                      "ro.build.product", "ro.boot.hardware")).upper()
    if "B866V2" in ident or "V2FA" in ident:
        sys.exit(f"GAGAL: terdeteksi B866V2FA ({ident}). Installer hook B866F DILARANG di B866V2FA.")
    if "B866F" not in ident:
        sys.exit(f"GAGAL: model tidak terkonfirmasi B866F ({ident}). Dibatalkan demi keamanan, "
                 "cek manual dulu sebelum lanjut.")
    if "/dev/block/env" not in su(args, "ls /dev/block/env"):
        sys.exit("GAGAL: partisi /dev/block/env tidak ditemukan")


def main():
    ap = argparse.ArgumentParser(description="Pasang hook boot USB Armbian di ZTE B866F")
    ap.add_argument("-s", "--serial", help="serial/IP adb, mis. 192.168.1.21:5555")
    ap.add_argument("--restore", metavar="BACKUP.img", help="kembalikan env dari file backup")
    ap.add_argument("--status", action="store_true", help="cek status hook saja")
    args = ap.parse_args()

    check_device(args)
    stamp = time.strftime("%Y%m%d-%H%M%S")

    if args.restore:
        d = open(args.restore, "rb").read()
        if len(d) != 2 * ENV_SIZE or parse_env(d[:ENV_SIZE]) is None:
            sys.exit("GAGAL: file backup tidak valid")
        read_env(args, f"b866f-env-sebelum-restore-{stamp}.img")
        write_env(args, args.restore)
        print("Env asli dikembalikan. Reboot box untuk kembali ke perilaku pabrik.")
        return

    backup = f"b866f-env-backup-{stamp}.img"
    d = bytearray(read_env(args, backup))
    envs = [parse_env(d[o:o + ENV_SIZE]) for o in (0, ENV_SIZE)]
    if envs[0] is None and envs[1] is None:
        sys.exit("GAGAL: CRC kedua salinan env tidak valid; dibatalkan demi keamanan")
    hooked = all(e is not None and HOOK in e.get(b"preboot", b"") for e in envs)
    if args.status:
        os.remove(backup)
        print("Hook boot USB: " + ("TERPASANG" if hooked else "belum terpasang"))
        return
    print(f"Backup env asli: {backup}  (SIMPAN file ini!)")
    failed = any(e is not None and e.get(b"b866f_fail") == b"2" for e in envs)
    if hooked and not failed:
        print("Hook sudah terpasang, tidak ada yang diubah.")
        return
    if hooked:
        print("Status 'Armbian gagal 2x' direset, boot berikutnya mencoba Armbian lagi.")

    for i, o in enumerate((0, ENV_SIZE)):
        env = envs[i] if envs[i] is not None else dict(envs[1 - i])
        env[b"b866f_usbtry"] = USBTRY.encode()
        if HOOK not in env.get(b"preboot", b""):
            env[b"preboot"] = env.get(b"preboot", b"") + HOOK
        for k in (b"b866f_tried", b"b866f_fail", b"b866f_tok", b"b866f_fresh"):
            env.pop(k, None)
        d[o:o + ENV_SIZE] = build_env(env)
    new = f"b866f-env-baru-{stamp}.img"
    open(new, "wb").write(d)
    write_env(args, new)

    check = read_env(args, f"b866f-env-cek-{stamp}.img")
    ok = all(parse_env(check[o:o + ENV_SIZE]) is not None and HOOK in parse_env(check[o:o + ENV_SIZE])[b"preboot"]
             for o in (0, ENV_SIZE))
    os.remove(f"b866f-env-cek-{stamp}.img"); os.remove(new)
    if not ok:
        sys.exit(f"GAGAL verifikasi! Kembalikan dengan: python3 {sys.argv[0]} --restore {backup}")
    print("Hook boot USB TERPASANG di kedua salinan env.")
    print("Colok flashdisk Armbian B866F, lalu reboot box (adb reboot).")


if __name__ == "__main__":
    main()

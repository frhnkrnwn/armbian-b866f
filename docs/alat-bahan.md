# Alat & Bahan Trial Home Server B866F v1.1

Prinsip: tanpa keluar duit. Trial Debian dari USB, firmware EBS Project/root di eMMC tidak disentuh.

## Wajib ada
- [ ] STB cadangan B866F v1.1 ex-IndiHome, root firmware EBS Project
- [ ] Adaptor/power STB B866F yang cocok
- [ ] Kabel LAN, colok dari B866F ke sisa port LAN Ruijie
- [ ] Port LAN Ruijie kosong + colokan listrik dekat Ruijie
- [ ] Monitor/TV cadangan + kabel HDMI buat lihat boot pertama
- [ ] Keyboard USB buat login console kalau SSH belum jalan (mouse tidak wajib)
- [ ] Laptop Windows buat burn image + SSH/ADB. Laptop pinjaman Win10 atau IdeaPad 100 di rumah.
- [ ] Media boot trial yang boleh dihapus total:
  - Pilihan terbaik: flashdisk cadangan 8–16GB, atau
  - microSD yang ada di rumah (catat kapasitasnya), atau
  - flashdisk 64GB hanya kalau isinya sudah dibackup dan boleh dihapus. Idealnya 64GB disimpan buat data server.
- [ ] Tusuk gigi / cotton bud buat tombol reset di lubang AV, kalau jalur ADB root tidak dipakai
- [ ] HP buat foto layar boot/error dan chat sama Aji
- [ ] Internet rumah jalan (Huawei + Ruijie mode AP seperti sekarang)

## Bahan/software, gratis
- [ ] Image Debian Trixie devmfc/debian-on-amlogic, diunduh saat trial dimulai biar versi terbaru
- [ ] Balena Etcher di laptop buat burn image ke USB/microSD
- [ ] Script `setup-b866f-server.sh` hasil review Gemini
- [ ] Checklist `cek-b866f-ebs-root.txt` buat cek hardware read-only sebelum trial
- [ ] SSH client: OpenSSH bawaan Windows atau PuTTY
- [ ] ADB/platform-tools, opsional untuk jalur root `reboot update`
- [ ] Akun Tailscale Farhan yang sudah ada, login manual di STB nanti. Jangan kirim auth key/password ke chat.

## Opsional, jangan beli dulu
- Flashdisk kedua khusus data, kalau 64GB dipakai boot
- USB hub, kalau keyboard + flashdisk berebut port
- Kipas/heatsink tambahan, hanya kalau suhu trial terbukti tinggi
- Smart plug monitoring listrik, rencana lama yang ditunda

## Jangan disiapkan/dibeli
- HG680P atau STB baru
- Kabel USB Burning Tool / alat flash eMMC
- microSD baru khusus database 24 jam

## Yang perlu Farhan konfirmasi
1. Adaptor B866F ada dan STB bisa nyala normal ke EBS?
2. Kabel HDMI + keyboard USB ada?
3. microSD di rumah berapa GB dan boleh dihapus?
4. Flashdisk 64GB isinya boleh dihapus atau wajib dipertahankan?
5. Laptop mana yang dipakai: pinjaman Win10 atau IdeaPad 100?

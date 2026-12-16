# STB Farhan — Bot Telegram Monitor

Bot monitor home server B866F/B866V2FA. Stdlib saja, tanpa pip.
Perintah: `/status /suhu /ip /services /log /restart_adguard /restart_tailscale /help`.
Hanya akun Telegram di whitelist yang dilayani, orang asing diabaikan diam-diam.
Restart hanya AdGuard/Tailscale dan butuh bot jalan sebagai root.

## 1. Buat bot di BotFather

1. Chat `@BotFather` di Telegram, kirim `/newbot`.
2. Nama: `STB Farhan`, username bebas berakhiran `bot`.
3. Simpan token yang dikasih BotFather. **Jangan kirim token ke chat mana pun.**
4. Cari ID Telegram kamu: chat `@userinfobot`, catat angka ID-nya.

## 2. Pasang di STB

```sh
sudo cp scripts/stb_farhan_bot.py /usr/local/bin/
sudo tee /etc/stb-farhan-bot.env >/dev/null <<'EOF'
TELEGRAM_BOT_TOKEN=isi_token_dari_botfather
TELEGRAM_ALLOWED_IDS=isi_id_telegram_kamu
STB_TEMP_ALERT_C=75
EOF
sudo chmod 600 /etc/stb-farhan-bot.env
```

## 3. Systemd service

```sh
sudo tee /etc/systemd/system/stb-farhan-bot.service >/dev/null <<'EOF'
[Unit]
Description=STB Farhan Telegram monitor
After=network-online.target
Wants=network-online.target

[Service]
EnvironmentFile=/etc/stb-farhan-bot.env
ExecStart=/usr/bin/python3 /usr/local/bin/stb_farhan_bot.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now stb-farhan-bot
```

## 4. Tes tanpa token

```sh
python3 scripts/stb_farhan_bot.py --self-test
python3 scripts/stb_farhan_bot.py --status
```

Notifikasi suhu: set `STB_TEMP_ALERT_C` (mis. 75), bot kirim peringatan
ke whitelist maksimal sekali per 30 menit bila suhu melewati batas.

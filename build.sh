#!/bin/sh
# Сборка на Linux/WSL (на Windows — build.cmd). Нужен Go 1.24+ и NSIS (makensis). Зависимость golang.org/x/sys.
# caddy.exe скачивается автоматически с GitHub (если его нет в installer/).
# Версию Caddy можно задать: CADDY_VERSION=2.11.4 ./build.sh
set -e
cd "$(dirname "$0")"
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o installer/fileshare.exe .
[ -f installer/ffmpeg.exe ] || { echo "Положите ffmpeg.exe (сборка FFmpeg для Windows x64 с libx264) в папку installer/"; exit 1; }

if [ ! -f installer/caddy.exe ]; then
  if [ -z "$CADDY_VERSION" ]; then
    CADDY_VERSION=$(curl -fsSL https://api.github.com/repos/caddyserver/caddy/releases/latest 2>/dev/null \
      | sed -n 's/.*"tag_name": *"v\([^"]*\)".*/\1/p' | head -1)
    [ -n "$CADDY_VERSION" ] || CADDY_VERSION=2.11.4
  fi
  echo "Скачиваю Caddy $CADDY_VERSION для Windows x64..."
  tmp=$(mktemp -d)
  curl -fL -o "$tmp/caddy.zip" "https://github.com/caddyserver/caddy/releases/download/v$CADDY_VERSION/caddy_${CADDY_VERSION}_windows_amd64.zip"
  unzip -o -q "$tmp/caddy.zip" caddy.exe LICENSE -d "$tmp"
  mv "$tmp/caddy.exe" installer/caddy.exe
  mv "$tmp/LICENSE" installer/CADDY-LICENSE.txt
  rm -rf "$tmp"
fi
[ -f installer/CADDY-LICENSE.txt ] || { echo "Нет installer/CADDY-LICENSE.txt (лицензия Apache 2.0 из архива Caddy)"; exit 1; }

cd installer && makensis -V2 installer.nsi

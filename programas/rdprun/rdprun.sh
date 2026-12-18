#!/usr/bin/env bash
set -uo pipefail

SC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RDPROOT="$(ls -d /tmp/claude-*/*/scratchpad/rdp/root 2>/dev/null | head -1)"
XDOROOT="$(ls -d /tmp/claude-*/*/scratchpad/xdo/root 2>/dev/null | head -1)"
XFREERDP="$RDPROOT/usr/bin/xfreerdp"
XDOTOOL="$XDOROOT/usr/bin/xdotool"
DISP=":77"

IP=""; USER=""; PASS=""; CMDFILE=""; LOOT=""; WAIT=28
while getopts "H:u:p:c:o:w:d:" o; do case $o in
  H) IP=$OPTARG;; u) USER=$OPTARG;; p) PASS=$OPTARG;; c) CMDFILE=$OPTARG;;
  o) LOOT=$OPTARG;; w) WAIT=$OPTARG;; d) DISP=$OPTARG;; esac; done

[ -z "$IP" ] || [ -z "$USER" ] || [ -z "$CMDFILE" ] && { echo "uso: $0 -H ip -u user -p senha -c cmdfile [-o loot] [-w wait]"; exit 2; }
[ -x "$XFREERDP" ] || { echo "!! xfreerdp não encontrado em $XFREERDP"; exit 1; }
[ -x "$XDOTOOL" ]  || { echo "!! xdotool não encontrado em $XDOTOOL"; exit 1; }
[ -f "$CMDFILE" ]  || { echo "!! arquivo de comandos não existe: $CMDFILE"; exit 1; }
[ -z "$LOOT" ] && LOOT="$(dirname "$CMDFILE")/loot"
mkdir -p "$LOOT"; rm -f "$LOOT"/done.flag

export LD_LIBRARY_PATH="$RDPROOT/usr/lib/x86_64-linux-gnu:$XDOROOT/usr/lib/x86_64-linux-gnu"
export DISPLAY="$DISP"

pkill -f "Xvfb $DISP" 2>/dev/null; sleep 1
Xvfb "$DISP" -screen 0 1600x1050x24 >/dev/null 2>&1 &
XVFB=$!; sleep 2

"$XFREERDP" /v:"$IP" /u:"$USER" /p:"$PASS" /cert:ignore \
  /drive:loot,"$LOOT" /dynamic-resolution +clipboard /log-level:ERROR \
  >"$LOOT/xfreerdp.log" 2>&1 &
RDP=$!

echo "[*] aguardando desktop ($WAIT s)..."
sleep "$WAIT"

"$XDOTOOL" key --clearmodifiers super+r; sleep 3
"$XDOTOOL" type --clearmodifiers --delay 60 "cmd.exe"; sleep 1
"$XDOTOOL" key --clearmodifiers Return; sleep 4

while IFS= read -r linha || [ -n "$linha" ]; do
  [ -z "$linha" ] && continue
  "$XDOTOOL" type --clearmodifiers --delay 45 "$linha"
  "$XDOTOOL" key --clearmodifiers Return
  sleep 2
done < "$CMDFILE"

for _ in $(seq 1 60); do [ -f "$LOOT/done.flag" ] && break; sleep 3; done
ffmpeg -loglevel error -f x11grab -video_size 1600x1050 -i "$DISP" -frames:v 1 -y "$LOOT/screen.png" 2>/dev/null

kill "$RDP" 2>/dev/null; kill "$XVFB" 2>/dev/null
echo "[*] loot em $LOOT:"; ls -la "$LOOT"

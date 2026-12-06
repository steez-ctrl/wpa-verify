#!/usr/bin/env bash
# Open wpa-verify's terminal UI in a terminal window (double-click friendly).
# Picks whatever terminal emulator is installed, so it works outside KDE too.
set -e

DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
CMD=(python3 "$DIR/wpa_tui.py")

if command -v konsole >/dev/null 2>&1; then
    exec konsole --workdir "$DIR" --noclose -e "${CMD[@]}"
elif command -v gnome-terminal >/dev/null 2>&1; then
    exec gnome-terminal --working-directory="$DIR" -- "${CMD[@]}"
elif command -v xfce4-terminal >/dev/null 2>&1; then
    exec xfce4-terminal --working-directory="$DIR" --hold \
        -e "$(printf '%q ' "${CMD[@]}")"
elif command -v mate-terminal >/dev/null 2>&1; then
    exec mate-terminal --working-directory="$DIR" -- "${CMD[@]}"
elif command -v x-terminal-emulator >/dev/null 2>&1; then
    cd "$DIR"; exec x-terminal-emulator -e "${CMD[@]}"
elif command -v xterm >/dev/null 2>&1; then
    cd "$DIR"; exec xterm -hold -e "${CMD[@]}"
else
    echo "No terminal emulator found (install konsole or xterm)." >&2
    exit 1
fi

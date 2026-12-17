#!/usr/bin/env sh
set -eu

DATA_HOME=${XDG_DATA_HOME:-"$HOME/.local/share"}
BIN_HOME=${XDG_BIN_HOME:-"$HOME/.local/bin"}
APP_DIR="$DATA_HOME/driverlens/app"
LAUNCHER="$BIN_HOME/driverlens"

rm -f "$LAUNCHER"
rm -rf "$APP_DIR"
printf 'DriverLens application removed.\n'
printf 'No reports are deleted.\n'
printf 'If you saved reports manually, they remain at their chosen locations.\n'

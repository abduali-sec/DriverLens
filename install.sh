#!/usr/bin/env sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
DATA_HOME=${XDG_DATA_HOME:-"$HOME/.local/share"}
BIN_HOME=${XDG_BIN_HOME:-"$HOME/.local/bin"}
APP_DIR="$DATA_HOME/driverlens/app"
PARENT=$(dirname -- "$APP_DIR")
TMP_DIR="$PARENT/.app-install-$$"
BACKUP_DIR="$PARENT/.app-backup-$$"
LAUNCHER="$BIN_HOME/driverlens"
LAUNCHER_TMP="$BIN_HOME/.driverlens-$$"

if ! command -v python3 >/dev/null 2>&1; then
    echo "Error: Python 3 is required. Install python3 using your distribution's package manager." >&2
    exit 1
fi

if [ ! -d "$ROOT/driverlens" ] || [ ! -f "$ROOT/driverlens/cli.py" ]; then
    echo "Error: driverlens source directory not found. Run this script from the extracted project folder." >&2
    exit 1
fi

mkdir -p "$PARENT" "$BIN_HOME"
chmod 700 "$PARENT"
rm -rf "$TMP_DIR" "$BACKUP_DIR"
mkdir -p "$TMP_DIR"
cp -R "$ROOT/driverlens" "$TMP_DIR/driverlens"
cp "$ROOT/driverlens.py" "$TMP_DIR/driverlens.py"
find "$TMP_DIR" -type d -exec chmod 755 {} \;
find "$TMP_DIR" -type f -exec chmod 644 {} \;

if [ -d "$APP_DIR" ]; then
    mv "$APP_DIR" "$BACKUP_DIR"
fi
if ! mv "$TMP_DIR" "$APP_DIR"; then
    [ ! -d "$BACKUP_DIR" ] || mv "$BACKUP_DIR" "$APP_DIR"
    echo "Error: could not activate DriverLens installation." >&2
    exit 1
fi

cat > "$LAUNCHER_TMP" <<EOF_LAUNCHER
#!/usr/bin/env sh
PYTHONPATH="$APP_DIR\${PYTHONPATH:+:\$PYTHONPATH}" exec python3 -m driverlens "\$@"
EOF_LAUNCHER
chmod 755 "$LAUNCHER_TMP"
mv -f "$LAUNCHER_TMP" "$LAUNCHER"
rm -rf "$BACKUP_DIR"

printf '\nDriverLens 0.7.0 installed successfully.\n'
printf 'Run: driverlens\n'
case ":$PATH:" in
    *":$BIN_HOME:"*) ;;
    *) printf 'Note: add %s to your PATH if the command is not found.\n' "$BIN_HOME" ;;
esac

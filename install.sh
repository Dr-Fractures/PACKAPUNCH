```bash
#!/usr/bin/env bash
#
# install.sh - installs packapunch.sh as a system-wide 'packapunch' command
#

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET="/usr/local/bin/packapunch"
SOURCE="$SCRIPT_DIR/packapunch.sh"

if [[ $EUID -ne 0 ]]; then
    echo "[!] Run this installer with sudo." >&2
    exit 1
fi

if [[ ! -f "$SOURCE" ]]; then
    echo "[!] packapunch.sh not found in $SCRIPT_DIR" >&2
    exit 1
fi

chmod +x "$SOURCE"
ln -sf "$SOURCE" "$TARGET"

echo "[*] Installed successfully."
echo "[*] Symlinked $SOURCE -> $TARGET"
echo "[*] Run with: sudo packapunch"
```

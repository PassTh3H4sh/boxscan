#!/usr/bin/env bash
# Install boxscan as a PATH command (no .py).
#   ./install.sh
#   ./install.sh --user
#   ./install.sh --system

set -euo pipefail

HERE="$(cd "$(dirname -- "$0")" && pwd)"
PY="$HERE/boxscan.py"
NAME="boxscan"

if [[ ! -f "$PY" ]]; then
  echo "missing $PY" >&2
  exit 1
fi

chmod +x "$PY" "$HERE/install.sh" 2>/dev/null || true

write_wrapper() {
  local dest="$1"
  mkdir -p "$(dirname -- "$dest")"
  cat > "$dest" <<ENDWRAP
#!/bin/sh
exec /usr/bin/env python3 "$PY" "\$@"
ENDWRAP
  chmod +x "$dest"
}

mode="${1:-auto}"
user_bin="${XDG_BIN_HOME:-$HOME/.local/bin}"
system_bin="/usr/local/bin"

case "$mode" in
  --user)
    dest="$user_bin/$NAME"
    write_wrapper "$dest"
    ;;
  --system)
    dest="$system_bin/$NAME"
    if [[ -w "$system_bin" ]]; then
      write_wrapper "$dest"
    else
      tmp="$(mktemp)"
      cat > "$tmp" <<ENDWRAP
#!/bin/sh
exec /usr/bin/env python3 "$PY" "\$@"
ENDWRAP
      sudo install -m 0755 "$tmp" "$dest"
      rm -f "$tmp"
    fi
    ;;
  auto|"")
    if [[ -w "$system_bin" ]]; then
      dest="$system_bin/$NAME"
      write_wrapper "$dest"
    else
      dest="$user_bin/$NAME"
      write_wrapper "$dest"
    fi
    ;;
  *)
    echo "usage: $0 [--user|--system]" >&2
    exit 1
    ;;
esac

echo "installed $dest"
echo "wrapper -> $PY"

if ! command -v "$NAME" >/dev/null 2>&1; then
  bindir="$(dirname -- "$dest")"
  echo
  echo "not on PATH yet. add this to ~/.zshrc or ~/.bashrc:"
  echo "  export PATH=\"$bindir:\$PATH\""
fi

echo
echo "from a box folder:"
echo "  mkdir -p ~/boxes/<name> && cd ~/boxes/<name>"
echo "  boxscan -t TARGET"

#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT_DIR/install.sh"

tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT

export HOME="$tmp_dir/home"
export ZDOTDIR="$tmp_dir/zdot"
export PATH="/usr/bin:/bin"
mkdir -p "$HOME" "$ZDOTDIR"

ensure_local_bin
ensure_zsh_path
ensure_zsh_path

for profile in "$ZDOTDIR/.zprofile" "$ZDOTDIR/.zshrc"; do
  grep -Fq "$PATH_MARKER" "$profile"
  count="$(grep -Fc "$PATH_MARKER" "$profile")"
  [[ "$count" == "1" ]]
done

case ":$PATH:" in
  *":$HOME/.local/bin:"*) ;;
  *) echo "PATH was not updated for current process" >&2; exit 1 ;;
esac

echo "install.sh PATH tests passed"

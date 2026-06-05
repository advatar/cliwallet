#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PATH_MARKER="# cliwallet local binaries"

log() {
  printf '%s\n' "$*"
}

have() {
  command -v "$1" >/dev/null 2>&1
}

local_bin_dir() {
  printf '%s/.local/bin' "$HOME"
}

ensure_local_bin() {
  mkdir -p "$(local_bin_dir)"
}

ensure_current_path() {
  local bin_dir
  bin_dir="$(local_bin_dir)"
  case ":$PATH:" in
    *":$bin_dir:"*) ;;
    *) export PATH="$bin_dir:$PATH" ;;
  esac
}

append_path_block() {
  local profile="$1"
  mkdir -p "$(dirname "$profile")"
  touch "$profile"

  if grep -Fq "$PATH_MARKER" "$profile" || grep -Fq '.local/bin' "$profile"; then
    log "PATH already mentions ~/.local/bin in $profile"
    return
  fi

  {
    printf '\n%s\n' "$PATH_MARKER"
    printf 'case ":$PATH:" in\n'
    printf '  *":$HOME/.local/bin:"*) ;;\n'
    printf '  *) export PATH="$HOME/.local/bin:$PATH" ;;\n'
    printf 'esac\n'
  } >> "$profile"
  log "Added ~/.local/bin PATH block to $profile"
}

ensure_zsh_path() {
  local zdir
  zdir="${ZDOTDIR:-$HOME}"
  append_path_block "$zdir/.zprofile"
  append_path_block "$zdir/.zshrc"
  ensure_current_path
}

ensure_homebrew() {
  if have brew; then
    return
  fi

  cat >&2 <<'EOF'
Homebrew is required to install missing prerequisites automatically.
Install Homebrew first:
  /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
Then rerun:
  ./install.sh
EOF
  exit 1
}

ensure_rust() {
  if have cargo; then
    log "Rust already available: $(cargo --version)"
    return
  fi

  ensure_homebrew
  log "Rust cargo not found; installing Rust with Homebrew..."
  brew install rust
}

ensure_swift() {
  if have swift; then
    log "Swift already available: $(swift --version 2>&1 | head -n 1)"
    return
  fi

  cat >&2 <<'EOF'
Swift is required to build the macOS wallet.
Install Apple's command line tools first:
  xcode-select --install
Then rerun:
  ./install.sh
EOF
  exit 1
}

install_binary() {
  local src="$1"
  local name="$2"
  local dest
  dest="$(local_bin_dir)/$name"

  if [[ -L "$dest" ]]; then
    rm "$dest"
  fi

  install -m 0755 "$src" "$dest"
  log "Installed $name to $dest"
}

build_rust_binaries() {
  log "Building Rust binaries..."
  cargo build --release -p email-vc-cli -p email-vc-server
  install_binary "$ROOT_DIR/target/release/email-vc-cli" email-vc-cli
  install_binary "$ROOT_DIR/target/release/vmail" vmail
  install_binary "$ROOT_DIR/target/release/email-vc-server" email-vc-server
}

build_wallet() {
  log "Building macOS wallet..."
  swift build -c release --package-path "$ROOT_DIR/wallet-macos"
  install_binary "$ROOT_DIR/wallet-macos/.build/release/wallet" wallet
}

verify_install() {
  log "Verifying installed commands..."
  email-vc-cli --help >/dev/null
  vmail --help >/dev/null
  email-vc-server --help >/dev/null
  wallet --help >/dev/null
  log "Installed commands are runnable from PATH."
}

main() {
  cd "$ROOT_DIR"
  ensure_local_bin
  ensure_zsh_path
  ensure_rust
  ensure_swift
  build_rust_binaries
  build_wallet
  verify_install
  log "Install complete. Open a new terminal or run: source ~/.zshrc"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi

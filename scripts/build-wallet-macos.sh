#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../wallet-macos"
swift build -c release
mkdir -p "$HOME/.local/bin"
cp .build/release/wallet "$HOME/.local/bin/wallet"
echo "installed wallet to $HOME/.local/bin/wallet"
echo "ensure $HOME/.local/bin is on PATH"

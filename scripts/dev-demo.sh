#!/usr/bin/env bash
set -euo pipefail

cargo run -p email-vc-server -- keygen --out issuer.key.json --kid email-vc-issuer-1
cargo run -p email-vc-cli -- init --wallet wallet.agent.json --kid codex-local-agent-key

echo "Start the server in another terminal:"
echo "cargo run -p email-vc-server -- serve --issuer http://127.0.0.1:8080 --issuer-key issuer.key.json --dev-return-code"
echo
echo "Then run:"
echo "cargo run -p email-vc-cli -- request --issuer http://127.0.0.1:8080 --wallet wallet.agent.json --email johansellstrom+codex@iproov.com --subject-type agent --agent-instance-id codex:johansellstrom:macbook-pro:2026-05 --agent-class codex --operator-hint johan.sellstrom@iproov.com --out challenge.agent.json"
echo "cargo run -p email-vc-cli -- complete --issuer http://127.0.0.1:8080 --wallet wallet.agent.json --challenge challenge.agent.json --code <dev_code> --out agent-email.vc.jwt --both"

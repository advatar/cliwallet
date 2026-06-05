# Cliwallet: Email VC Issuer and Secure Enclave Wallet

This repository contains a standalone Rust email credential issuer, a CLI wallet client, and a macOS Secure Enclave wallet prototype. Together they issue and store a verifiable credential proving that a wallet holder controls a specific email address.

The first use case is a CLI wallet for either:

- a human user wallet, or
- an agent wallet, such as a local Codex/Claude/OpenClaw wallet on a developer laptop.

The service uses a standard challenge-response pattern:

1. wallet generates or holds an Ed25519 keypair;
2. wallet requests an email challenge from the issuer;
3. issuer sends a one-time code to that email address;
4. wallet signs the challenge with its holder key and submits the email code;
5. issuer issues an `EmailAddressCredential` as a VC-JWT and/or JSON VC.

The credential says: this wallet holder proved control of this email address at issuance time.
It does **not** say that the holder has authority to act. WAUTH or another relying-party policy layer must decide what the holder may do with that evidence.

## Why this exists

Email aliases like `johansellstrom+codex@iproov.com` are useful operational labels, but they are not proof. This service turns email control into a cryptographically verifiable credential bound to a wallet key.

For the GitHub coding-agent pilot, a local agent wallet can hold:

- an email credential,
- an agent identity/delegation credential,
- HAPP approval credentials,
- and present them to a WAUTH doorkeeper through OpenID4VP.

## Standards posture

- Credential data model follows the W3C Verifiable Credentials Data Model 2.0 shape.
- Default issuance format is compact `vc+jwt` signed with Ed25519.
- The issuer exposes JWT VC issuer metadata at `/.well-known/jwt-vc-issuer` with a `jwks_uri` that points to the issuer JWK Set.
- The issuer also exposes minimal OpenID4VCI-style issuer metadata at `/.well-known/openid-credential-issuer`.
- This repository intentionally does **not** attempt to implement full OpenID4VCI in v0.1; it provides a small challenge-response issuer that can later be wrapped by OpenID4VCI.

## Repository layout

```text
crates/email-vc-core    Core types, JWK/JWS helpers, credential builder
crates/email-vc-server  HTTP issuer service
crates/email-vc-cli     CLI wallet for request/complete/verify
wallet-macos/           macOS Secure Enclave wallet executable
install.sh              Local macOS installer for CLI tools and PATH setup
schemas/                JSON schemas
examples/               Example requests and credentials
docs/                   Design notes and protocol specification
```

## Install for local use

The local wallet is macOS-only and requires macOS 13 or newer, Apple's Swift toolchain, and Rust. The installer keeps all project commands in `~/.local/bin`, adds that directory to zsh startup files if needed, and uses Homebrew to install Rust only when `cargo` is not already available.

```bash
git clone https://github.com/advatar/cliwallet.git
cd cliwallet
./install.sh
```

The installer appends an idempotent PATH block to `${ZDOTDIR:-$HOME}/.zprofile` and `${ZDOTDIR:-$HOME}/.zshrc`. Open a new terminal after installation, or run:

```bash
source ~/.zshrc
```

Installed commands:

```text
email-vc-server  Runs the issuer service and key generation commands
email-vc-cli     Requests, completes, verifies, and inspects email VCs
vmail            Pipe-friendly alias for email-vc-cli issue flow
wallet           macOS Secure Enclave wallet storage and holder proof tool
```

Verify the local install:

```bash
email-vc-server --help
email-vc-cli --help
vmail --help
wallet --help
```

For development verification before sharing changes:

```bash
cargo test --workspace
bash scripts/test-install.sh
```

## Quick start

### 1. Generate issuer key

```bash
cargo run -p email-vc-server -- keygen --out issuer.key.json --kid email-vc-issuer-1
```

### 2. Run issuer in development mode

```bash
cargo run -p email-vc-server -- serve \
  --issuer http://127.0.0.1:8080 \
  --issuer-key issuer.key.json \
  --dev-return-code
```

Development mode prints the code and also returns it in the challenge response. Do **not** use `--dev-return-code` in production.

### 3. Create a CLI wallet

```bash
cargo run -p email-vc-cli -- init --wallet wallet.user.json
```

For an agent wallet:

```bash
cargo run -p email-vc-cli -- init --wallet wallet.agent.json --kid codex-local-agent-key
```

### 4. Request a challenge

Human wallet:

```bash
cargo run -p email-vc-cli -- request \
  --issuer http://127.0.0.1:8080 \
  --wallet wallet.user.json \
  --email johan.sellstrom@iproov.com \
  --subject-type user \
  --out challenge.user.json
```

Agent wallet:

```bash
cargo run -p email-vc-cli -- request \
  --issuer http://127.0.0.1:8080 \
  --wallet wallet.agent.json \
  --email johansellstrom+codex@iproov.com \
  --subject-type agent \
  --agent-instance-id codex:johansellstrom:macbook-pro:2026-05 \
  --agent-class codex \
  --operator-hint johan.sellstrom@iproov.com \
  --out challenge.agent.json
```

### 5. Complete the challenge and receive a credential

```bash
cargo run -p email-vc-cli -- complete \
  --issuer http://127.0.0.1:8080 \
  --wallet wallet.agent.json \
  --challenge challenge.agent.json \
  --code 123456 \
  --out agent-email.vc.jwt \
  --both
```

### 6. Verify the VC-JWT

```bash
cargo run -p email-vc-cli -- verify \
  --issuer http://127.0.0.1:8080 \
  --credential agent-email.vc.jwt
```

The verifier discovers the issuer signing keys through JWT VC issuer metadata:

```text
GET /.well-known/jwt-vc-issuer
GET /.well-known/jwks.json
```

If the issuer identifier contains a path, the well-known path is inserted before that path. For example, `https://issuer.example.com/tenant/1234` publishes metadata at `https://issuer.example.com/.well-known/jwt-vc-issuer/tenant/1234`.


## Pipe-friendly `vmail | wallet` mode

This fork adds a macOS Secure Enclave wallet prototype in [`wallet-macos`](wallet-macos) and a pipe-friendly `vmail` binary alias for `email-vc-cli`. Run `./install.sh` first so both `vmail` and `wallet` are available from PATH.

The holder-bound Secure Enclave flow is:

```bash
wallet init

vmail johan@sellstrom.me \
  --issuer http://127.0.0.1:8080 \
  --holder-did "$(wallet did)" \
  --holder-public-jwk "$(wallet public-jwk)" \
  --proof-command "wallet holder-proof" \
  | wallet install --label personal-email
```

`vmail` writes progress and the email-code prompt to stderr, keeping stdout clean for the VC payload. `wallet install` accepts raw compact VC-JWT, raw VC JSON, the issuer completion response, or the `EmailVCInstallPackage` wrapper. Compact VC-JWT installs are verified against issuer metadata/JWKS by default before encrypted storage. If stdin is piped and no subcommand is supplied, `wallet` behaves as `wallet install`, so `vmail ... | wallet` also works.

See [`docs/secure-enclave-wallet-piping.md`](docs/secure-enclave-wallet-piping.md) for the full workflow.

## Live Railway issuer

The production Railway service is deployed as `email-vc-issuer` at:

```text
https://verifiedemail.showntell.dev
```

Smoke-test endpoints:

```bash
curl -fsS https://verifiedemail.showntell.dev/healthz
curl -fsS https://verifiedemail.showntell.dev/.well-known/jwt-vc-issuer
curl -fsS https://verifiedemail.showntell.dev/.well-known/jwks.json
```

Railway deployment configuration lives in [`railway.json`](railway.json), and setup notes are in [`docs/railway-deployment.md`](docs/railway-deployment.md).

## Production notes

- Use email delivery rather than console delivery. On Railway Free, Trial, and Hobby plans, use an HTTPS email API such as Resend because outbound SMTP is disabled.
- Disable `--dev-return-code`.
- For Railway deployment and DNS setup, see [docs/railway-deployment.md](docs/railway-deployment.md).
- Store pending challenges in a durable database or cache with TTL.
- Store issuer private keys in KMS/HSM, not on disk.
- Add domain policy checks if the service is intended to issue only for owned domains.
- Add rate limiting, abuse detection, and email normalization rules appropriate to your environment.
- Consider OpenID4VCI if you need wallet-interoperable issuance beyond CLI wallets.

## WAUTH integration

This service can be used as an upstream issuer for WAUTH profiles. A WAUTH doorkeeper can require an `EmailAddressCredential` for:

- identifying a developer wallet;
- identifying a local agent wallet;
- binding an agent email alias to a wallet key;
- issuing a higher-level Agent Identity Credential;
- bootstrapping GitHub coding-agent pilots.

The email VC is evidence, not authority. WAUTH still verifies bounded authority before execution.

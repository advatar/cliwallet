# macOS Secure Enclave wallet + `vmail` piping

This repository now contains two complementary CLIs:

- `vmail`, built from `crates/email-vc-cli`, performs the blocking email verification flow and emits a credential on stdout.
- `wallet`, built from `wallet-macos`, is a macOS-only Swift CLI wallet that creates a Secure Enclave P-256 holder key, signs holder proofs with that key, and stores installed credentials encrypted to that key.

## Build

```bash
# Rust issuer/server/vmail
cargo build --workspace

# Swift wallet
./scripts/build-wallet-macos.sh
```

The Swift wallet requires macOS because it imports `Security.framework`, `CryptoKit`, and uses `kSecAttrTokenIDSecureEnclave`.

## Initialize wallet

```bash
wallet init
wallet did
wallet public-jwk
```

`wallet public-jwk` prints a one-line JSON JWK so it can safely be used in shell substitution.

## Start a local development issuer

```bash
cargo run -p email-vc-server -- keygen --out issuer.key.json --kid email-vc-issuer-1

cargo run -p email-vc-server -- serve \
  --issuer http://127.0.0.1:8080 \
  --issuer-key issuer.key.json \
  --dev-return-code
```

`--dev-return-code` is useful for local development because `vmail` can complete automatically from the returned `dev_code`. Do not use it in production.

## Pipe a holder-bound VC into the wallet

```bash
cargo run -p email-vc-cli --bin vmail -- johan@sellstrom.me \
  --issuer http://127.0.0.1:8080 \
  --holder-did "$(wallet did)" \
  --holder-public-jwk "$(wallet public-jwk)" \
  --proof-command "wallet holder-proof" \
  | wallet install --label personal-email
```

After installing the `vmail` binary onto `PATH`, the shorter form is:

```bash
vmail johan@sellstrom.me \
  --issuer http://127.0.0.1:8080 \
  --holder-did "$(wallet did)" \
  --holder-public-jwk "$(wallet public-jwk)" \
  --proof-command "wallet holder-proof" \
  | wallet install --label personal-email
```

Because `wallet` treats piped stdin with no subcommand as `install`, this also works:

```bash
vmail johan@sellstrom.me \
  --issuer http://127.0.0.1:8080 \
  --holder-did "$(wallet did)" \
  --holder-public-jwk "$(wallet public-jwk)" \
  --proof-command "wallet holder-proof" \
  | wallet
```

All status messages from `vmail` go to stderr. The only stdout payload is the VC-JWT or selected JSON output, keeping the pipe clean.

## Interactive production-like flow

Without `--dev-return-code`, `vmail` sends the challenge email and prompts for the code on `/dev/tty`, not stdout:

```bash
vmail johan@sellstrom.me \
  --issuer https://issuer.example.com \
  --holder-did "$(wallet did)" \
  --holder-public-jwk "$(wallet public-jwk)" \
  --proof-command "wallet holder-proof" \
  | wallet install --label personal-email
```

## Inspect and export

```bash
wallet list
wallet show <id-or-prefix>
wallet export <id-or-prefix> > email.vc.jwt
```

`wallet export` decrypts using the Secure Enclave private key, so macOS should require local user presence according to the key's access-control policy.

## Fallback software-holder mode

For non-Secure-Enclave development, `vmail` can still use the existing Rust software wallet:

```bash
cargo run -p email-vc-cli -- init --wallet wallet.json

cargo run -p email-vc-cli --bin vmail -- johan@sellstrom.me \
  --issuer http://127.0.0.1:8080 \
  --wallet wallet.json \
  | wallet install --label personal-email
```

This is useful for tests but is weaker than the Secure Enclave flow because the holder private key is exportable software key material.

## Output formats

```bash
vmail johan@sellstrom.me --issuer http://127.0.0.1:8080 --output vc-jwt
vmail johan@sellstrom.me --issuer http://127.0.0.1:8080 --output json
vmail johan@sellstrom.me --issuer http://127.0.0.1:8080 --output response
vmail johan@sellstrom.me --issuer http://127.0.0.1:8080 --output install-package
```

`wallet install` accepts all of these forms when they contain either `vc_jwt`, a `credential` object, a raw VC JSON object, or a raw compact VC-JWT. By default, compact VC-JWT installs are verified against the issuer's `/.well-known/jwt-vc-issuer` metadata and JWKS before being encrypted and stored. Use `wallet install --no-verify` only for offline development fixtures.

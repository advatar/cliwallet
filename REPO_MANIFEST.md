# Repository Manifest

## Binaries

- `email-vc-server`: HTTP challenge-response issuer.
- `email-vc-cli`: original CLI wallet/client for local user/agent credential issuance.
- `vmail`: pipe-friendly alias for `email-vc-cli issue`; blocks on email verification and writes only the issued VC payload to stdout.
- `wallet`: macOS-only Swift CLI wallet in `wallet-macos`; uses a Secure Enclave P-256 holder key for holder proofs and encrypted credential storage.

## Core endpoints

- `GET /healthz`
- `GET /.well-known/jwks.json`
- `GET /.well-known/openid-credential-issuer`
- `POST /v1/challenges`
- `POST /v1/challenges/{challenge_id}/complete`

## Main artifacts

- `EmailAddressCredential`
- holder proof JWS (`EdDSA` software-wallet mode or `ES256` Secure-Enclave-wallet mode)
- VC-JWT
- macOS Secure Enclave wallet config and encrypted credential store
- pipe install package / issuer response accepted by `wallet install`

## First pilot target

Issue a credential to a local agent wallet proving control of an email alias, then use that credential as upstream identity evidence in the WAUTH GitHub coding-agent pilot.

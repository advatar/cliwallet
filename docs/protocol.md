# Email VC Issuer Protocol v0.1

## Goal

Issue a verifiable credential stating that a wallet holder proved control of an email address.

## Roles

- **Issuer**: service that sends email challenges and signs credentials.
- **Holder**: wallet that controls a signing key and receives the credential.
- **Subject**: user or agent whose email control is asserted.
- **Verifier**: relying party or doorkeeper that verifies the credential.

## Flow

```text
Wallet → Issuer: challenge request(email, holder DID, holder public key)
Issuer → Email address: code
Issuer → Wallet: challenge_id, nonce, expiry
Wallet → Issuer: code + signed holder proof
Issuer → Wallet: EmailAddressCredential
```

## Holder proof

The holder signs a compact JWS over:

```json
{
  "typ": "email-vc-holder-proof-v1",
  "challenge_id": "...",
  "nonce": "...",
  "email": "...",
  "holder_did": "...",
  "holder_jwk_thumbprint": "...",
  "aud": "https://issuer.example",
  "iat": 1760000000
}
```

This prevents the email code being replayed to bind the email to a different wallet key.

## Credential semantics

The credential means:

> The holder controlled this email address at the time of issuance and bound that proof to this holder key.

It does not mean:

- the holder is the legal person behind the email;
- the holder is an employee;
- the holder is allowed to act;
- the holder has access to a target system.

Those are policy decisions for WAUTH, HAPP, an enterprise IdP, or a relying party.

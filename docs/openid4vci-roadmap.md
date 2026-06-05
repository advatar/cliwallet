# OpenID4VCI Roadmap

This v0.1 service intentionally implements a small challenge-response issuance API. It can be adapted to OpenID4VCI by introducing:

1. credential issuer metadata compatible with OpenID4VCI;
2. an authorization server or pre-authorized code flow;
3. a credential endpoint that accepts a proof of possession;
4. credential configuration identifiers for `EmailAddressCredential`;
5. wallet metadata and nonce handling aligned with the issuing ecosystem.

The core challenge-response primitive remains useful: before issuing, the issuer must verify that the wallet holder both controls the email address and controls the holder key that will receive the credential.

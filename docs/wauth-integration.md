# WAUTH Integration

The Email VC Issuer is an upstream identity-evidence service.

It can be used by WAUTH in at least three places:

## 1. Human wallet bootstrap

A user receives an `EmailAddressCredential` bound to their local wallet key. A WAUTH issuer can later use it as one input when issuing a stronger developer, employee, or operator credential.

## 2. Agent wallet bootstrap

A local coding agent wallet receives an email credential for an alias such as:

```text
johansellstrom+codex@iproov.com
```

The credential proves control of that alias and binds it to the agent wallet key. It does not grant GitHub access.

## 3. GitHub coding-agent pilot

The GitHub doorkeeper can request the email credential through OpenID4VP alongside:

- Agent Identity Credential
- Baseline Mandate
- HAPP Action Approval
- WAUTH Capability

The email credential is used as an identity hint and routing label, while WAUTH determines action authority.

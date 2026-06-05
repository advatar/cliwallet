# GitHub Coding Agent Usage

For the GitHub coding-agent pilot, the local Codex wallet can receive an email credential for an agent alias such as:

```text
johansellstrom+codex@iproov.com
```

The email credential alone is not enough. The recommended chain is:

```text
EmailAddressCredential
→ Agent Identity Credential
→ Baseline Mandate
→ HAPP Action Approval where required
→ WAUTH Capability
→ GitHub App execution
→ Receipt
```

The email credential supplies a routable identifier for the local agent wallet. The Agent Identity Credential or WAUTH mandate must still bind the agent wallet key to the human operator and repository scope.

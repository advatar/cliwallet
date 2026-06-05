# Threat Model Notes

## What this service defends against

- A holder trying to bind someone else's email without receiving the code.
- A code intercepted and replayed to a different wallet key.
- An agent claiming an email alias without a credential.
- A verifier relying on a plain email string instead of signed evidence.

## What this service does not prove

- Legal identity of the email holder.
- Employment or role membership.
- GitHub account ownership.
- Authority to act.
- That the email still belongs to the holder after issuance.

## Production hardening checklist

- Disable dev code return.
- Enable SMTP or enterprise email delivery.
- Rate limit challenge requests by email, IP, and domain.
- Add abuse monitoring and lockouts.
- Use KMS/HSM for issuer keys.
- Add a durable TTL-backed challenge store.
- Add credential status/revocation if long-lived credentials are issued.
- Apply domain allow/deny policy if issuing for enterprise domains.
- Prefer short credential lifetimes for agent wallets.

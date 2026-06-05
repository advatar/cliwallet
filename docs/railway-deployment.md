# Railway Deployment

This service is deployed as a Docker-backed Railway web service.

## Required service variables

Set these on the Railway service:

```bash
EMAIL_VC_ISSUER_KEY_B64=<base64 encoded issuer private JWK JSON>
EMAIL_VC_DEV_RETURN_CODE=false
EMAIL_VC_CREDENTIAL_LIFETIME_DAYS=30
EMAIL_VC_CHALLENGE_TTL_SECONDS=600
```

For a production issuer on Railway Free, Trial, or Hobby, use an HTTPS email API.
Railway disables outbound SMTP on those plans.

```bash
EMAIL_VC_DELIVERY=resend
RESEND_API_KEY=<resend api key>
RESEND_FROM=ShownTell <verifiedemail@showntell.dev>
```

SMTP remains available in this service for environments that allow it, or Railway Pro
and above:

```bash
EMAIL_VC_DELIVERY=smtp
SMTP_HOST=<smtp host>
SMTP_PORT=587
SMTP_USERNAME=<smtp username>
SMTP_PASSWORD=<smtp password>
SMTP_FROM=no-reply@example.com
```

If using a custom domain, set the issuer explicitly:

```bash
EMAIL_VC_ISSUER=https://issuer.example.com
```

If `EMAIL_VC_ISSUER` is omitted, the server derives it from Railway's `RAILWAY_PUBLIC_DOMAIN`.

## CLI deploy

```bash
railway login --browserless
railway init --name email-vc-issuer

cargo run -p email-vc-server -- keygen --out issuer.key.json --kid email-vc-issuer-1
base64 -i issuer.key.json | tr -d '\n' | railway variable set EMAIL_VC_ISSUER_KEY_B64 --stdin

railway variable set EMAIL_VC_DEV_RETURN_CODE=false
railway variable set EMAIL_VC_CREDENTIAL_LIFETIME_DAYS=30
railway variable set EMAIL_VC_CHALLENGE_TTL_SECONDS=600
railway variable set EMAIL_VC_DELIVERY=resend
railway variable set RESEND_API_KEY=<resend api key>
railway variable set 'RESEND_FROM=ShownTell <verifiedemail@showntell.dev>'

railway up
railway domain
```

`railway domain` generates a Railway-provided public domain. Use that URL for initial smoke tests:

```bash
curl -fsS https://<railway-domain>/healthz
curl -fsS https://<railway-domain>/.well-known/jwt-vc-issuer
```

## Custom DNS

Add the custom domain in Railway first:

```bash
railway domain issuer.example.com
railway variable set EMAIL_VC_ISSUER=https://issuer.example.com
railway up
```

Railway returns the exact DNS records to create. For a subdomain, this is normally:

```text
issuer.example.com.  CNAME  <railway-target>.up.railway.app.
```

For an apex/root domain, use your DNS provider's CNAME flattening, ALIAS, or ANAME record pointing at the Railway target. If your DNS provider does not support apex CNAME flattening/ALIAS records, move DNS to a provider that does, such as Cloudflare, or use a subdomain instead.

After DNS verifies, the issuer metadata should resolve at:

```text
https://issuer.example.com/.well-known/jwt-vc-issuer
https://issuer.example.com/.well-known/jwks.json
```

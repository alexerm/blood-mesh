---
name: mesh-verify-oidc
description: Verify an enrollment identity against trusted OpenID Connect policy.
---

Run mesh-verify-oidc with a single JSON object on standard input. Supply
issuer, audience and exactly one selector from the signed enrollment policy.

* domain requires a verified email with this exact domain.
* subject requires an exact subject.
* repository and ref together require the GitHub Actions issuer, an exact
  owner/repository and a full ref.

Supply the requesting device's ID token as token. Keep the token out of
arguments and logs. A successful call returns a JSON object with subject.
Treat any nonzero exit as a denial. The caller enforces redemption limits
and replay protection using the trusted issuer and verified subject.

For interactive login, the mesh client runs mesh-verify-oidc login with
issuer and audience on stdin. The audience is the provider's public client
ID. The provider must advertise OAuth device authorization and support
openid and email. Follow the HTTPS address and enter the code shown on
stderr. The helper waits up to ten minutes, validates the ID token and
returns it through a private pipe to the client. Keep stdout connected
directly to the client.

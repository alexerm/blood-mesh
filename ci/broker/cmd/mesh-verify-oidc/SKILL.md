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

For a CI ticket, set kind to "ci" and issuer to
https://token.actions.githubusercontent.com. Supply audience, repository,
ref, repository_id, owner_id and workflow_ref from the signed policy.
Use strings for both numeric IDs. The job token must match every field,
including repository_owner_id for owner_id, and have a lifetime of at most
ten minutes. The result includes subject, jti and expires (Unix seconds).
Check expiry again at issuance and durably reserve the issuer and jti
before minting the ticket. Each new job can reuse the same subject.

For interactive login, the mesh client runs mesh-verify-oidc login with
issuer and audience on stdin. The audience is the provider's public client
ID. The provider must advertise OAuth device authorization and support
openid and email. Follow the HTTPS address and enter the code shown on
stderr. The helper waits up to ten minutes, validates the ID token and
returns it through a private pipe to the client. Keep stdout connected
directly to the client.

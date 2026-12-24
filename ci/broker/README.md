# CI enrollment policies

The owner runs one [enrollment service](../../docs/ENROLLMENT.md) for both devices and
GitHub Actions. A signed CI policy authorizes repeat jobs from one workflow.
Each exchange requires a fresh GitHub OIDC token. The runner needs access to
the HTTPS service and the UDP coordinator.

## Authorize a workflow

On the owner, use an existing target device such as `db`. Substitute the
repository and its numeric GitHub repository and owner IDs. Use the same
HTTPS origin as the device invitations, with a matching certificate hostname.

```sh
mesh enrollment ci backend-tests \
  --repository owner/repo --repository-id 123456 --owner-id 98765 \
  --ref refs/heads/main --workflow tests.yml \
  --allow db:5432 --max-concurrent 20 --lifetime 15m --idle 60s \
  --url https://enrollment.example.com:8443
mesh enrollment serve --bind 192.0.2.10
```

If the service is already running, the next request can use the new policy.
Copy the four printed inputs into the [GitHub Action](../action/README.md).
Grant the job `id-token: write`. Restrict workflow and branch changes to
trusted contributors. Keep untrusted pull request code out of privileged jobs.

- The verifier checks the GitHub issuer, audience, signature, token lifetime,
  subject, repository name, numeric IDs, exact ref and exact workflow ref.
  The default audience is `blood-mesh:backend-tests`. Use a separate audience
  per policy. GitHub signs its identity tokens with classical algorithms.
- The owner creates the isolated segment `ci-backend-tests` and publishes it
  with the first ticket. Repeat `--allow` for more ports or devices, for
  example `--allow dns:udp/53`. Bare ports use TCP. Each issuance checks
  isolation and the complete outgoing rule set against the signed policy.
  Native admin edits affect existing tickets, so use a dedicated segment.
- The optional `--expires 30d` closes admissions after 30 days. By default
  admissions stay open until `mesh enrollment close backend-tests`. Existing
  tickets expire independently. The lifetime ranges from 30 seconds to one
  hour. The idle limit ranges from 30 seconds to the ticket lifetime.
- `--max-concurrent` counts outstanding tickets. A holder can copy a ticket
  until revocation or expiry. Use disposable runners. An idle disconnect
  leaves the ticket reserved. The Action releases it on completion, and peers
  enforce the absolute deadline even if the runner or owner goes offline.

## Operations

```sh
mesh enrollment status --devices --json
mesh audit --json
mesh enrollment close backend-tests
mesh remove TICKET_NAME
```

Use the ticket name from status for immediate revocation. Keep the owner
online to publish changes. Back up the entire owner directory, including
the policy ledger and replay records. Use one owner on a local filesystem.

`POST /v1/join` takes `X-Mesh-Policy` and a bearer ID token. The response is
a private 148-byte ticket. A durable reservation consumes the token ID before
issuance. Request a fresh token after an interrupted exchange. `POST /v1/leave`
uses the same policy header and the lowercase hex SHA-256 digest of the ticket
as a bearer credential for revocation only. Keep both credentials out of logs.
The owner retries interrupted issuance cleanup and pending releases on restart.

## Migration from the standalone broker

Pause the old workflow, drain its tickets and stop the old broker before
starting the owner service. Retain its state for rollback. Use the existing
owner profile configured by `mesh setup` and confirm the current signed map
and publication destination. Create a new policy with a fresh audience, copy
the printed Action inputs and enable the workflow. The previous broker's
flags and replay database stay separate. Never run both writers on one map.

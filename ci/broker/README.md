# GitHub Actions identity broker

The broker verifies a GitHub Actions OIDC token and returns a fresh mesh ticket. Jobs need `id-token: write` and the broker's public HTTPS URL. No mesh credential is stored in GitHub. Each ticket has its own key and joins one isolated, preconfigured segment.

## Configure the mesh

Use a private admin directory on the same machine as the broker and an existing mesh server directory. The broker owns map changes for the duration of its operation. Stop the broker before using another admin command; publish any changes before restarting it. Reserve a segment for CI and configure only the required destinations, for example:

```sh
mesh isolate /srv/mesh-admin ci on
mesh rule /srv/mesh-admin ci db tcp/5432
```

Copy the signed `admin.pub` to the server directory as described in the main README. Protect the admin directory, admin key, TLS key and persistent broker state from other users. Create the state directory with mode `0700`. The broker sets the configured segment to isolated again on startup and atomically publishes the signed map into the server directory. It does not configure or constrain the segment's rules.

Build with `go build -o broker .` in this directory. Run as the owner of the private directories, with an HTTPS certificate for the public broker hostname:

```sh
./broker \
  -listen :8443 \
  -tls-cert /srv/broker/tls.crt -tls-key /srv/broker/tls.key \
  -mesh /srv/mesh/bin/mesh -admin-dir /srv/mesh-admin \
  -server-dir /srv/mesh-server -state-dir /srv/broker/state \
  -segment ci -ticket-lifetime 15m -ticket-idle 60s \
  -audience https://broker.example.com \
  -repository-id 123456 -owner-id 98765 \
  -ref refs/heads/main \
  -workflow-ref 'owner/repo/.github/workflows/ci.yml@refs/heads/main'
```

Use the actual immutable numeric GitHub repository and owner IDs, exact ref and exact `workflow_ref` claim. The issuer is fixed to `https://token.actions.githubusercontent.com`; the audience must match the value requested by the job. The duration is 30 seconds to one hour, with a minimum 30-second idle limit no longer than the ticket lifetime. TLS 1.3 is required. GitHub's OIDC signatures use the algorithms published by its discovery document; this external identity system does not offer a post-quantum signature.

## Job

For a Linux runner with `curl`, `jq` and a compatible mesh binary, use a workflow with:

```yaml
permissions:
  contents: read
  id-token: write
steps:
  - name: Obtain mesh ticket
    shell: bash
    env:
      BROKER_URL: https://broker.example.com
      BROKER_AUDIENCE: https://broker.example.com
    run: |
      set -euo pipefail
      umask 077
      aud=$(printf '%s' "$BROKER_AUDIENCE" | jq -sRr @uri)
      token=$(printf 'header = "Authorization: bearer %s"\nurl = "%s&audience=%s"\n' "$ACTIONS_ID_TOKEN_REQUEST_TOKEN" "$ACTIONS_ID_TOKEN_REQUEST_URL" "$aud" | curl --fail --silent --show-error --config - | jq -er .value)
      printf 'header = "Authorization: Bearer %s"\nurl = "%s/v1/join"\nrequest = "POST"\noutput = "%s/mesh.ticket"\n' "$token" "$BROKER_URL" "$RUNNER_TEMP" | curl --fail --silent --show-error --config -
      unset token
      # Use "$RUNNER_TEMP/mesh.ticket" with mesh join; delete it after joining.
```

The job must separately obtain a trusted mesh binary and run `mesh join DIR SERVER:PORT "$RUNNER_TEMP/mesh.ticket" NAME`, then `mesh up DIR SERVER:PORT INTERFACE` with the privileges required by mesh. Protect the runner and clean its temporary directory. Never print the OIDC token or ticket, enable shell tracing, or upload either as an artifact.

## Operation and limits

- `POST /v1/join` accepts exactly one bearer token and responds with raw ticket bytes and `Cache-Control: no-store`. A failed or interrupted issuance consumes that token; request a fresh OIDC token for a retry.
- Replay records are persisted before minting and retained until both the token and ticket have expired. Expired tickets are revoked and the new map published on a request or during the minute cleanup cycle. Keep the same state directory across restarts and backups. Losing or rolling back state permits replay of still-valid tokens. A failed cleanup blocks new issuance until corrected.
- Run one broker per admin directory, on a local filesystem with working advisory locks and atomic rename. No other process may edit the admin map while it runs. The broker is not a distributed lock and cannot coordinate multiple hosts.
- The ticket itself can be reused by its holder until expiry; only OIDC-token exchange is one-time. A copied ticket can join more than one device. The isolated segment and its rules limit access, but do not make a ticket single-device.
- Claims authorize the workflow and ref, not the safety of code executed by that workflow. Restrict changes to the workflow and ref, and avoid giving untrusted pull request code access to the OIDC permission.
- Unit tests use a local signed issuer and a fake mesh command. Test live access on an isolated runner with one permitted port and one denied port, each serving a live endpoint.

Run checks with `go test -race ./...` and `go vet ./...`.

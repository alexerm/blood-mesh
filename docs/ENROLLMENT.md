# Enrollment policies

A policy covers one segment, a maximum number of devices, an enrollment
window and a separate membership lifetime. The owner signs the policy with
the network's Ed25519 and ML-DSA-87 keys. The enrollment service checks the
signature and signs the updated network map for each approval. The service
runs with **full admin authority** on the owner machine. Keep this machine
and its backups protected. The coordinator only receives signed maps and
the admin public key.

## Managed devices

On the owner, choose a reachable local interface. For a server behind NAT,
use the public HTTPS address in the invitation and bind the local interface.
The first invocation configures the enrollment URL. The default is localhost
for testing. Keep a single endpoint per network. Use a trusted management
network and restrict inbound TCP to the devices that need to join.

```sh
mesh invite office --count 100 --expires 24h --segment office \
  --url https://192.0.2.10:8443 --output ./office-invitations
mesh enrollment serve --bind 192.0.2.10
```

Send each device its own file through MDM or another trusted channel.
Treat each invitation like a password. Add `--qr` for Android 10+ to make
one PNG per file using uv. A PNG and its matching file share one slot.
Names are assigned from the policy name and slot number. Choose a new
prefix for the next batch. A policy for one device uses the name directly.

On a Mac or Linux client with the CLI installed, run `mesh enroll PATH`.
The private key stays on that device. A retry with the same keys recovers a
lost response while enrollment is open. A different device cannot take
that slot. After enrollment, `mesh proxy` starts the local SOCKS5 listener.
Configure the application to use 127.0.0.1:1080 with remote DNS.
Run `mesh doctor --check web.home.mesh:8080` to test an HTTP service.
An HTTP response confirms reachability even if the service requires login.

## SSO and workload identity

Register a public OIDC application with device authorization enabled and
an audience dedicated to this network. The issuer must support discovery,
signed ID tokens and the claims required by the policy. For a company
domain the issuer must assert a verified email address.

```sh
mesh invite staff --count 100 --expires 7d --segment office \
  --issuer https://login.example.org --audience mesh-office --domain example.org
```

Distribute the resulting staff.enroll file through a trusted channel. On
the device, use the expected issuer and client ID supplied by the owner.

```sh
mesh enroll staff.enroll --login https://login.example.org mesh-office
```

Open the verification URL and enter the displayed code. The service verifies
the issuer, signature, audience, timestamps and policy claims. Each verified
subject can enroll one device per policy. For a specific identity use
`--subject` instead of `--domain`. On headless clients use `--identity FILE`
with a private ID-token file. Keep the token out of command arguments and
logs. For GitHub Actions use issuer https://token.actions.githubusercontent.com
with both `--repository owner/repo` and `--ref refs/heads/main`. Each
distinct subject still consumes one device slot.

SSO gates enrollment. Disabling an identity at the provider leaves previously
approved devices active. Revoke those devices explicitly. Android supports
token invitations and manual approval. Interactive SSO runs in the CLI.

## Disposable GitHub Actions jobs

Use [CI policies](../ci/broker/README.md) for repeated runs of a workflow.
`mesh enrollment ci` sets the allowed workflow, destinations, ticket lifetime
and concurrent ticket limit. The same owner service signs device and CI
policies. Both appear in status and audit. The Action releases its ticket on
completion, freeing the slot for the next job.

## Operations

```sh
mesh enrollment status --devices --json
mesh audit --limit 500 --json
mesh enrollment close office
mesh remove office-001
```

Closing blocks further claims and profile retries. Existing memberships
stay active. Revocation removes a device and publishes the change. Slots
for device policies stay consumed after removal. If publication fails, run `mesh setup publish`
and check the coordinator before considering the revocation effective.

Membership defaults to permanent. With `--membership 30d`, the owner
service schedules removal 30 days after the first claim. **Scheduled removal
requires the owner service and publication path to be online.** Overdue
removals resume on restart. For access that must expire on the peers while
the owner is offline, use the native expiring guest ticket instead.

The audit command exports JSON Lines, newest first. It records policy
creation and closure, reservations, denied requests, approvals, retries,
publication failures and removals through the enrollment workflow. OIDC
reservations identify a hash of the issuer and subject. Owner actions use
a shared owner label. The local SQLite history is editable by the owner and
does not cover direct native map edits. Export it to a controlled log store
for independent retention.

Back up the complete private MESH_HOME together, including the admin
directory, policies, ledger and enrollment-tls directory. A stale ledger
can reopen consumed slots. Stop the service before restoring and reconcile
the signed map and claims before accepting requests. Use one writer.
The endpoint uses TLS 1.3 with a pinned self-signed P-384 certificate valid
for one year. Distribute invitations only through trusted channels. Rotating
the certificate requires new invitations for unclaimed devices.

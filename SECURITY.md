# Security

Blood Mesh is experimental. The current development branch accepts security
fixes. Independent review of the protocol and privileged code is pending.

## Report a vulnerability

Use **Security → Report a vulnerability** on the project's GitHub repository
for a private report. Include the commit, platform, expected access policy,
observed result and a minimal reproduction with disposable identities.
Keep credentials, network maps and vulnerability details out of public issues.
If private reporting is unavailable, request a private contact in a public
issue using only the subject “Security contact request”.

## Revocation

`mesh remove` records `removal.pending` before signing. An interrupted removal
can resume with `mesh setup publish` or the enrollment service's next sweep.
Retries check the original public keys so a replacement under the same name
survives. Keep the owner ledger and signed map together when backing up.

The audit events `device.revoked` and `job.revoked` record successful map
publication to coordinator storage. Live adoption by the coordinator and
peers requires separate verification. Confirm the affected connection is
denied. A restored older map or different map at the same revision is refused.
Reconcile from the latest trusted signed state before making further changes.

## Trust boundaries

- The admin signing key controls membership, segments and routes. Keep it
  on a protected admin device with an offline backup. Running the optional
  [enrollment service](docs/ENROLLMENT.md) for devices or jobs gives its host
  access to that authority. Limit enrollment connections to trusted networks.
  The service signs a new map for each approval. Scheduled membership removal
  needs an online owner and a successful publication.
- Policy invitations pin the enrollment certificate. Distribute them via
  a trusted channel. Each file and its equivalent QR share a single claim.
  A recipient who redeems a stolen invitation first controls that slot.
  Closing a policy blocks new claims. Remove enrolled devices separately.
  Protect the owner's SQLite ledger against deletion and rollback.
- The coordinator sees membership, network endpoints, discovery requests and
  traffic patterns. It can delay or drop traffic. Peers verify the signed map
  and encrypt tunneled packets end to end.
- Tickets and their QR images grant reusable access. Choose a narrow segment
  and a short lifetime. After a leak, revoke the ticket and publish the new
  map. Revocation covers every device that joined with the ticket.
- The rootless proxy accepts connections from local processes. Use a
  dedicated account or isolated environment on shared hosts.
- An exit handles public IPv4 traffic. Local DNS can still use the LAN.
  Test routing and recovery on disposable machines before changing a default
  route. See the [limits](README.md#limits) and [proxy scope](docs/rootless.md).

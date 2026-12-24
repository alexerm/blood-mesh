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

## Trust boundaries

- The admin signing key controls membership, segments and routes. Keep it
  on a protected admin device with an offline backup. Running the optional
  OIDC broker gives its host access to that authority.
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
  route. See the [limits](README.md#limits) and [proxy scope](rootless.md).

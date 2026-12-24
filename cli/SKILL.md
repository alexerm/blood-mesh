---
name: blood-mesh
description: Set up a private Blood Mesh network and enroll approved devices.
---

Use a private MESH_HOME per network. Run mesh setup --help for coordinator
options. Confirm the SSH destination and permission to install before setup.
Keep admin.key on the owner's machine. The remote host needs inbound UDP.

For a fleet use mesh invite office --count 100 --expires 24h --segment office
--url https://HOST:8443. Use a reachable owner endpoint, one .enroll file
per device and trusted distribution. Add --qr for Android. On the owner
run mesh enrollment serve --bind IP. Run mesh enroll FILE on a client.
Temporary memberships require the owner service online to expire them.

For GitHub Actions use mesh enrollment ci build --repository OWNER/REPO
--repository-id ID --owner-id ID --ref refs/heads/main --workflow test.yml
--allow db:5432 --max-concurrent 20 --url https://HOST:8443. Use an existing
device as the target. Copy the printed inputs to the GitHub Action and grant
id-token: write. Run the same owner service for devices and jobs. The action
releases each ticket at shutdown. The default ticket expires after 15 minutes.

Check mesh enrollment status --devices --json and mesh audit --json.
Close new admissions with mesh enrollment close NAME. On a device,
mesh status reports enrollment and mesh doctor --check HOST:PORT tests
an HTTP service through the proxy. Use mesh enroll --help for OIDC.

For offline approval run mesh request phone.card. Transfer the public card to the
owner. On the owner run mesh invite phone --card phone.card and compare the
code with the device over a trusted channel. Return phone.bloodmesh to the
device and run mesh connect phone.bloodmesh with the owner's code. Start
mesh proxy for SOCKS5 on 127.0.0.1:1080. Stop it with Ctrl+C.

Use mesh invite guest --guest 1h for a reusable temporary QR. Keep the
image private. Run mesh remove NAME to revoke and publish. When publication
fails, retry mesh setup publish. Never disclose keys, tickets or QR contents.

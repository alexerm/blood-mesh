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

For private apps choose --classification nonproduction or production.
For production run mesh app approve-production ENV --gateway NAME before
pairing. Use a short --probe grant on an enrolled canary and a separate
control profile with --deny-probe-from CANARY. Run mesh app verify ENV
--allow app-allowed.json --deny app-denied.json --denied-device CONTROL
with both gateway .proof files before regular production grants.
Use mesh app setup --help on the owner and mesh app pair
--help on the approved gateway. Compare the offered service names, ports,
resolver and destination networks before pairing. Keep mesh app refresh
--dir DEVICE running alongside the gateway. Grant an isolated workflow access
with mesh app grant web-test --environment test --to build --port 443 --ttl 1h.
Append --preview to check effective access before issuing the grant.
Use mesh app revoke web-test --environment test --to build to withdraw it.

Check mesh run --check-runtime inside a dedicated non-root Linux Docker job
with --cap-drop=ALL --security-opt=no-new-privileges and separate storage.
Set rootless: true in the GitHub Action and use the
installed mesh CLI as mesh-path. Check mesh explain https://app.test.example
and run mesh run --as build -- playwright test with a Chromium project.
The signed subject selects the workflow. Each job needs its own network
namespace and separate credentials. For an enrolled device use mesh app
profile NAME --output apps.json on the owner and copy both apps.json and
apps.json.sig into the device directory over a private channel.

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

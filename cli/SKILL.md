---
name: blood-mesh
description: Set up a private Blood Mesh network and enroll approved devices.
---

Use a private MESH_HOME per network. Run mesh setup --help for coordinator
options. Confirm the SSH destination and permission to install before setup.
Keep admin.key on the owner's machine. The remote host needs inbound UDP.

On the device run mesh request phone.card. Transfer the public card to the
owner. On the owner run mesh invite phone --card phone.card and compare the
code with the device over a trusted channel. Return phone.bloodmesh to the
device and run mesh connect phone.bloodmesh with the owner's code. Start
mesh proxy for SOCKS5 on 127.0.0.1:1080. Stop it with Ctrl+C.

Use mesh invite guest --guest 1h for a reusable temporary QR. Keep the
image private. Run mesh remove NAME to revoke and publish. When publication
fails, retry mesh setup publish. Never disclose keys, tickets or QR contents.

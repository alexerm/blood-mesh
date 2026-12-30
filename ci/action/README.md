# Join Blood Mesh from GitHub Actions

Create a [CI policy](../broker/README.md) on the owner and copy the four printed
inputs into the job. The post step releases the ticket through `/v1/leave`.
If the runner stops before cleanup, the ticket remains reserved until expiry.

The job requests a GitHub OIDC token and sends it to `POST /v1/join` with the signed policy name in `X-Mesh-Policy`. The [enrollment service](../../docs/ENROLLMENT.md) verifies the token and authorizes the workflow before returning a short-lived ticket. The job joins the mesh and checks a TCP port.

Set `broker-url` to the enrollment HTTPS origin, omitting the path. Set `cert-sha256` to the 64 hexadecimal digits from the owner for a self-signed service. The action verifies the leaf certificate digest, hostname and validity over TLS 1.3 before sending the token. Update the pin when the certificate rotates. Omitting the pin uses the runner's trusted certificate authorities. Redirects are rejected. The separate `server` input identifies the mesh coordinator. For the legacy standalone broker, omit `policy` and use the broker's own URL and audience.

Use a Linux runner with passwordless `sudo`, `/dev/net/tun`, Node.js 24 support and a trusted local Linux mesh executable. Use a disposable runner: mesh configures routes and interfaces, and the post step stops its process and deletes its local private state. Server-side membership expires according to the ticket's lifetime and idle policy. A terminated runner may not execute post cleanup. Restrict the job to trusted code, because later steps can access the mesh and the runner's private state.

```yaml
on: [workflow_dispatch]
jobs:
  test:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: actions/checkout@v4
      # Put a trusted mesh executable at this path before using the action.
      - uses: ./ci/action
        with:
          broker-url: https://enrollment.example.com:8443
          policy: backend-tests
          cert-sha256: ${{ vars.MESH_CERT_SHA256 }}
          audience: blood-mesh:backend-tests
          mesh-path: /opt/blood-mesh/mesh
          server: 192.0.2.10:51820
          device-name: ci-${{ github.run_id }}-${{ github.run_attempt }}
          target-host: db.home.mesh
          target-port: '5432'
      - run: ./run-database-tests
```

`interface` defaults to `mesh0`; choose a unique Linux interface on a shared runner. `timeout-seconds` defaults to 30 and accepts 1-300. Device names must be unique among simultaneous jobs and valid mesh names. The TCP check confirms that the specified port accepts a connection; it does not authenticate the service.

## Rootless private apps

Use one disposable Linux Docker container per job with its own PID and
network namespaces, a non-root user, `--cap-drop=ALL` and
`--security-opt=no-new-privileges`. Supply curl, the installed mesh CLI
and its companion binaries. Run `mesh run --check-runtime` before enrollment.
The action performs this check before requesting OIDC. A namespace lock admits
one launcher at a time. The runner must isolate the job filesystem, deny cloud
metadata and alternate private routes, and keep credential mounts, Docker
sockets and unrelated processes outside the job. The CLI checks common
credential paths and passes only basic runtime variables to commands.
The owner grants the signed CI policy access through an isolated gateway listener.

Set `rootless: 'true'`, `mesh-path: /opt/blood-mesh/bin/mesh` and use the
approved app hostname and HTTPS port as `target-host` and `target-port`.
Keep the policy, broker, audience, coordinator and device inputs above.
This mode creates fresh keys, exchanges the OIDC token for a ticket and a
device-bound app profile, then probes HTTPS with certificate validation.
The probe sends HEAD to the origin root. A redirect confirms reachability
only. The action retries while the gateway receives its new grants, bounded
by `timeout-seconds` (30 by default). The interface setting applies to privileged mode.

The action exports MESH_HOME for subsequent job steps. Run
`mesh run --as backend-tests -- playwright test` with the CLI and Playwright
on PATH in a writable Chromium project. Use the default playwright.config
filename. Each command starts its own local proxy and stops it on exit.
Run commands sequentially per device. Other commands receive ALL_PROXY
and MESH_PROXY with a socks5h URL and must support proxy-side DNS.
Use `mesh explain https://app.test.example` for a sanitized status report.
The post step releases the ticket and deletes the job profile.

The policy test uses OpenSSL and a local HTTPS server. For the mocked runner tests, create a new empty directory and pass its absolute path as `ACTION_TEST_DIR`.

```sh
ACTION_TEST_DIR=/absolute/path/to/empty/directory node --test ci/action-test/action.test.js ci/action/policy.test.js
```

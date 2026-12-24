# Join Blood Mesh from GitHub Actions

The job requests a GitHub OIDC token, exchanges it at `POST /v1/join` for raw ticket bytes, joins the mesh, and checks a TCP port. The broker must validate the token and authorize its claims before returning a short-lived ticket. The broker URL is an HTTPS origin and redirects are not followed. The coordination server is a separate `IP:port`.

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
          broker-url: https://broker.example.com
          audience: blood-mesh-ci
          mesh-path: /opt/blood-mesh/mesh
          server: 192.0.2.10:51820
          device-name: ci-${{ github.run_id }}-${{ github.run_attempt }}
          target-host: 10.77.0.2
          target-port: '5432'
      - run: ./run-database-tests
```

`interface` defaults to `mesh0`; choose a unique Linux interface on a shared runner. `timeout-seconds` defaults to 30 and accepts 1-300. Device names must be unique among simultaneous jobs and valid mesh names. The TCP check confirms that the specified port accepts a connection; it does not authenticate the service.

To run the local mocked tests, create a new empty directory and pass its absolute path as `ACTION_TEST_DIR`:

```sh
ACTION_TEST_DIR=/absolute/path/to/empty/directory node --test ci/action-test/action.test.js
```

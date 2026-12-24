# Contributing to Blood Mesh

Start with the [local network demo](README.md#try-a-local-network). Use a
fresh directory for each test network. Network tests manipulate routes and
interfaces in containers. Run them on a disposable Docker host. Run native
unit tests as an ordinary user.

## Repository layout

- [src](src/) contains the Blood engine and its tests. [src/native](src/native/) holds the C code that connects it to the OS and OpenSSL.
- [cli](cli/), [android](android/) and [rootless](rootless/) contain the command-line client, Android app and local proxy.
- [setup](setup/) installs the coordinator. [release](release/) builds the Linux binaries.
- [ci](ci/) contains the GitHub Action and identity broker. [nat-test](nat-test/) runs network integration tests.
- [docs](docs/) contains operator guides. [art](art/) contains the README illustrations.

## Local checks

With Blood 0.0.19, a C compiler and OpenSSL 3.5 or later installed, run
`blood check` and `blood test` from the repository root. The macOS package
expects Homebrew under `/opt/homebrew`. The Docker build in the demo also
runs both checks.

For Go changes use Go 1.27.3 and run `go test -race ./...` in the affected
module. The modules are `rootless`, `ci/broker`, `scale` and `interop`.
The last builds a WireGuard reference peer for interoperability testing.

For the GitHub action and Android helpers, run these from the root with
Node.js 24 and uv installed.

```sh
ACTION_TEST_DIR="$(mktemp -d)" node --test ci/action-test/action.test.js
node android/liquid.test.cjs
uv run android/invite.test.py
```

Include the behavior change, a regression test and any compatibility impact
in the pull request. For access rules, test both a permitted and a denied
connection to live services. Use [private reporting](SECURITY.md) for
security issues.

## Enrollment and installation

The engine in `src/`, CLI in `cli/`, coordinator installer
in `setup/` and Android app in `android/` share the device card and profile
format. Keep changes to that contract and its cross-client tests together.

```sh
PREFIX="$PWD/.blood/testing" cli/install.sh
export MESH_CLI="$PWD/.blood/testing/bin/mesh" MESH_BIN="$PWD/.blood/mesh-core"
uv run --no-project python cli/test_enrollment.py "$MESH_CLI"
bash setup/tests/setup.sh "$MESH_BIN" "$PWD/.blood/setup-test"
(cd android && gradle testDebugUnitTest --rerun)
```

Use a fresh setup-test directory. Android integration tests need both
environment variables. The optional privileged Docker test uses the image
from nat-test/systemd.sh. Run `bash setup/tests/systemd.sh /absolute/path/to/linux/mesh --ssh`
on a disposable Docker host for the real SSH and systemd path.

## Distribution

Project code uses the [Apache License 2.0](LICENSE). Dependencies retain
their own licenses. For binary distributions inventory the actual linked
and packaged components and include their required licenses and notices.
The Linux build links OpenSSL and musl and uses Blood and GCC runtime
components. Android packages that build alongside AndroidX and ZXing.
Go module versions are recorded in each module's go.mod and go.sum.

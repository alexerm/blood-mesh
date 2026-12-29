# Private application acceptance

Run on a disposable Linux Docker host as UID 1000 with access to Docker.
The test uses the internal Docker subnet 192.0.2.0/24. Run one copy per host.
The build needs the package registries. The test network itself is isolated.

~~~sh
mkdir -p "$PWD/out/apps"
nat-test/build.sh "$PWD/out"
(cd rootless && go build -o ../out/mesh-rootless .)
nat-test/private-apps.sh "$PWD/out/mesh" "$PWD/out/mesh-rootless" "$PWD/out/apps"
~~~

The empty work directory holds disposable signing keys, short-lived tickets,
test certificates and profiles. Keep it private. Only `results.json` contains
the sanitized outcome suitable for a test artifact.

The owner pairs two gateways over pinned local HTTPS. Each gateway shares a
network namespace with its own test DNS and HTTPS servers. Both servers use
the same address and name. Each worker uses a separate namespace and runs
without Linux capabilities. The first job and its replacement use the CI
issuer with an offline test double for external OIDC claims. The other
environment uses an enrolled device. Chromium uses the SOCKS proxy directly
and verifies the test certificate against a local test CA.

Setup time covers automated key generation through the first allow and deny.
It excludes image builds, test servers and human approval. For outage testing,
the harness suspends signed snapshot delivery before revoking the job policy.
The measurement starts immediately before the owner command and records
both idle and active HTTPS closure, last delivered data and last successful
new request. The test then releases the job and retires both gateways.

# Private HTTPS apps

A gateway resolves an approved hostname through its private DNS server and opens TCP to a checked IPv4 address. The browser checks the original HTTPS certificate. The gateway checks the authenticated mesh peer and service grant on every connection and while the connection stays open.

## Prerequisites

Use the [enrollment service](ENROLLMENT.md), a permanent gateway device named `gw` and an isolated runner per job. The gateway needs access to its resolver over TCP and to the application. Keep the enrollment service reachable from the gateway and runners. Use separate network namespaces, OS identities and credential stores for unrelated jobs. Remove direct routes and cloud permissions that bypass the gateway. A loopback proxy is usable by every process in its network namespace.

A TCP grant allows every operation the application accepts. Use a dedicated listener or an authenticated application gateway for sites sharing an address. Enforce login and write permissions in the application.

## Enroll one environment

Create the same reviewed `services.json` on the owner and gateway. Each environment uses one revision, connector and resolver. List every allowed CNAME and the narrowest destination ranges the service requires.

~~~json
[{
  "ID": "web-test", "Environment": "test", "Revision": "1",
  "Host": "app.test.example", "Port": 443, "Resolver": "10.1.0.2",
  "Aliases": [], "Networks": ["10.1.2.0/24"]
}]
~~~

On the owner, use the HTTPS address of the enrollment service. Treat the invitation as a secret. It expires in ten minutes and works once.

~~~sh
mesh app setup test --classification nonproduction --gateway gw --listener 8443 --services services.json \
  --url https://enrollment.example.com:8443 --output test.invite
~~~

Transfer the invitation privately. On the gateway, set `DEVICE` to the permanent device directory, `SERVER` to the mesh coordinator address and port, and `LIB` to the installation's `lib/blood-mesh` directory. Pair once.

~~~sh
mesh app pair test.invite --dir "$DEVICE" --services services.json
mesh app refresh --dir "$DEVICE" --once
~~~

Run these two processes under a supervisor. Start refresh first. After a restart the gateway requires a newer signed generation. The mesh listener belongs to the gateway helper, which starts its own engine. Stop any previous engine for this same device before starting it.

~~~sh
mesh app refresh --dir "$DEVICE"
~~~

~~~sh
"$LIB/mesh-rootless" -mesh "$LIB/mesh-core" -dir "$DEVICE" -server "$SERVER" \
  -gateway "$DEVICE/gateway.json" -consent "$DEVICE/consent.json" -listener 8443
~~~

## Verify the environment

For production use `--classification production` at setup, then run `mesh app approve-production ENV --gateway gw` on the owner before pairing. This records a separate signed approval for that binding. Re-enroll older offers that lack a classification.

Use two enrolled devices with separate keys and isolated access to only the gateway listener. Give the canary a short probe grant. Keep the control free of grants for this service. Generate profiles in separate private directories on the owner.

~~~sh
mesh app grant web-test --environment test --to canary --port 443 --ttl 5m --probe
mesh app profile canary --output canary/apps.json
mesh app profile control --deny-probe-from canary --output control/apps.json
~~~

Transfer each profile and its .sig to the matching device. Run `mesh explain https://app.test.example` on each isolated job. Confirm the expected HTTPS backend on the canary and rejection on the control. Collect app-allowed.json and app-denied.json with their .proof files from the gateway device directory. These signed observations cover TCP connection and authorization only. Verify within 120 seconds while the grant is live.

~~~sh
mesh app verify test --allow app-allowed.json --deny app-denied.json --denied-device control
mesh app revoke web-test --environment test --to canary
~~~

Repeat for each service. Production requires verification before regular grants. Retirement invalidates the approval and checks.

## Grant a workflow access

Create a [CI enrollment policy](../ci/broker/README.md) named `build` with only `--allow gw:8443`. Its isolated segment admits TCP to the gateway listener. Preview the narrower app grant and then issue it on the owner.

~~~sh
mesh app grant web-test --environment test --to build --port 443 --ttl 1h --preview
mesh app grant web-test --environment test --to build --port 443 --ttl 1h
~~~

In the Linux action use `rootless: true`, the installed mesh CLI as `mesh-path`, the policy name, and the original HTTPS host and port. Each job gets a fresh key. The earliest of the OIDC, ticket and app deadlines ends access. Run these commands in the same job.

~~~sh
mesh explain https://app.test.example
mesh run --as build -- playwright test
~~~

The Playwright adapter targets the direct Chromium command above. Other commands must honor SOCKS5 with remote DNS. Verify the expected backend identity and a denied request from a separate identity. An HTTP redirect establishes reachability only. The disposable Linux test is `nat-test/private-apps.sh MESH ROOTLESS EMPTY_WORKDIR`.

## Optional transports

Native DNS and TCP are the default. For direct SSH add `Connector` set to `ssh`, `Address` as host:port, `User` and the pinned public `HostKey` in authorized_keys format to each service. Pass `-identity-file` with an owner-only private key on the gateway. The host must support ML-KEM-768/X25519 and AES-256-GCM and allow TCP forwarding to both the numeric DNS resolver and approved destinations.

For `ssh-ssm` also set `Region`, `Target` and `Profile`. Install the AWS CLI and Session Manager plugin on the gateway. Use a scoped, renewable profile there. Validate host trust, DNS over TCP, credential renewal and forwarding in the approved environment before relying on this mode. The local integration test substitutes the SSM byte stream. Transport changes require a fresh offer and local consent.

## Withdraw access

~~~sh
mesh app revoke web-test --environment test --to build
~~~

Refresh runs every ten seconds. An isolated gateway expires its signed lease within 30 seconds of issuance. Verify both established and new requests. For full rollback retire the environment with `mesh app retire test`, stop its gateway and refresh processes, remove dedicated listener rules and retire local credentials. Preserve independent access paths.

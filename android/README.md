# Blood Mesh for Android

The pilot targets ARM64 phones running Android 9 or later. Install the signed APK. Android's VPN prompt replaces any current VPN.

The phone's address in the mesh is IPv6. The app shows and copies that one.
Apps that only speak IPv4 reach other devices at stand-in addresses, which
**Mesh DNS** returns and which are valid on this phone only.

A phone that joined before meshes had IPv6 addresses shows **Enroll again**.
Its old keys and tickets no longer work. Tap the button to delete them, then
scan a new invitation. The server, device name and VPN settings stay, except
for the exit gateway.

## Join with a device invitation

On Android 10 or later, select **Scan QR code** and scan your individual
invitation or choose a saved QR image. Check the enrollment service with
your admin, tap **Join** and approve the VPN prompt. To upgrade an existing
guest connection, disconnect first and choose **Permanent access → Scan
invitation** from the three-dot menu.

The invitation pins the service certificate. The phone generates its own
keys, sends the public card over HTTPS and verifies the signed profile before
activating it. Keep the QR private and delete its image after enrollment.
If the connection drops, tap **Try again** or scan the same invitation on
the same phone. The pending device keys survive the retry.

The invitation deadline limits registration. The policy controls the
device's membership separately. Guest QR codes still use a temporary ticket.
For a guest, review the server and device name and tap **Join network**.
Manual guest setup accepts a 144-byte ticket and the server's IPv4 address with a UDP port.

### Issue device invitations

On the owner machine, choose an HTTPS address reachable by the phones.
For example, replace the example IP with the owner machine’s address.

```sh
mesh invite office --segment office --count 100 --expires 24h --qr --url https://192.0.2.1:8443
mesh enrollment serve --bind 0.0.0.0
```

Distribute one PNG per phone through a trusted channel. Each matching
`.enroll` file grants the same access as its QR image. Keep the enrollment
service available during registration.

## Manual permanent access

1. Tap **Permanent access** and **Save device card**. For an existing guest
   connection, disconnect first and choose **Permanent access** from the
   three-dot menu. The phone generates a separate private key and exports
   only its public card. Repeat the export to recover the same card.
2. Send `phone.card` to the admin. On the machine where the network was
   set up, run `mesh invite phone --card phone.card` with an unused name.
   Enter the card code shown on the phone over a second trusted channel.
3. Transfer `phone.bloodmesh` privately to the phone. Choose **Permanent
   access** and **Import approved profile**. Compare the profile code and
   server with the admin over a second channel. If both match, tap **Join**
   and grant Android VPN permission.

The phone checks the signed device list against its local keys. The profile
code authenticates the admin key and server address when compared with the
admin. The new connection replaces local guest credentials. The admin can
revoke the old ticket separately, which also removes other guests using it.
The new device remains approved until revoked. Forgetting the network
removes both the local keys and any pending request.

## Create a guest invitation

The administrator of an existing network can run the following from the
repository root. Replace the example address with the reachable coordinator
and choose an appropriate segment, ticket lifetime and idle limit.

```sh
mesh ticket ADMIN_DIR phone-pass 24h 8h all
uv run android/invite.py 192.0.2.1:51820 ADMIN_DIR/phone-pass.ticket phone.png
```

Publish the updated `network.map` to the coordinator as described in the
[network guide](../README.md). Keep the image and ticket private. Both grant
the same access. Each contains a reusable credential until expiry or revocation.
The phone deletes its imported copy after enrollment. Membership ends with
ticket expiry, revocation or the idle limit. **Forget network** removes local
keys after disconnection. Revocation is an administrator action.

## Switch meshes

Tap the mesh name at the top and choose **Add mesh** to join another
network. To return, tap the name, choose a saved mesh and tap **Connect**.
Android runs one VPN at a time. Confirm disconnection before switching.
Each mesh keeps its own keys, exit gateway, DNS and app exclusions.
**Forget network** removes only the selected profile from this phone.

## VPN settings

Open the three-dot menu for settings, live diagnostics and the Quick Settings
tile. On older Android versions add the tile from the system tile editor.
Saving a routing change reconnects the tunnel. A manual disconnect preserves
the identity and cancels automatic reconnect until the next connection.

- **Automatic** uses the coordinator's UDP port with raw TCP on 443 as backup.
  Start [the fallback listener](../docs/fallback.md) on the coordinator for this
  to work. A network that requires HTTPS may reject the TCP connection.
  UDP and TCP settings constrain the coordinator path. Direct peer links
  can still use UDP.
- **Mesh DNS** handles names such as `web.pilot.mesh` at the VPN resolver.
  Ordinary queries use the underlying network. The split applies to IPv4
  UDP port 53 on the configured resolver. Apps using independent resolvers,
  encrypted DNS or TCP may bypass it. Large answers requiring TCP retry can
  fail. Android 9 forwards A and AAAA queries only.
- **Exit gateway** lists gateways in the signed routes. Selecting one sends
  public IPv4 through the gateway, sets public DNS to 1.1.1.1 through it
  and blocks IPv6 outside the mesh. Local LAN destinations outside the mesh may be unreachable.
  The VPN retains its routes during engine retries. Android can remove the
  routes when the VPN stops. This is not a system lockdown VPN.
- **App exclusions** lets selected launchable apps bypass mesh routing,
  DNS and the exit. Blood Mesh itself uses the underlying network.
- **Reconnect on boot** resumes a previously active, enrolled VPN after
  boot and unlock with retained Android VPN consent. The service monitors
  network changes and retries interrupted sessions with backoff.

## Connection animation

The two liquid loops join when the VPN reports a connection. Drag the liquid
to rotate it. Android's Remove animations setting switches to still frames.
The animation runs in a local Android System WebView with network and file
access disabled. The VPN controls and status labels are native Android views.

Open `liquid.html` to preview the shared renderer. Run
`node android/liquid.test.cjs` from the repository root to check the crossover
in both connection states, rotation and reduced motion.

## Unit tests

Run `gradle -p android testDebugUnitTest`. This also builds the engine.
Run `uv run android/invite.test.py` for invitation round trips. For the DNS
packet tests, compile `android_dns_test.c` with `cc` and run it. On Linux link
`tun_linux.c` and `tun_shim.c` with `-Wl,--wrap=send` as well.

## Build

Use JDK 21, Gradle 9.8.2, Android SDK 36, build tools 36.1.0, Docker and OpenSSL.
Set ANDROID_HOME and run `bash android/package.sh` from the repository root.
Gradle builds the static Blood engine and packages it in the ARM64 native directory.
The signed output is `android/build/BloodMesh-arm64.apk`. The local pilot signing
key and password live in `~/.android/blood-mesh-development/`. Keep both private and
back them up together for compatible updates. Use separate production signing
credentials for distribution. Android APK signing uses platform-supported RSA.

## Enrollment checks

From the Android directory, set `MESH_BIN` to the absolute path of the host
`mesh-core` binary and `MESH_CLI` to the installed `mesh` launcher. Run
`gradle testDebugUnitTest`. With both paths set, the tests exercise the
native key and signature checks, a disposable foreground coordinator and
the owner CLI. Without them, the corresponding integration checks are skipped.

## Test policy enrollment

After installing the current owner CLI, run these from the repository root.
Adjust both paths for a custom installation prefix.

```sh
export MESH_CLI="$HOME/.local/bin/mesh"
export MESH_BIN="$HOME/.local/lib/blood-mesh/mesh-core"
uv run android/test-policy.py
```

The test starts a disposable loopback network, decodes a real QR image and
exercises the Android enrollment client against the owner’s TLS service.
It checks that a second request from the same phone recovers its profile
and a different phone cannot reuse the invitation.

## Local acceptance test

Build the test image with `nat-test/build.sh OUT` in a fresh directory.
Run `LINUX_MESH="$PWD/OUT/mesh" bash nat-test/android.sh start`.
Create a QR image with `uv run android/invite.py 10.0.2.2:51828 .blood/android-pilot/phone.ticket .blood/android-pilot/phone.png`.
Import it on the emulator. Request `http://web.pilot.mesh:8000/` from another
process and check for HTTP 200 and `Blood Mesh pilot connected`. Select TCP
and exit `web`. The isolated site `http://203.0.113.50:8000/` should respond
with `Blood Mesh simulated public HTTP`. Test disconnect and reconnect from
Quick Settings. Forget the network, delete the invitation from Downloads
and run `bash nat-test/android.sh stop`.

The signed 0.4 passed an update from 0.3, QR enrollment, HTTP by name, IPv6
and stand-in, and a reconnect on an Android 16 emulator. Earlier versions
exercised a Wi-Fi/mobile data handoff, reconnect on boot, Quick Settings, app
exclusions, TCP fallback and the isolated exit there. Physical phones and
extended Doze remain untested.

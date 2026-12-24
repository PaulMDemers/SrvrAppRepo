# Run the reference repositories

Use these two development mirrors to try a complete release and install
cycle. They share a build of SrvrOS. Each has its own catalog root,
package publisher, HTTPS certificate and CA.

| Mirror | Signed packages | Example guest origin |
| --- | --- | --- |
| Profile | Hello, Postcard, Units | `https://10.0.2.2:8443` |
| System | System Hello, tree | `https://10.0.2.2:9443` |

## Build and verify

Follow the [build prerequisites](../README.md#build-a-development-mirror)
through dependency installation. From SrvrAppRepo, run

```sh
make -j4 reference
```

The target builds the native binaries, signs both catalogs, stages and
promotes generation 1 to each **development** channel and verifies the
promoted directories using exported public pins. Inspect
`build/reference/verification.json` for the package counts, expiry,
generation and SHA-256 fingerprints. Completion requires both audits.
If a build was interrupted or the directory already exists, choose a
fresh destination with `make reference REFERENCE=build/another`.
Keep an existing mirror to continue updating its clients.

The generated signing keys are for local development. Protect the entire
output directory. Only `client/profile` and `client/system` contain the
files intended for provisioning. Transfer them through an independent
trusted channel and compare the fingerprints with the original build
report. Never copy the publisher's `private` directory to a client or web
server. For an offline production root, follow the separate
[signing procedure](../README.md#keep-the-catalog-root-key-offline).

## Serve locally

Run these in separate terminals. The servers listen on loopback and
verify the selected release on startup. QEMU user networking maps the
host loopback interface to `10.0.2.2` inside the guest.

```sh
.venv/bin/python repo.py --base build/reference/profile serve --https --channel development --port 8443
.venv/bin/python repo.py --base build/reference/system serve --https --channel development --port 9443
```

Check the profile server with the public pins. Use the system port,
system pin directory and `--scope system` for the other server.

```sh
pins=build/reference/client/profile
.venv/bin/python audit.py https://127.0.0.1:8443 --ca "$pins/ca.pem" \
  --root "$pins/root.json" --publisher "$pins/publisher.hex" \
  --min-generation 1 --min-hours 6 --json
```

This is a local example with disposable keys and short-lived metadata.
Use [release audits](release-audit.md) with an independently maintained
generation floor for recurring checks.

## Install in a disposable guest

With DHCP, accurate UTC and a persistent profile, copy the three files in
`client/profile` to `/fat/repo` on the guest disk and run

```sh
srvpkg trust /fat/repo/publisher.hex Reference
srvpkg update https://10.0.2.2:8443 /fat/repo/root.json /fat/repo/ca.pem
srvpkg search units
srvpkg install --repo org.srvrtools.units
srvapp run org.srvrtools.units -- --convert 32 F C
```

Expect `0 C`. Open **Units** from desktop Search for interactive conversions.

For the system mirror, provision the guest boot archive with
`client/system/srvpkg-system.pub` and `client/system/srvpkg-system.conf`
under `/etc`. Append the **system** `ca.pem` to the CA bundle in that
disposable guest image only. Follow the
[system installation guide](../README.md#live-installation-over-https).
From an administrative shell on the guest, run

```sh
srvpkg system update
srvpkg system plan --repo srvros.tree
srvpkg system install --repo srvros.tree
/usr/bin/tree -L 1 /usr/bin
srvpkg system check
```

Run `make vm-reference` for a fully automated test. It creates fresh
mirrors on ephemeral ports and provisions both sets of public files
in one disposable guest. It installs Units and tree, promotes the
system release first, verifies that the profile still sees generation 1,
then renews the profile's original package set at generation 3. It promotes
the staged profile update at generation 4 and checks both stores. The test leaves
your development mirrors untouched. To exercise the two packages
separately, run `make vm-units`, then `make vm-tree`.

## Publish a new release

This example updates the profile mirror. The server keeps serving
generation 1 while the new generation is being prepared.

```sh
base=build/reference/profile
.venv/bin/python repo.py --base "$base" units --revision 2
.venv/bin/python repo.py --base "$base" publish --strict "$base/units-1.0.0-2.srvpkg"
.venv/bin/python release.py --base "$base" --min-hours 6 stage
.venv/bin/python release.py --base "$base" check 2
.venv/bin/python release.py --base "$base" --min-hours 6 promote 2 development
```

This example assumes no renewals since the initial build. Use the actual
staged generation for promotion and the returned channel generation for
the HTTPS audit floor (`--min-generation 2` in this example). See
[automatic renewal](../README.md#renew-release-channels) to keep serving
a selected release when other channels advance. Run `srvpkg update` in the guest,
then review **Updates** in Packages. Use Ctrl+C to stop each server.

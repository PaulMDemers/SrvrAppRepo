# SrvrAppRepo

Publish signed SrvrOS profile applications to a static directory. The reference
apps are the SDK's Hello and Postcard, which reads Hello's greeting.
A publisher signs each `.srvpkg` and a separate set of repository keys
signs the catalog with [python-tuf](https://github.com/theupdateframework/python-tuf).
The native client uses the same package verification and profile installer as
Files and local `srvpkg install FILE`.

## Build a development mirror

Use Linux with Python 3.11+, OpenSSL 3, Make and a matched SrvrOS checkout
with the HTTPS repository client and dependency planner. Put it beside this
directory or export
`SRVROS=/absolute/path/to/SrvrOS`. Run the following from SrvrAppRepo.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
make build
.venv/bin/python repo.py init
.venv/bin/python repo.py tls-init
.venv/bin/python repo.py hello
.venv/bin/python repo.py postcard
.venv/bin/python repo.py publish build/hello-1.0.0-1.srvpkg build/postcard-1.0.0-1.srvpkg
.venv/bin/python repo.py serve --https
```

Run `init` and `tls-init` once per mirror. For an existing mirror, run only
`tls-init` to add HTTPS. The development keys and publisher state are in
`build/private/`. Keep that directory private and backed up. Only
`build/public/` belongs on a static server. The demonstration server binds
to loopback on port 8443 for HTTPS. Stop it with Ctrl+C. Use `--base /path` before
a subcommand for a separate mirror. All generated files under `build/` and
the virtual environment are ignored by Git.

### Development certificates

`tls-init` creates a dedicated test CA, discards its issuing key and writes a
30-day server certificate and private key under `build/private/tls/`. The
certificate covers `localhost`, `127.0.0.1` and QEMU's `10.0.2.2`. Keep
`server-key.pem` on the host. The server presents `server.pem`. Transfer
only `ca.pem` from this directory to the client. To renew, move the old
TLS directory to private storage, repeat `tls-init` and supply the new public
CA alongside the original TUF root on the next explicit HTTPS update.

## Use the repository

For a disposable test, `make vm` builds the ISO and exFAT image, creates
a separate mirror, copies public trust files into a temporary disk,
and boots QEMU with a virtio RNG. It checks CA rejection, HTTPS refresh,
planning, automatic installation of Hello for Postcard,
resource lookup, refusal to remove a required package, upgrade and rollback.
The test uses an automatically assigned port.

For manual testing in an existing persistent profile, transfer **only**
`build/private/root.json`, `build/private/publisher.hex` and
`build/private/tls/ca.pem` through an independently trusted channel. Check
their file hashes against the output of `init` and `tls-init`. The root
authorizes metadata. The publisher key authorizes installed code. The CA
authenticates the HTTPS server. Keep the guest UTC clock accurate and
provide a source of kernel entropy such as a virtio RNG. With QEMU user
networking and the default host port, run these commands in SrvrOS Terminal
after DHCP.

```sh
srvpkg trust /fat/repo/publisher.hex "Reference publisher"
srvpkg update https://10.0.2.2:8443 /fat/repo/root.json /fat/repo/ca.pem
srvpkg source
srvpkg search hello
srvpkg download example.hello /fat/hello.srvpkg
srvpkg install --repo example.hello
srvpkg list
srvapp run example.hello -- --check
```

`download` is optional and requires a new output path. Installation by ID
fetches the package directly. The expected greeting is `Hello from SrvrOS!`.

### Install Postcard with its exact dependency

Postcard uses the active Hello bundle's greeting at launch. Its recipe pins
Hello 1.0.0 revision 1. On a fresh profile, the following plan prints
`Install example.hello 1.0.0-1` followed by `Install example.postcard 1.0.0-1`.
If Hello is already active at that release, the first line says `Keep`.

```sh
srvpkg plan example.postcard
srvpkg install --repo example.postcard
srvapp run example.postcard -- --check
```

The check reads the installed resource. To display the postcard on the
desktop use `srvapp open example.postcard`. The preview downloads and
verifies the required packages without activating them. Installation repeats
verification and activates dependencies first. Each activation commits
separately. A storage failure may leave completed dependencies installed.

### Publish an upgrade

In a second host terminal, make a higher packaging revision. For an existing
signed profile package use `publish PATH` directly. The publisher accepts
only packages verified by the development publisher public key.

```sh
.venv/bin/python repo.py hello --revision 2
.venv/bin/python repo.py publish build/hello-1.0.0-2.srvpkg
```

Postcard protects its exact dependency. If you installed it, run
`srvpkg remove example.postcard` before upgrading Hello. Refresh and
switch releases in the same guest profile.

```sh
srvpkg update
srvpkg install --repo example.hello
srvpkg list
srvpkg rollback example.hello
srvpkg list
```

The catalog advertises one release per ID. After publishing Hello revision 2,
a fresh profile needs a matching Postcard release or a mirror that still lists
Hello revision 1. An installed revision 1 continues to satisfy the original
Postcard recipe. The publisher currently permits incomplete catalogs.

## Publication contract

- `packages/hello/recipe.json` describes a profile package. The OS builds
  the example executable and supplies the manifest, greeting, packer and
  bundle validator. Only the staged executable is stripped of debug data.
- `packages/postcard/` contains a native app, a bundle manifest, a package
  recipe and a makefile fragment. It builds against the OS SDK from the sibling
  checkout. Required releases come from the signed package manifest, so
  Postcard uses the same repository metadata format as Hello.
- `pool/<sha256>.srvpkg` is immutable. Each package ID has one current release.
  The private catalog rejects downgrades and replacement of a release with
  different bytes. Old archives remain available for clients with older indexes.
- `metadata/1.root.json` is the initial TUF root. The signed targets file lists
  each archive's path, size, whole-file SHA-256, ID, name, version and revision.
  Snapshot binds targets and timestamp binds snapshot. The server uses
  unversioned metadata names with consistent snapshots disabled. Publish the
  timestamp last. A client observing a partial refresh retains its old catalog.
- Every publication advances all three online metadata versions. Run
  `.venv/bin/python repo.py publish` without paths to refresh expiry before
  the 24-hour timestamp expires. Snapshot lasts seven days, targets 30 days
  and the development root one year. A failed publication may leave an
  unreferenced immutable archive or skip a version.
- `make test` runs host integration tests with the standard Python TUF client
  and the native C client against ephemeral loopback mirrors. Run tests and
  builds sequentially in a shared OS checkout.

## Scope

This is a local development mirror. The native client supports one pinned
root and one HTTPS origin per profile, canonical compact TUF
1.0.31 metadata, one Ed25519 key per role, and up to 128 current releases in
a 64 KiB index. It checks expiry and generation rollback using the stored
catalog. HTTPS supports DNS names and IPv4, TLS 1.2 and 1.3, and a supplied
PEM CA file up to 8 KiB. The client saves that file with the catalog and
refuses subsequent HTTP downgrades. For older local HTTP fixtures, use
`repo.py serve` on port 8080 and a separate test profile. The native client
resolves exact dependencies within a limit of 16 downloads and 64 MiB of
expanded archives. TUF root rotation, delegations, version ranges and
system installation remain open.
The development publisher keeps all roles on one host. Separate key custody,
trusted time and a rotation procedure are prerequisites for public operation.

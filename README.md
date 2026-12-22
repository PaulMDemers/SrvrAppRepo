# SrvrAppRepo

Publish signed SrvrOS profile applications to a static directory. The reference
package is the SDK's Hello app. A publisher signs each `.srvpkg` and a separate
set of repository keys signs the catalog with [python-tuf](https://github.com/theupdateframework/python-tuf).
The native client uses the same package verification and profile installer as
Files and local `srvpkg install FILE`.

## Build a development mirror

Use Linux with Python 3.11+, OpenSSL 3, Make and a matched SrvrOS checkout
with the repository client. Put it beside this directory or export
`SRVROS=/absolute/path/to/SrvrOS`. Run the following from SrvrAppRepo.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
make build
.venv/bin/python repo.py init
.venv/bin/python repo.py hello
.venv/bin/python repo.py publish build/hello-1.0.0-1.srvpkg
.venv/bin/python repo.py serve
```

Run `init` once per mirror. The development keys and publisher state are in
`build/private/`. Keep that directory private and backed up. Only
`build/public/` belongs on a static server. The demonstration server binds
to loopback on port 8080. Stop it with Ctrl+C. Use `--base /path` before
a subcommand for a separate mirror. All generated files under `build/` and
the virtual environment are ignored by Git.

## Use the repository

For a disposable test, `make vm` builds the ISO and exFAT image, creates
a separate mirror, copies its two public trust files into a temporary disk,
and boots QEMU. It checks download, install, execution, a second release,
rollback and execution again. The test uses an automatically assigned port.

For manual testing in an existing persistent profile, transfer **only**
`build/private/root.json` and `build/private/publisher.hex` through an
independently trusted channel. Check their file hashes against the output of
`init`. The root authorizes metadata. The publisher key authorizes installed
code. Keep the guest UTC clock accurate. With QEMU user networking and the
default host port, run these commands in SrvrOS Terminal after DHCP.

```sh
srvpkg trust /fat/repo/publisher.hex "Reference publisher"
srvpkg update http://10.0.2.2:8080 /fat/repo/root.json
srvpkg search hello
srvpkg download example.hello /fat/hello.srvpkg
srvpkg install --repo example.hello
srvpkg list
srvapp run example.hello -- --check
```

`download` is optional and requires a new output path. Installation by ID
fetches the package directly. The expected greeting is `Hello from SrvrOS!`.

### Publish an upgrade

In a second host terminal, make a higher packaging revision. For an existing
signed profile package use `publish PATH` directly. The publisher accepts
only packages verified by the development publisher public key.

```sh
.venv/bin/python repo.py hello --revision 2
.venv/bin/python repo.py publish build/hello-1.0.0-2.srvpkg
```

Refresh and switch releases in the same guest profile.

```sh
srvpkg update
srvpkg install --repo example.hello
srvpkg list
srvpkg rollback example.hello
srvpkg list
```

## Publication contract

- `packages/hello/recipe.json` describes a profile package. The OS builds
  the example executable and supplies the manifest, greeting, packer and
  bundle validator. Only the staged executable is stripped of debug data.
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
root and one numeric IPv4 HTTP origin per profile, canonical compact TUF
1.0.31 metadata, one Ed25519 key per role, and up to 128 current releases in
a 64 KiB index. It checks expiry and generation rollback using the stored
catalog. HTTP exposes requests and permits disruption. The native client
does not implement root rotation, delegations, HTTPS, automatic dependency
resolution or system installation. Install required exact releases separately.
The development publisher keeps all roles on one host. Separate key custody,
trusted time and a rotation procedure are prerequisites for public operation.

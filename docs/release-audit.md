# Audit a deployed release

Run `audit.py` against a local channel promoted with `release.py`, an
exact copy of the channel's public files or a deployed HTTPS origin.
A local copy needs only `metadata/` and `pool/`.
The audit never opens the working catalog, staged catalog, release store
identity or any private signing key. It leaves the deployment unchanged.

Use the [matched checkout and Python environment](../README.md#build-a-development-mirror)
with the SrvrOS package tools and host bundle validator built. Set
`SRVROS` if the checkout is elsewhere. Check the audit host's UTC clock.

## Choose trusted inputs

1. Provision a public TUF root JSON and the package publisher's Ed25519
   public key independently of the deployed files. Use the same root and
   publisher as the intended clients. Keep both pins outside the tree.
   The publisher file can be a public PEM or the native 64-character
   lowercase hexadecimal key with an optional newline.
2. Choose `--scope profile` (default) or `--scope system`. For a system
   mirror use the **system** publisher pin. A profile root and a CA trust
   bundle cannot authorize a system package.
3. Set `--min-generation` to the lowest acceptable catalog generation
   using a trusted deployment record. The default is 1. The audit has no
   persistent state. Advance this floor for subsequent runs to detect a
   rollback to older, still valid metadata.
4. Set `--min-hours` to the required remaining metadata lifetime, for
   example the time until the next scheduled check plus time for a fix.
   The default 0 checks validity at audit time.

## Check local files

For a promoted local channel, run

```sh
.venv/bin/python audit.py build/releases/stable \
  --root /etc/srvr-mirror/profile.root.json \
  --publisher /etc/srvr-mirror/publisher.hex \
  --min-generation 3 --min-hours 6
```

For a separate copy of a system release, request one JSON result on stdout.

```sh
.venv/bin/python audit.py /srv/mirrors/system \
  --scope system --root /etc/srvr-mirror/system.root.json \
  --publisher /etc/srvr-mirror/system.pub \
  --min-generation 8 --min-hours 2 --json
```

## Check a channel over HTTPS

Serve the chosen channel at the root of its own HTTPS origin. Provide
a DNS name or IPv4 address and optional port. Omit credentials, paths,
queries and fragments. The audit verifies the server's hostname and
certificate chain with the host trust store. To use a private CA, add
`--ca /etc/srvr-mirror/ca.pem`.

```sh
.venv/bin/python audit.py https://apps.example.org \
  --root /etc/srvr-mirror/profile.root.json \
  --publisher /etc/srvr-mirror/publisher.hex \
  --min-generation 3 --min-hours 6 --timeout 300 --json
```

The verifier uses one origin. It rejects HTTP, redirects and unexpected
response statuses. Configure the host to return 404 for the next missing
versioned root and a missing optional `extras.json`. The verifier requests
only fixed metadata names until it has verified signatures, hashes, expiry
and the generation floor. It then downloads **every** indexed archive,
one at a time. Plan bandwidth accordingly.

The limits are 65 roots of 4 KiB each, 2 KiB each for timestamp and
snapshot, 64 KiB per targets index and 128 packages of at most 36 MiB
each. Every archive must match its signed length and SHA-256. The client
uses a 20-second socket timeout. The CLI caps the entire HTTPS check at
300 seconds by default. Set `--timeout` to 1–3600 seconds. A second read
of the timestamp detects a release switch during the audit. Remote checks
cannot enumerate unlisted files or inspect symlinks on the server.

## Interpret results

A successful check exits 0. The human summary gives the scope, catalog
generation, current root version, package count and earliest active
metadata expiry in UTC. JSON includes `ok`, those same fields, delegation
status and SHA-256 fingerprints. `root_sha256` identifies version 1 for
comparison with the staging report. `pinned_root_sha256` identifies the
supplied client root, `active_root_sha256` the newest root, and
`publisher_sha256` the supplied key file bytes. Compare `timestamp_sha256`
with the fingerprint from the latest promotion or
[renewal](../README.md#renew-release-channels) for that channel.
Renewal changes both the generation and the timestamp fingerprint even
when every package stays the same. A newer generation may also satisfy
the minimum.

The verifier checks the entire root history including the exact pinned
version, both signatures on each transition, active role expiry, signed
metadata versions, linked lengths and hashes, and delegated paths. It
then checks every archive, publisher signature, package identity, scope,
dependency graph and planner limit. Superseded roots may have expired.
System releases cannot delegate targets. Local checks reject unexpected
files and linked entries. Only managed channel links at the top level are
accepted. The channel generation must match the signed timestamp.

A failed check exits 1. With `--json`, read the `error` field when
`ok` is false. Incorrect command syntax exits 2. If a promotion or renewal
changed the channel during verification, retry against the new generation.
For a persistent failure, check the pins, clock and deployment record.
Compare the tree to the staged release and restore a verified copy or
[promote a corrected generation](../README.md#stage-and-promote-a-release).
Keep the generation floor in force. A local check can help distinguish a
publication problem from a serving or network problem.

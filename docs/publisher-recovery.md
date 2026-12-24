# Publisher recovery and package signing policy

Use matched versions of SrvrAppRepo and SrvrOS, including the host tools.
The examples use a disposable profile publisher at `build`. Substitute the
system publisher directory for system packages. Keep each publisher's
private state and release stores on storage that supports file and directory
syncs, same-filesystem renames and process locks. Publish from one host.

## Resume after an interruption

Pause workers and keep serving the last verified release channel. Run

```sh
base=build
.venv/bin/python repo.py --base "$base" recover
.venv/bin/python repo.py --base "$base" check
.venv/bin/python release.py --base "$base" health --full
```

Run the last two checks only for an initialized catalog and release store,
respectively. Recovery takes the publisher lock for each of the application
and CA trees. It returns one result per configured tree.

- `clean` means no journal is pending.
- `uncommitted` means the reservation never changed. The previous generation
  remains selected. Retry the requested operation. Unused local role keys
  move to a private `.unused-roles-*` directory for inspection. Offline
  approvals remain available for an identical retry.
- `completed` means the new generation was reserved. Recovery reinstalls
  the exact recorded metadata, ending with the signed timestamp. Check
  the resulting version before issuing another publication.

The publisher flushes package bytes and role keys before advancing
`private/catalog.json` or `private/ca/generation`. A checksummed
`.publication.json` holds the old and new reservation fingerprints and
the signed metadata until all public replacements are durable. Regular
writes also reconcile pending work. Health reports `publication-pending`.
A damaged journal or conflicting reservation stops recovery. Preserve both
copies and follow the [restore procedure](disaster-recovery.md). Never reset
a version counter or discard a journal by hand.

A channel switch can leave an unused generation. Check the actual symlink,
retry the operation if necessary and use normal collection for inactive
generations. Staging files left by an abrupt stop may require inspection.
A working directory can contain mixed metadata during repair. Serve a
promoted channel. File syncs cannot establish the behavior of a particular
disk controller during an outage.

## Rotate a package signing key

Review the working selection and every deployed channel. Include any
older installed system archives needed for repair or rollback, packages
from additional release stores and offline releases you intend to keep.
Use one `--keep PATH` per additional verified archive. The current catalog
and active channels under `$base/releases` are included automatically.
Back up the publisher and pause any other signing jobs.

```sh
base=build
.venv/bin/python publisher.py --base "$base" rotate
.venv/bin/python publisher.py --base "$base" export build/rotation.pin
.venv/bin/python repo.py --base "$base" check
```

Record the digest and active key from the output. The private catalog
atomically selects the new Ed25519 signer after its private key is durable.
The built-in packers use it automatically. For an external packer, use
`private/publisher-ACTIVE_HEX.pem` in place of the original
`private/publisher.pem`. Keep `publisher.hex` and `publisher.pub` unchanged.
They identify the owner of earlier installations, stores and backup records.
Only exact retained archive hashes can use a retired signer. The policy is
append-only and bounded to 64 KiB. If a proposed change exceeds the limit,
the old pin remains active. Monitor pin size and plan a new enrollment
before exhausting that space.

After an interruption run `export` to a fresh path and inspect the active
key before requesting another rotation. Export never includes private keys.
After verifying the transition and a new backup, retire obsolete private
keys under your key custody procedures. Rotation leaves those files in
place. Catalog roles, delegated signers, CA roots and backup transfer keys
have separate lifecycles.

## Enroll a signed publisher feed

Use one canonical HTTPS origin per feed. Serve `/publisher.feed` from
`$base/public/publisher.feed` alongside the selected channel. The built-in
server handles this mapping. Static deployments must update this file
separately from immutable generations and exports. Keep it available
during a channel outage and disable stale caching. Test the mapping from
the client before enrolling it.

```sh
base=build
.venv/bin/python publisher.py --base "$base" feed-init https://apps.example
.venv/bin/python release.py --base "$base" renew-due
```

Record the printed SHA-256, sequence, authority and a copy of the public
file independently. Keep the private Ed25519 authority under
`private/feed-KEY.pem` protected like the package signer. It is a
separate online key on the same publisher. Anyone controlling it could
authorize a replacement package signer. This mode assumes the publisher
host is trusted.

* For profiles, trust the original owner and provision the **signed** file
  with `srvpkg publisher-policy /fat/repo/publisher.feed SHA256`. Verify
  the initial digest out of band. Enable HTTPS catalog refresh for that
  origin and enroll applications in automatic updates as appropriate.
* For live systems, use the signed file as the trusted
  `initramfs/etc/srvpkg-system.pub` alongside the matching HTTPS repository
  configuration. Start with `srvpkg system update`. Enable system updates
  only where unattended installation is authorized.
* For image construction, use the signed pin with `system_install.py
  --system-key`. Keep the same pin for image assembly. The builder checks
  the newest accepted feed in `repository/verified/source.json` against it.
  Online `audit.py --publisher` also checks the served
  policy against the supplied signed pin.

Run the existing renewal worker frequently. Each feed lasts 48 hours and
is renewed when 24 hours or less remain. Use `publisher.py --base build
feed-renew` for immediate renewal. Rotation and revocation issue a new
signed feed before returning. Check `release.py health` for the sequence,
digest, expiration and signing key problems. An interrupted public write
can be completed with `repo.py recover`. A conflicting newer public file
requires investigation before proceeding.

The client refreshes policy before catalog metadata. A valid revocation
survives a failed catalog download. A replay, fork, different authority,
invalid signature or expired feed stops refresh. A stale pin blocks new
installations until a successful refresh. Known bans persist while offline.
Keep clocks accurate. A mirror can withhold an unseen change until the
previous signed feed expires. Clients cannot learn new bans while offline.

## Restore or replace the feed authority

Pause signing and retain both the local state and the newest independently
authenticated public checkpoint. Verify the package signer for the active
key is available. Use the [backup procedure](disaster-recovery.md) first
if the catalog or package signer is missing. A restored authority with its
latest state intact can resume via `feed-renew`. If the authority key was
lost or compromised, use a checkpoint whose contents you trust.

```sh
.venv/bin/python publisher.py --base build feed-recover /secure/latest.feed --sha256 "$digest"
```

Recovery requires the same owner, scope and existing origin, preserves
the full policy prefix and advances the sequence under a new authority.
An expired checkpoint can be used for this offline operation. Re-enroll
clients with the new signed bytes and independently confirmed digest.
Automatic refresh cannot authorize the authority change. Keep the previous
private key out of service and make a new verified backup. A client that
has accepted conflicting history needs separate investigation.

## Deliver a manual pin

**Deliver the public file and confirm its SHA-256 independently.** The manual export
is an operator-provisioned trust anchor. It carries no signature of its own.
A digest copied from the same untrusted mirror provides no authorization.
Apply the pin before shipping new packages. Older clients and profiles
without the new pin continue using their previous trust decisions.

- On a profile, first enroll the original key with `srvpkg trust`. Then run
  `srvpkg publisher-policy /fat/repo/rotation.pin SHA256`, substituting the
  independently confirmed lowercase digest. Reapplying identical bytes is
  safe. Older or divergent histories are refused. Keep the original key
  record. Do not enroll the replacement key as another publisher.
- For a system deployment, put the verified system pin in the trusted
  image at `initramfs/etc/srvpkg-system.pub`, rebuild and boot the image.
  Protect the boot version against rollback. Keep the prior image isolated.
- For offline verification use the pin as the sole `--trusted-key` or
  `--system-key` as appropriate. Pass it to the image installer in place
  of the old publisher PEM and to `audit.py --publisher`. Refresh the
  public `private/publisher.pub` copy on any separate extras signer with
  the authenticated profile pin. Keep the original on the main publisher.

## Revoke a release immediately

For a bad Hello 1.0.0 revision 1, pause affected channels and run

```sh
base=build
.venv/bin/python publisher.py --base "$base" revoke example.hello 1.0.0 1
.venv/bin/python publisher.py --base "$base" export build/emergency.pin
.venv/bin/python release.py --base "$base" health --full
```

For a manual deployment, distribute the updated pin using the same
independent check. Enrolled feeds already carry the decision. Check
`srvpkg revoked` or `srvpkg system list` after refresh. The next opted-in
automatic update check attempts a newer, verified replacement on the
configured source. Holds, dependency constraints and scope still apply.
A blocked update calls for operator repair or removal. The ban follows
the exact ID, version and revision across repacks and later rotations. The
publisher refuses to sign or renew that selection and health flags
`package-revoked`. Publish a higher revision with matching dependencies,
or withdraw the package and its affected dependents. Stage, audit and
promote a safe selection to each affected channel. Capture a fresh backup
and record the policy digest even if no generation changed.

A policy change does not edit immutable releases, remove cached bytes,
stop running processes or reach offline clients automatically. On updated
profiles the native client rejects fresh and cached installs, managed
launch by ID and rollback to a revoked release. Replace or remove installed
copies. On a live system, use `srvpkg system check` and replace or remove
the affected packages together. Recovery can still read signed historical
bytes to restore transaction consistency. System binaries already on disk
can still execute. Keep the system isolated until it passes verification.

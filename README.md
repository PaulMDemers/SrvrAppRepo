# SrvrAppRepo

Publish signed SrvrOS profile apps or [system packages](#system-packages) to a static directory. The reference
apps include the SDK's Hello, Postcard (which reads Hello's greeting),
and [Units](#units), a standalone desktop converter.
A publisher signs each `.srvpkg` and a separate set of repository keys
signs the catalog with [python-tuf](https://github.com/theupdateframework/python-tuf).
The native client uses the same package verification and profile installer as
Files and local `srvpkg install FILE`.

For a complete example, [build both reference mirrors](docs/reference.md)
with `make reference` after installing dependencies. This creates five
signed packages across independent profile and system catalogs, exports
public client files and audits both development channels.

For [publisher interruption recovery, package key rotation and emergency
revocation](docs/publisher-recovery.md), use the matched SrvrOS policy
tools. Package signing policy is independent of catalog root rotation.
For automatic delivery, [enroll a signed publisher feed](docs/publisher-recovery.md#enroll-a-signed-publisher-feed).
It carries revocations even when a channel cannot be refreshed. Existing
automatic update preferences control replacement of affected installations.

## Build a development mirror

Use Linux with Python 3.11+, OpenSSL 3, Make and a matched SrvrOS checkout
with automatic CA updates and the dependency planner. Put it beside this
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

Run `init` and `tls-init` once per mirror. To separate the root key before
first publication, see [offline root custody](#keep-the-catalog-root-key-offline).
For an existing mirror, run only `tls-init` to add HTTPS. The development
keys and publisher state are in `build/private/`. Keep that directory private and backed up. Only
`build/public/` belongs on a static server. The demonstration server binds
to loopback on port 8443 for HTTPS. Stop it with Ctrl+C. Use `--base /path` before
a subcommand for a separate mirror. All generated files under `build/` and
the virtual environment are ignored by Git.

### Check a proposed publication

The reference mirror offers one release per package ID. If Postcard pins
Hello revision 1, replacing only Hello with revision 2 would prevent a fresh
Postcard install. Preview a matching pair, publish it, and verify the result.

```sh
.venv/bin/python repo.py hello --revision 2
.venv/bin/python repo.py postcard --revision 2 --hello-revision 2
.venv/bin/python repo.py publish --dry-run build/hello-1.0.0-2.srvpkg build/postcard-1.0.0-2.srvpkg
.venv/bin/python repo.py publish --strict build/hello-1.0.0-2.srvpkg build/postcard-1.0.0-2.srvpkg
.venv/bin/python repo.py check
```

- `--dry-run` checks the proposed package set and prints the next
  generation and releases. It uses no metadata signing keys, reserves no
  generation and writes nothing to the public tree.
- `--strict` repeats the package checks under the publish lock. It also
  checks the signed metadata, including expiry and size, before exposing
  new archives or reserving the generation.
- `check` reads the published application mirror offline under a shared
  lock. It compares the public root and generation with the publisher's
  local state, verifies TUF signatures and metadata links, then checks every
  indexed archive, publisher signature, manifest and dependency plan.
  It leaves the mirror unchanged. Run it on the publisher with its
  original `private/root.json`, `private/catalog.json` and
  `private/publisher.pub`.

The package checks reject duplicate application IDs, missing or mismatched
requirements, cycles, and fresh installations exceeding 16 downloads
or 64 MiB of expanded archives. Shared dependencies count once per plan.
A particular profile may still have conflicts with installed applications.
The checks cover the application catalog, excluding the separate CA mirror
and unreferenced pool files. Plain `publish` still allows deliberately
incomplete dependency sets for development fixtures until a package
signing policy is enabled. A policy always enables strict checks.

### Delegate profile packages

With an updated SrvrOS client, a profile mirror can use a separate TUF
targets role for selected IDs. For example, delegate Hello while keeping
Postcard in the parent catalog.

```sh
.venv/bin/python repo.py publish --dry-run --delegate example.hello
.venv/bin/python repo.py publish --delegate example.hello
.venv/bin/python repo.py check
```

Repeat `--delegate ID` for additional packages. Assignments persist across
updates, withdrawals and republication. Use `publish --reclaim ID` to move
a package back. The mirror continues to publish `metadata/extras.json`
even when empty. This format requires the updated profile client. Older
clients reject the new snapshot.

By default, the publisher creates a development `extras.pem` alongside
its metadata keys. Root rotation replaces that local role key too. The
parent signs a sorted list of exact archive paths and authorizes only the
extras key to sign their index. Both indexes share a generation. Delegated
publication always checks the full dependency graph. The client still
verifies package publisher signatures. System packages and CA bundles
use their existing independent policies.

Run `make vm-delegations` to install Postcard with delegated Hello over
HTTPS, test the offline cache, replace the separate signer during a root
rotation, update Hello and roll back.

### Sign the delegated index separately

To keep the extras key off the mirror host, choose this workflow on the
first delegated publication. Both hosts need this checkout, the Python
environment and SrvrOS package tools. Use a separate signer directory.
The example assumes the mirror has already published generation 1 with
Hello and Postcard. Preview the change to confirm the next generation.

```sh
.venv/bin/python repo.py publish --dry-run --delegate example.hello
```

Transfer the trusted public `build/private/publisher.pub` and the exact
Hello archive to the signer. Verify the public key independently. On the
signer run the first command once, then sign the complete set of packages
assigned to extras for generation 2.

```sh
.venv/bin/python repo.py --base approval extras-init publisher.pub
.venv/bin/python repo.py --base approval sign-extras 2 hello-1.0.0-1.srvpkg
```

Keep `approval/private/` on the signer. Return only `approval/extras.pub`
and `approval/extras-2.json` to the mirror operator. Confirm the public
key fingerprint with the signer before pinning it on the mirror.

```sh
.venv/bin/python repo.py publish --delegate example.hello \
    --extras-key extras.pub --extras-metadata extras-2.json
.venv/bin/python repo.py check
```

Each subsequent publication, including expiry refresh and `rotate-root`,
requires `--extras-metadata` for the next generation. Sign every delegated
archive again, including unchanged releases. Supply no archives to
`sign-extras` for an empty role. Keep the numbered approvals on the signer.
A second signing attempt cannot overwrite an existing output. The mirror
rejects missing, stale, mismatched or unauthorized approvals before
reserving a generation. A root rotation preserves the pinned extras key
unless you explicitly supply a new `--extras-key` and matching approval.

#### Replace a lost extras key

This procedure assumes the top-level keys and package publisher are
still trusted. Pause publishing, preserve the current mirror and run
`repo.py check`. Provision a replacement signer with the original trusted
package publisher public key. Verify its new public fingerprint through a
separate channel. Have it sign the current delegated set for the next
catalog generation. For example, if the mirror is at generation 3, run

```sh
.venv/bin/python repo.py rotate-root --extras-key replacement.pub \
    --extras-metadata extras-4.json
.venv/bin/python repo.py check
```

Distribute the new root version and fingerprint as described under
[Rotate catalog signing keys](#rotate-catalog-signing-keys). Verify the
transition on a test profile with `srvpkg rotate-root VERSION`, then
check `srvpkg source` and the package list. Resume publishing with only
the replacement signer. Existing clients can retain their old catalog
until they refresh. If the top-level trust anchor is lost, this procedure
cannot restore it.

### Withdraw an application

Use a new catalog generation to stop offering an application. Preview the
change before publishing it.

```sh
.venv/bin/python repo.py publish --dry-run --withdraw example.postcard
.venv/bin/python repo.py publish --withdraw example.postcard
.venv/bin/python repo.py check
```

Withdrawal always enables strict checks. The resulting catalog must have
at least one application and satisfy all remaining dependencies. Repeat
`--withdraw ID` for multiple IDs or supply updated archives for other
packages in the same publication. Restoring a withdrawn ID requires a
newer release. Back up `private/catalog.json` to preserve that record.

Withdrawal leaves previously installed applications and archived pool
files intact. Clients see the change after a successful refresh. A withdrawn
package can still be available to a client with older, unexpired metadata.
Use `srvpkg auto-update plan` to identify enrolled packages absent from
the refreshed catalog.

### Export a static mirror

```sh
.venv/bin/python repo.py export build/release-2
```

Choose a new directory under an existing parent outside `public/` and
`private/`. Export verifies a single generation and assembles a copy
containing only its four metadata files and currently indexed application
archives. The copy is independent of the live pool. It excludes the CA
mirror, local keys, withdrawn archives and other unindexed files.
An existing destination is left alone. Verification failures leave
no partial destination.

Serve the exported directory as the application root. Keep the same
origin for existing clients and distribute the pinned root and publisher
public key separately to new clients. Export preserves signatures and
expiry dates. Publish fresh metadata before expiry and export again.

### Stage and promote a release

Use `release.py` on the publisher for a local static release pipeline.
After publishing, stage the current generation and check the generation
number in its JSON report. For example, to promote generation 3 with at
least six hours of metadata validity remaining, run

```sh
.venv/bin/python release.py --min-hours 6 stage
.venv/bin/python release.py check 3
.venv/bin/python release.py promote 3 development
.venv/bin/python release.py promote 3 testing
.venv/bin/python release.py --min-hours 6 promote 3 stable
```

The default store is `build/releases`. Use `--base` and `--store` before the
action to select another publisher and store. A store belongs to one
publisher key, bootstrap root and scope. Use a separate store for each
mirror. Serve only the selected channel directory over HTTPS. Keep its
origin stable and configure the server to follow the channel symlink
when resolving requests. Keep the store itself private to the operator.

Staging copies only verified public files into a numbered generation.
Promoting rechecks the actual files, role chain, expiry, package signatures
and dependency graph. By default, promotion requires the current publisher
generation. Promotion atomically switches a relative symlink on one filesystem.
Older generations remain available for inspection. To revert a package,
publish a corrected release in a newer generation. Use
[automatic channel renewal](#renew-release-channels) to keep different
package selections current while testing a candidate.

[Audit a deployed channel](docs/release-audit.md) locally or over HTTPS
with `audit.py`, the client's public pins and an expected minimum generation.
Use `--json` for recurring checks without access to publisher state.

### Renew release channels

Each channel keeps its own approved package set. Renewal re-signs the
**currently served** selection, including a locally signed extras index,
without advancing it to a newer set of packages. The working mirror in
`public/`, other channels, and previous release directories stay unchanged.
Run this separately for each profile or system publisher. The example
uses the default store under `build/reference/profile/releases`.

```sh
base=build/reference/profile
# Check once. Renew channels with 8 hours or less remaining.
.venv/bin/python release.py --base "$base" renew-due --within-hours 8
# Alternatively keep a foreground worker running, checking hourly.
.venv/bin/python release.py --base "$base" renew-due --within-hours 8 --every-minutes 60
```

The one-shot command is suitable for a scheduler. Each pass prints one JSON
object with a result per channel. The default window is eight hours, with
a range of 1–23 hours. Choose an interval shorter than this window and leave
time for verification and retries. The worker runs immediately, waits after
each pass and retries failed channels on the next pass. Stop it with Ctrl+C.
No scheduler is installed by the build. Collection is off unless you
[enable it explicitly](#schedule-collection-with-the-renewal-worker).
Use [repository monitoring](#monitor-repository-health) to keep a private
history of passes and receive local alerts.

- `unconfigured` means the link is absent. There is no implicit promotion.
- `fresh` means the signed metadata lasts beyond the window. This quick
  check does not read package bodies. Use `audit.py` for a full content audit.
- `renewed` includes the previous and new generations, expiry and timestamp
  fingerprint. Record the new generation and fingerprint for that channel.
- `error` leaves the old channel in place. The other channels are still
  checked. A one-shot run with any errors exits 1. Monitor every pass.

To force renewal before expiry, run

```sh
.venv/bin/python release.py --base "$base" --min-hours 6 renew stable
```

The publisher validates the signed metadata and checks the archive bytes,
publisher signatures and dependency graph while copying. It verifies the
new generation before switching the channel. Each generation uses a
separate copy of its archives. [Monitor free space](#monitor-and-limit-release-storage) and
[review retention](#collect-inactive-release-generations). Keep the release
store private and writable only by the trusted publisher.

**Generation numbers are shared across a publisher.** For example, stable
can serve revision 1 at generation 1 while development serves revision 2 at
generation 2. Renewing stable produces generation 3 with revision 1. A later
`promote 2 stable` re-signs the current staged selection as generation 4,
so clients can accept revision 2 without lowering their generation floor.
Use the generation returned by promotion for audits. Keep separate floors
per channel.

If development has moved on since testing, specify the channel and the
generation you reviewed. For example, to ship testing generation 2 to stable
while development is already on generation 3, run

```sh
.venv/bin/python release.py --base "$base" promote 2 stable --from-channel testing
```

This requires testing to still point to generation 2. It re-signs the
reviewed package set at a new generation for stable. If testing has renewed,
check the new generation before retrying. Cross-channel promotion rejects
package downgrades, changes at the same package version and revision, and
removal of packages the publisher has not withdrawn.

[Back up the publisher and rehearse recovery](docs/disaster-recovery.md)
with `backup.py`. Capture `private/catalog.json` together with the release stores. It tracks
the highest reserved generation, even when renewal leaves the working
catalog on an older version. A failed switch can skip a generation. Retry
the operation without lowering the reservation or redirecting links by hand.
Use this publisher version for all writes once renewal is enabled.
When upgrading an existing store, review each active selection first.
Older catalogs did not keep a history of withdrawals after a package ID
was restored. Promote a current, verified selection on any affected channel
before starting the worker.

**Operator intervention** is required if metadata has expired, the root is
changing or too close to expiry, an external extras signer is needed,
or the channel contains a withdrawn package or changed delegation.
Renewal never rotates the root or replaces an external signer. Publish,
verify, stage and explicitly promote a corrected selection. Withdrawals
do not automatically remove packages from other channels. Promote the
withdrawal to every affected channel promptly. Continue refreshing the
working mirror separately if it is served directly.

For a new system image, pin the generation of the intended channel rather
than assuming the working mirror matches it. This uses the default store.

```sh
.venv/bin/python repo.py --base build/reference/system system-config https://10.0.2.2:9443 --channel development
```

Provision the resulting `private/srvpkg-system.conf` and the matching public
publisher key through the existing trusted boot process.

### Collect inactive release generations

Run `release.py gc` on the publisher to preview one store. Back up any
history you need to retain. Deletion requires an explicit `--apply`.

```sh
base=build/reference/profile
.venv/bin/python release.py --base "$base" gc
# After reviewing the preview, apply the same policy.
.venv/bin/python release.py --base "$base" gc --apply
```

The default policy protects all three channel targets, the current
publisher generation if staged, and the three newest other generations
in this store. An older release becomes eligible only **24 hours after
its signed timestamp expires**. File modification times have no effect.
Choose a grace period appropriate for your distribution and audit windows.
Keep the publisher clock accurate.

Use `--keep 5 --grace-hours 72` for a longer history. Repeat `--pin N` to
protect specific generations for this invocation. Supply those pins on
every preview, application and scheduled run. A missing pin stops the
pass. Even `--keep 0 --grace-hours 0` protects active, current, pinned and
unexpired releases.

The JSON report lists retained generations and reasons, candidates,
their total file bytes, interrupted removals (`pending`) and generations
removed by this run. Actual disk space reclaimed depends on the filesystem.
Each run recalculates the plan under the publisher and store locks.
It verifies metadata and reads every archive in complete releases before
deleting anything. Allow time for that work between renewals. A broken
channel link, inconsistent snapshot or unexpected file in a generation
stops collection. Investigate the error before retrying.

Deletion commits one generation at a time by renaming its directory to
`.gc-N-CATALOG_DIGEST`. After interruption, preview again and run with
`--apply` to finish committed removals, even if the retention count has
since increased. Leave these directories in place for recovery. Collection
leaves the working mirror, publisher state, generation reservations and
other stores untouched. Run it separately for each profile or system store.

### Schedule collection with the renewal worker

Start with a single pass to see what would be removed after renewal.
`--gc preview` previews **only collection**. Due channels still renew.
Use the standalone `gc` command for a read-only preview of the current store.

```sh
base=build/reference/profile
.venv/bin/python release.py --base "$base" renew-due --gc preview --keep 5 --grace-hours 72
```

After reviewing the policy, use `--gc apply` to authorize removal on each
scheduled collection. For hourly renewal checks and daily collection, run

```sh
.venv/bin/python release.py --base "$base" renew-due --every-minutes 60 \
    --gc apply --gc-every-minutes 1440 --keep 5 --grace-hours 72
```

Pass the same retention settings and any repeated `--pin N` options to
both commands. The worker checks every channel first and runs collection
on the first successful pass with an active channel. Subsequent passes
wait at least `--gc-every-minutes` (default 1440) after a successful
preview or application. The interval must be at least `--every-minutes`.
The timer uses elapsed time within the process. Restarting the worker
starts a new schedule. For an external scheduler, omit both interval
flags and include `--gc` only on invocations that should collect.

With collection enabled, each JSON result includes a `gc` entry.
`preview` and `applied` include the standalone collection report.
`skipped` gives the reason (`not-due`, `no-active-channels`,
`channel-missing` or `renewal-error`). A collection `error` leaves completed renewals in place.
A one-shot run exits 1 on renewal or collection errors. A foreground
worker retries failed work on the next pass. Budget time for the full
store scan as the worker waits until collection finishes before sleeping.

### Monitor and limit release storage

Run `storage` for a read-only JSON report. It counts each generation once,
even if several channels share it. Use the same `--base` and optional
`--store` as the publisher.

```sh
base=build/reference/profile
.venv/bin/python release.py --base "$base" storage
.venv/bin/python release.py --base "$base" gc
```

`store_bytes` sums the file lengths of active, inactive and partially
removed generations. The report lists each generation's size, channel
names and whether it matches the working publisher version. Inactive
bytes include protected history. Use the separate `gc` preview above for
verified removal candidates. The storage report reads file sizes without
hashing archives.

`free_bytes` measures available space on the store's filesystem.
`available_bytes` is the smaller of the remaining store allowance and free
space above the reserve. Actual allocations also depend on filesystem
blocks, directory entries, temporary files and other writers. Leave room
for a full new generation and verification before the next collection.

Use `storage-config` after publishing to set limits, including before the
first stage. This example caps generation files at 10 GiB, reserves 1 GiB
of filesystem space, and warns when less than another 512 MiB remains.

```sh
.venv/bin/python release.py --base "$base" storage-config \
    --max-store-mib 10240 --min-free-mib 1024 --warn-free-mib 512
```

Settings are nonnegative whole MiB (1 MiB = 1,048,576 bytes). Each store
keeps its own private `.storage.json`. Updating one setting preserves the
others. Use zero to disable an individual threshold or `storage-config
--reset` to restore defaults. Both hard limits default to off. The default
free-space warning threshold is 256 MiB above the reserve. A configured
store cap also triggers a warning at 90% usage.

Staging, renewal and promotions that create a new generation check limits
before copying and before committing. A blocked write leaves channel links
and generation reservations unchanged. The cap excludes the working
mirror, publisher keys and other stores. The reserve is a check at write
time. Other processes can still consume space.

The renewal worker reads saved settings each pass and includes a
`storage` summary after any collection. To request that summary without
saving settings, add `--report-storage` to `renew-due`. A new generation
can also report `storage_warnings` directly. Watch for these statuses.

- `ok` means no threshold was reached.
- `warning` reports `low-free-space` or `near-store-limit`. Writes can
  continue if they fit.
- `limit` reports `free-space-reserve` or `store-limit`. The `storage`
  command and one-shot worker exit 1. A write can fail earlier if the
  remaining allowance is too small for the requested generation.

Storage pressure never enables deletion or relaxes retention. If a renewal
fails for lack of space, scheduled collection skips that pass. Review
`gc` manually, free space or adjust the policy, then retry the renewal.

### Monitor repository health

Run a read-only check against the publisher's local release store. For a
new reference mirror the only expected channel is development.

```sh
base=build/reference/profile
.venv/bin/python release.py --base "$base" health --require-channel development
.venv/bin/python release.py --base "$base" health --full
```

The JSON report covers each active channel's signed metadata, generation,
earliest expiry, current root and storage usage. The quick check compares
archive names with the signed index. Add `--full` to read the archives and verify their
hashes, package signatures and dependencies. Use the separate
[HTTPS audit](docs/release-audit.md) to check what clients receive.

Repeat `--require-channel NAME` for channels that must remain available.
Unconfigured channels are otherwise optional. A store with no active
channel fails the check. An absent required channel also stops scheduled
collection on that pass. Warnings start eight hours before the earliest
active metadata expiry and 30 days before root expiry. Override these
with `--warn-hours` and `--root-warn-days`. A channel on an older root
gets a `root-behind` warning. Review and promote the intended root change.

For a monitored hourly worker, run

```sh
.venv/bin/python release.py --base "$base" renew-due --every-minutes 60 \
    --monitor --require-channel development --warn-hours 10
```

This still renews due releases. Monitoring adds a quick health check
after each pass, including any separately enabled collection. It writes
one JSON result to stdout per pass and emits JSON alert transitions on
stderr. A condition produces an `opened` event, a `changed` event when its
severity changes and a `resolved` event on recovery. Repeated conditions
stay in the health report without generating repeated notifications.
After a collection failure, skipping collection leaves the alert open
until a monitored collection or preview succeeds.

Each store keeps a private `.monitor/` directory. Run the worker as the
same publisher account and keep this directory outside the served tree.

- `events.jsonl` records UTC timestamps, schema version, scope, duration,
  channel and collection outcomes, storage usage, active alerts and
  transitions. It rotates at 1 MiB and keeps one previous file. A partial
  trailing record also causes rotation on the next pass.
- `latest.json` is replaced after logging a pass. It preserves the last
  heartbeat and alert state across restarts. A log failure raises
  `monitor-write-failed`. Check permissions and free space before retrying.

Use an independent check to detect a stopped worker. Set the maximum age
above the interval plus time for a pass. For example, allow 90 minutes
for the hourly worker.

```sh
.venv/bin/python release.py --base "$base" health --require-channel development \
    --max-worker-age-minutes 90
```

This also detects missing, invalid or future-dated heartbeats and reports
the last failed monitored pass. Health and one-shot monitoring exit 1 for
errors and 0 for healthy or warning-only results. The foreground worker
keeps retrying. Alerting is local. No remote notifications are sent.

### Verify a backup and test a restore

Use the [disaster recovery procedure](docs/disaster-recovery.md) for
capture, verification, isolated restore tests and cutover. Backups contain
unencrypted publisher keys. Keep them outside the checkout and all web
roots on protected storage. Record the backup fingerprint separately.

Run `backup.py verify` with that trusted fingerprint to check the saved
tree. Use `backup.py drill` to copy it to a private scratch directory,
check the restored publisher and remove the test copy. Both commands
report expired metadata. Add `--require-fresh` to fail on expiry. Neither
command publishes new metadata or switches a channel.

### Schedule backups and monitor restore drills

Use [the backup scheduler](docs/disaster-recovery.md#schedule-capture-and-retention)
to take a verified snapshot and rehearse a restore on a separate schedule
from release renewal. The job retains all snapshots by default and reports
retirement candidates after each successful drill. No service is installed.

Point the read-only check and the monitored renewal worker at the same
private receipt directory used by the scheduler. For daily backups with
six hours of slack, use

```sh
base=build/reference/profile
records=/secure/receipts/profile
.venv/bin/python release.py --base "$base" health --backup-records "$records" \
    --max-backup-age-hours 30 --max-drill-age-hours 30
.venv/bin/python release.py --base "$base" renew-due --monitor --every-minutes 60 \
    --backup-records "$records"
```

The two age limits default to 30 hours. The health report includes the ages
of the latest verified capture and successful drill separately. A failed
drill raises an alert immediately, even if the previous drill is still
recent. Keep `--backup-records` on each monitored invocation for alert
deduplication and recovery reporting. Health reads receipts without
opening the backup volume. Use a drill to test actual recoverability.

### Replicate encrypted backups

For an [encrypted off-site copy](docs/disaster-recovery.md#replicate-encrypted-backups),
initialize a private directory on a mounted remote filesystem. Pass
`--replica-dir` and a native `age` public key via `--recipient` to the
scheduler. The publisher encrypts each successfully drilled snapshot,
reads back the ciphertext and stores a separate trusted receipt. Keep the
recovery identity offline. Local snapshots and recovery scratch still
require encrypted storage.

Use `backup_replica.py verify` to check a replica without the private
key. Rehearse decryption with `backup_replica.py drill` on the recovery
host before enabling local pruning. Install `age` and `age-keygen` on the
test host to run all of `tests.test_backup_replica`.

### Verify and retain off-site backups

After the first successful transfer, start a separate
[replica maintenance job](docs/disaster-recovery.md#verify-and-retain-off-site-backups).
This example checks once an hour whether the weekly verification is due.

```sh
.venv/bin/python backup_maintenance.py "$replica" --records "$records" --every-minutes 60
```

Each full pass hashes all managed ciphertext against private receipts.
The job needs no recovery identity. It previews retirement by default.
Only `backup_maintenance.py --prune` enables off-site deletion. It protects
the newest 30 copies, snapshots under 30 days old, local copies, pins and
legacy replicas without recorded release history. Health checks using
`--backup-records` report failed or overdue verification after enrollment.

### Authenticate backup receipts

Use [signed receipt transfer](docs/disaster-recovery.md#transfer-authenticated-backup-receipts)
to deliver the publisher's verified replica inventory to the recovery host.
The publisher signs the complete inventory with a dedicated Ed25519 key.
The receiver checks its pinned public key, publisher fingerprint, replica
target, freshness and ordering before replacing the accepted file.

The recovery host can pull from HTTPS or a mounted exchange. Pass
`--receipt-key HEX` to off-site drills and manual replica recovery to
verify the signed inventory locally. Use a different key and directory
for the return flow of drill reports.

### Schedule off-site restore drills

Run [the off-site drill job](docs/disaster-recovery.md#automate-off-site-restore-drills)
on a dedicated recovery host with a read-only replica mount, independently
trusted receipts and a protected age identity. It decrypts and checks the
latest transferred snapshot in private scratch space, then removes the
test tree. The default cadence is weekly. No job or transport is installed.

### Authenticate recovery host status

Use [signed status transfer](docs/disaster-recovery.md#transfer-authenticated-drill-status)
to publish only the recovery host's drill report. A dedicated Ed25519 key
signs the report and its delivery timestamp. The publisher polls a private
HTTPS endpoint or a mounted exchange and checks the signature against a
separately provisioned public key before accepting the file.

Pass `--offsite-drill-status FILE`, `--offsite-drill-key HEX` and
`--backup-records DIR` to both `health` and `renew-due --monitor`. They
recheck the signed local report without network access. The default
delivery deadline is 60 minutes. The last successful restore has its own
174-hour deadline. A newly signed copy of an old result cannot reset the
drill age.

### Rotate or revoke transfer keys

Use [managed transfer keys](docs/disaster-recovery.md#rotate-and-revoke-transfer-signing-keys)
to replace a receipt or status signer without resetting the accepted
inventory or drill history. Each host keeps a separate local policy per
channel. Stage the replacement public key on the receiver first, switch
the sender, then confirm the received signature before retiring the old
key. For suspected compromise, revoke the key on each host immediately.
Transfer packets contain no private keys or local trust settings.

For multiple hosts, [distribute public keys and revocations](docs/disaster-recovery.md#distribute-transfer-keys-across-hosts)
from an independently pinned authority. Each endpoint can poll HTTPS or
a private mounted exchange. A sender using a local keyring automatically
selects a preprovisioned key on activation. Signed policies expire after
one hour, so run renewal and synchronization workers before relying on them.

For [signing authority rotation and recovery](docs/disaster-recovery.md#replace-a-distribution-signing-authority),
pin a separate offline recovery key on each host. Planned rotation keeps
the transfer keys in service. Emergency recovery invalidates the previous
transfer keys and allows a clean authority to resume from an independently
verified policy copy without the old private key.

[Rotate or revoke an offline recovery key](docs/disaster-recovery.md#rotate-or-revoke-an-offline-recovery-key)
on each enrolled host. Planned changes require both offline keys to sign.
If a key is lost or compromised, revoke its pin locally and verify the
replacement through an independent channel. Keep the signed change records
for the next online authority handoff.

To [distribute recovery changes across hosts](docs/disaster-recovery.md#distribute-recovery-key-changes-across-hosts),
pin a separate offline approver on each endpoint. A polling worker can
then verify and apply planned changes and revocations over HTTPS or a
private mount. Emergency replacement still requires local confirmation
of the new public pin after revocation.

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
The test uses an automatically assigned port. Run `make vm-system-ca` to
repeat the flow with a temporary root added to a disposable copy of the
boot archive. That test uses the system trust store for installation and
refresh. It leaves the standard image and the host trust store unchanged.

For the local mirror, transfer **only**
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

Each profile source and the live system mirror keep separate UTC
checkpoints. If the clock moves behind a saved checkpoint, correct
the clock and retry. If the saved time was too far ahead, first verify
the correct UTC time independently and publish a fresh, **newer**
generation. Then run `srvpkg update --recover-clock` for the affected
profile source or `srvpkg system update --recover-clock` for the
administrative mirror. A managed CA bundle has its own checkpoint.
If necessary, recover that first with `srvpkg ca-update --recover-clock`
and a fresh, newer CA generation. For a pending root change, use
`rotate-root VERSION --recover-clock` in the same scope. Background
checks cannot lower a checkpoint. This safeguard cannot establish
the initial time or detect a frozen clock.

`download` is optional and requires a new output path. Installation by ID
fetches the package directly. The expected greeting is `Hello from SrvrOS!`.

### Browse and update in Packages

Once the profile trusts the publisher and has a verified catalog, open
**Packages** in desktop Search or run `srvpkg browse`. Search for an
application by name or ID and choose **Review**. The review lists every
archive to install, including dependencies, and the verified publisher.
Select a row to inspect its signing-key fingerprint. Use **Back** to
cancel or **Install** to confirm.

Choose **Refresh** or press F5 after publishing a new release. Use
**Updates** to filter the list, then review and confirm the update.
**Next source** switches between configured catalogs. The window acts
on the selected profile source. System packages use the administrator
commands below.

Run `make vm-package-browser` to exercise desktop Search, source switching,
dependency review, cancellation, installation, refresh, filtering,
upgrade and application launch on a disposable disk. The test saves
screenshots as `build/packages-*.ppm`. Host tests also change the catalog,
installed dependencies and holds while a review is open.

### Use several sources

Keep a separate root, TLS setting, catalog and rollback floor per source.
The original source is `default`. Name up to 16 sources per profile with
1–31 lowercase letters, digits or hyphens starting with a letter. For
example, with a second mirror on port 9443 and its own bootstrap files, run the following commands.

```sh
srvpkg --source extras update https://10.0.2.2:9443 /fat/extras/root.json /fat/extras/ca.pem
srvpkg sources
srvpkg update --all
srvpkg search --all hello
srvpkg --source extras plan example.hello
srvpkg --source extras install --repo example.hello
```

Trust the application publisher independently. Only the selected catalog
supplies downloads for a plan or upgrade. Omit the prefix to select
`default`. Package IDs, holds and installed releases are profile-wide.
Use the prefix with `auto-refresh` and `auto-update` too. Enabling a
package selects its sole automatic update source. The worker checks each
configured automatic source in name order. Run `srvpkg auto-update check
--all` to exercise this pass manually. A failed mirror leaves its cache
intact and the other checks continue. The command reports partial failure.

### Choose a preferred package source

Use `priority` to read a source's profile setting. Supply a number from 0
to 999 to change it. The initial value is 500. To prefer the extras
catalog for a manual install, run

```sh
srvpkg --source extras priority 650
srvpkg candidates example.hello
srvpkg --preferred plan example.hello
srvpkg --preferred install --repo example.hello
```

`candidates` verifies the cached catalogs and reports the preferred
source for one ID. Higher priority wins before release version and
revision. Equal releases with different archive hashes at the winning
priority require an explicit source. Identical archives use the first
source in name order. Priority 0 excludes a catalog from preference
while keeping it available by name.

Use `--preferred` with `download`, `plan`, `install --repo`, `upgrade ID`
or `upgrade --plan ID`. The client checks the eligible catalogs for
each command. An invalid or expired catalog blocks selection. A failed
download or publisher check stops the command. The chosen source supplies
all downloads for that plan. Existing holds still apply. Commands without
a source prefix continue to use `default`. Priorities do not change
automatic update enrollment.

### Cache a profile installation for offline use

With a verified catalog and trusted app publishers, cache the requested
release and its missing dependencies while connected. For a named source
use the same `--source NAME` prefix on each command.

```sh
srvpkg cache example.postcard
srvpkg cache --list
srvpkg plan --offline example.postcard
srvpkg install --offline example.postcard
srvpkg cache --clean
```

The cache is separate for every profile and source. It holds up to 96 MiB
of content-addressed archives per source. `cache` runs the installation
planner without activating packages. Compatible dependencies already
installed in the profile are reused. An interrupted or rejected plan can
leave individually verified archives available for another attempt.

Offline commands never fetch a missing file. They require a current signed
catalog, a working clock, matching target length, hash and identity, and a
valid publisher signature for every cached package. A changed catalog can
require a new download. Refresh and cache again before disconnecting.
`cache --list` shows stored hashes and sizes. `cache --clean` drops these
downloads, preserving catalog pins and installed and rollback generations.

### Keep the catalog root key offline

For a new profile mirror use `init --offline-root` in place of `init`.
Add `--system` for a separate system mirror. Use a dedicated offline
machine and signer directory **per mirror** with the same checkout and
Python dependencies. The signer needs no SrvrOS build. Verify its clock.
Protect its storage and backups. Private keys are unencrypted PEM files
with mode 0600. The offline key authorizes metadata roles. The publisher
keeps the package, targets, snapshot and timestamp keys. Delegated signing,
TLS and CA updates keep their own keys.

On the publisher, prepare the public request in `build/request-1.json`.

```sh
.venv/bin/python repo.py init --offline-root
```

Transfer only the request to the signer. Confirm the mirror identity,
version and the **request** SHA-256 with the publisher over a separate
authenticated channel. Use that value for `REQUEST_SHA256`. Never take the
expected digest from the copy being checked. On the offline machine run

```sh
.venv/bin/python repo.py --base /secure/authority sign-root request-1.json --sha256 "$REQUEST_SHA256"
```

Back up the signer state before releasing the approval. Return only
`/secure/authority/1.root.json`. Independently confirm its SHA-256 with
the signer and use it for `APPROVAL_SHA256`. On the publisher run

```sh
.venv/bin/python repo.py accept-root 1.root.json --sha256 "$APPROVAL_SHA256"
.venv/bin/python repo.py hello
.venv/bin/python repo.py publish build/hello-1.0.0-1.srvpkg
.venv/bin/python repo.py check
```

Distribute the checked public root through a trusted channel. The
publisher now enforces strict publication checks. Routine publications
do not need the offline signer.

#### Rotate or migrate

Rotate before the one-year root expiry. The following example starts
with version 1. Use the next root version printed by `root-request`
and fresh, independently confirmed digests for every exchange.

```sh
# Publisher. Back up private/ including the prepared keys.
.venv/bin/python repo.py root-request
# Offline signer. Review request-2.json, sign, then back up the new state.
.venv/bin/python repo.py --base /secure/authority sign-root request-2.json --sha256 "$REQUEST_SHA256"
# Publisher. Verify the returned approval and both root signatures.
.venv/bin/python repo.py rotate-root --signed-root 2.root.json --sha256 "$APPROVAL_SHA256"
.venv/bin/python repo.py check
```

The active keys stay in use while the request is pending. The signer
creates a new root key and signs the transition with both old and new
keys. If using an external extras signer, supply `--extras-metadata`
for the new catalog generation as on any other publication.

To **migrate an existing locally signed mirror**, follow the rotation
steps with a fresh signer and add `--adopt` to the first `sign-root` only.
The old local root key must still be available. The publisher adds the
previous signature during rotation. Distribute the **final** public root
and fingerprint from the publisher. They differ from the single-signature
approval. After verification, securely retire the old local private keys.
Follow the client rotation steps below.

#### Recover an interrupted exchange

- Back up both private directories separately after each change. Retain
  the complete public root chain. Restore the latest signer state to an
  isolated machine if needed. Check the active version and fingerprint
  against independent records before signing. A stale backup can create
  conflicting authorities for one version.
- Repeat `root-request` or `sign-root` with the same request to recover a
  lost export before activation. The signer refuses a different request
  at an approved version. Restore the prepared publisher keys from backup
  if lost. Never regenerate keys for an approved request.
- Run `repo.py recover` after an interruption. Check `private/catalog.json`.
  If `root_version` (default 1) has not advanced, repeat the same rotation
  with the same approval. Otherwise verify with `repo.py check`.
- With neither the current root key nor a trusted backup, stop signing.
  A new trust anchor requires independent distribution and client
  re-enrollment. `--adopt` cannot recover a missing prior signature.

### Rotate catalog signing keys

For the default local signer, start with a published catalog that passes
strict package and dependency checks. Back up the private state securely.
On the publisher run

```sh
.venv/bin/python repo.py rotate-root
.venv/bin/python repo.py check
```

This replaces all four TUF application metadata keys, signs the next
versioned root with both generations of the root key, and republishes
the same packages with a higher generation. The app publisher key,
HTTPS credentials and system CA update roles are independent. The
publisher retains the initial root at `private/root.json`, subsequent
roots at `private/roles-N/root.json` and the full public chain under
`metadata/`. Keep the public roots for offline checks and exports.
Retire old private role keys securely after checking the transition.
Only the key set selected by `private/catalog.json` signs new metadata.
After an interruption, [recover the reserved generation](docs/publisher-recovery.md)
and inspect its root version before retrying a rotation.

For a new profile, transfer only the latest public root through a trusted
channel. For an existing profile, communicate the new version and SHA-256
independently. To follow two transitions from version 1, run

```sh
srvpkg rotate-root 3
srvpkg source
```

Add `--source NAME` before the command for a named source. Each accepted
step retires the previous catalog. Retry the same command if interrupted.
Check the new fingerprint before renewing refresh and update permissions.
This development mirror supports 64 transitions and uses one key per role.
The native client requires an explicit version and retains the catalog
generation floor across key changes. See the
[TUF root update procedure](https://theupdateframework.github.io/specification/latest/#update-root).

### Use a mirror trusted by SrvrOS

For an HTTPS mirror whose certificate chains to the system bundle, transfer
the TUF root and publisher key independently as above. On a new profile,
omit the CA argument. Replace the example host with the mirror's hostname.

```sh
srvpkg trust /fat/repo/publisher.hex "Reference publisher"
srvpkg update https://packages.example.org /fat/repo/root.json
srvpkg source
```

The system bundle is `/etc/ssl/certs/ca-certificates.crt`. The client
reads it again for each network command. A profile using an explicit CA
keeps that CA across refreshes. To switch such a profile to system trust,
supply `--system-ca` as the final argument after the same TUF root file.
The switch takes effect after a verified refresh. Keep using the explicit
CA for the development mirror generated by `tls-init`.

### Publish automatic CA updates

Run `make vm-auto-ca` for a disposable end-to-end test. The guest boots with
a temporary CA policy, installs a signed bundle, installs the apps and
accepts a second CA generation during the next repository update.

For a separate development channel, initialize its own TUF roles once and
publish a complete PEM snapshot. Replace the example origin with an HTTPS
server trusted by the initial OS image. The default `tls-init` certificate
works only with a matching test image for this flow.

```sh
.venv/bin/python repo.py ca-init
.venv/bin/python repo.py ca-publish ../SrvrOS/initramfs/etc/ssl/certs/ca-certificates.crt
.venv/bin/python repo.py ca-config https://updates.example.org
```

Serve `build/public/` at that origin, including `trust/`. Transfer only
`build/private/ca/ca-update.conf` from the CA state directory to the image
maintainer over an independent channel. Check its printed SHA-256. Stage
the file as `initramfs/etc/ssl/ca-update.conf` in SrvrOS before building the
image. It pins the HTTPS origin, lowest acceptable generation and public
TUF root. Keep the CA signing keys separate from the app roles. This local
fixture keeps both sets on one development machine.

Run `ca-publish` with a reviewed complete replacement whenever roots change
and at least once before each one-day timestamp expires. Use distinct CA
certificates in PEM format with LF endings, up to 512 KiB. Publish any new
issuer alongside the old one before changing the update server's certificate.
The client confirms that the new bundle authenticates that server. For a new
image, rerun `ca-config` to advance its minimum generation.

On provisioned images, `srvpkg update` automatically refreshes the shared
CA record before a system-trusted app catalog. Explicit private CA profiles
keep their own trust. Only `srvpkg` consumes the shared update record in
this version.

### Background scheduling

New SrvrOS disks built with the update policy enable the `ca-refresh`
service at boot. It checks system trust without a logged-in profile. A
successful check starts a six-hour wait. Failed checks retry after 15
seconds with exponential backoff up to one hour. The worker only consumes
signed snapshots. Keep publishing fresh metadata before expiry.

Use `service enable ca-refresh` on existing disks after provisioning the
policy, `service ca-refresh tail 20` to check the log, and
`service disable ca-refresh` to stop scheduled checks. Manual repository
updates still check trust. Unconfigured images default to disabled.

Run `make vm-background-ca` to boot a disposable policy and service disk.
The test withholds the timestamp, restores it after the worker logs a
retry, checks activation and the next interval, and disables the service.
It runs without a profile or a foreground package command.

### Automatic app catalog refresh

After configuring the HTTPS mirror with `srvpkg update`, opt in from
the persistent profile where you want to keep the catalog current.

```sh
srvpkg auto-refresh enable
srvpkg auto-refresh status
```

At the next graphical login, SrvrOS checks the mirror once online and
then every six hours after success. Failures retry after 15 seconds,
doubling up to one hour. By default the worker fetches only signed metadata.
Publishing a new release makes it searchable after the next successful
check. Users choose when to install or upgrade.

Use `srvpkg auto-refresh check` for an immediate check while enabled or
`srvpkg auto-refresh disable` to opt out. Consent is specific to the HTTPS
origin, pinned root and CA choice. System trust updates run independently.

Run `make vm-catalog` to configure a disposable profile, publish a second
generation and start its desktop. The test exits the session and verifies
that the new release is searchable and the installed package list is empty.

### Automatic app updates

With the publisher trusted and catalog refresh enabled, install Hello
and opt in to future releases. Try this before installing Postcard, which
requires Hello revision 1.

```sh
srvpkg install --repo example.hello
srvpkg auto-update enable example.hello
srvpkg auto-update status example.hello
```

Publish a higher revision as described under [Publish an upgrade](#publish-an-upgrade).
Wait for the next desktop refresh or run `srvpkg auto-update check` to
refresh and update all enrolled apps immediately. Confirm the result with
`srvpkg list`. Use `srvpkg auto-update disable example.hello` to opt out.

The client requires a newer release, the same application ID and trusted
publisher key, and satisfied dependencies. Installing missing
packages requires a separate opt-in. Enrolled apps can move together when exact pins
change. A manual rollback requires re-enrollment. Automatic recovery
waits for a newer release. A plain `srvpkg auto-refresh check` only
refreshes metadata.

Run `make vm-app-updates` for a disposable desktop login that upgrades
Hello automatically, launches it, rolls back and checks the opt-in state.

### Preview automatic updates

After publishing a release, refresh the catalog and inspect the candidates.

```sh
srvpkg auto-refresh check
srvpkg auto-update plan
srvpkg auto-update plan example.hello
```

The preview uses the cached catalog and makes no network requests. It
explains skipped packages, including releases suspended after rollback.
`make vm-auto-resume` checks that Hello stays suspended at revision 2
and appears as `Resume` when the catalog offers revision 3. The online
`srvpkg auto-update check` still verifies each archive and its dependencies
before making changes.

### Restore an update that fails to launch

Run `make vm-auto-rollback` for a disposable desktop test. The worker updates
Hello at login. The test removes the new executable in the guest, checks
that a failed launch restores revision 1 and reclaims the failed generation,
then launches the restored app.

To opt in for a profile, run the following in the guest.

```sh
srvpkg auto-rollback enable
srvpkg auto-rollback status
```

The policy starts disabled. It covers independent automatic upgrades when
launching by application ID. A failed bundle validation or a loader rejection
can trigger recovery. Coordinated dependency upgrades require the
`--coordinated` option. A recovered launch reports failure so you can
decide when to retry. Check `srvpkg list` and `srvpkg auto-update status
example.hello` to see the restored version and which release was rejected.
Use `srvpkg auto-rollback disable` to opt out.

### Recover from a crash after launch

To also watch an independently upgraded app for fatal signals, opt in
before launching it.

```sh
srvpkg auto-rollback enable --on-crash
srvpkg auto-rollback status
```

The desktop and `srvapp run` by ID can recover from SIGABRT, SIGSEGV, SIGILL
and SIGFPE. An ordinary error exit or a forced stop leaves the app in place.
A crash in an older process cannot undo a newer upgrade. Recovery suspends
updates for the restored app until a newer release is available. Use
`srvpkg auto-rollback enable` to return to launch-only recovery.

Run `make vm-crash-rollback` to publish a test-only Hello update in a
disposable mirror. The guest checks that a normal exit of 134 keeps the
upgrade, then that SIGABRT restores the original Hello. It launches the
restored release and checks that no failed generation remains to clean.

### Resume with a newer release

Run `make vm-auto-resume` to upgrade Hello from revision 1 to a signed
revision 2 that crashes. The guest restores revision 1, cleans up and
checks the same catalog again. Revision 2 stays blocked. The mirror then
publishes revision 3. The next check upgrades Hello and launches the
working release without a second enrollment.

To inspect a recovered app or run the next check immediately, use

```sh
srvpkg auto-update status example.hello
srvpkg auto-update check
srvpkg list
```

The updater requires a higher version or a higher revision of the same
version. It keeps the original source, publisher and dependency permissions.
Use `srvpkg auto-update disable example.hello` to stop automatic resumption.
Explicitly enabling updates again allows another attempt at the rejected
release.

### Inspect package history

```sh
srvpkg history
srvpkg history example.hello
srvpkg history --failed
```

The `make vm-auto-resume` guest also checks Hello's history. Read from
the top to see revision 3 resume updates, revision 2 suspended, revision 1
restored, and the original crash on revision 2. Use
`srvpkg history example.hello --failed` to isolate the failed launch.
Omit the package ID to include dependency changes and cleanup totals.

The client keeps the last 128 events per profile on a best-effort basis.
History stays on the device. It requires no new mirror files or metadata.

### Recover a coordinated dependency update

Run `make vm-coordinated-rollback` to have the desktop update Hello and
Postcard together. Postcard revision 2 requires Hello revision 2. When
Hello aborts, the test checks that both return to revision 1, Postcard
can read Hello's greeting and cleanup removes both failed releases.

To include coordinated updates in launch failure recovery, use
`srvpkg auto-rollback enable --coordinated`. To cover crashes too, run

```sh
srvpkg auto-rollback enable --coordinated --on-crash
srvpkg auto-rollback status
```

Each enable command replaces the previous settings. A changed transaction
member or an incompatible pin prevents automatic group rollback. A
successful restore suspends automatic updates for the restored packages.
Each waits for a newer release, and exact pins still have to match.

### Accept a range of releases

The three original dependency fields still pin one release. To allow
newer releases, add both `before_version` and `before_revision` to the
signed requirement. The lower bound is inclusive and the upper bound
exclusive. The client compares the three numeric version components
and then the revision. For a fresh mirror, try

```sh
.venv/bin/python repo.py hello --revision 2
.venv/bin/python repo.py postcard --hello-revision 1 --hello-before 4
.venv/bin/python repo.py publish --strict build/hello-1.0.0-2.srvpkg build/postcard-1.0.0-1.srvpkg
```

Postcard accepts Hello 1.0.0 revisions 1 through 3. A compatible installed
release stays in place during installation unless another new dependency
requires the catalog release. The selected version must satisfy all parents.
`srvpkg show example.postcard` and `srvpkg why example.hello` display both
bounds. The same constraints apply to independent and coordinated upgrades,
rollback, automatic installation and offline publication checks. Use
range-aware SrvrOS clients before publishing these packages.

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

### Inspect installed dependencies

```sh
srvpkg show example.postcard
srvpkg why example.hello
srvpkg check
```

After installing Postcard, `why` shows its exact requirement on Hello.
After a coordinated upgrade it also shows the older requirement from
the rollback release. `check` verifies that active pins match the installed
versions. All three commands work offline. Run `make vm-dependency-updates`
to check these results in the guest.

### Upgrade a pinned pair manually

After publishing matching higher revisions, run these commands in a
profile with both packages installed.

```sh
srvpkg update
srvpkg list --upgradable
srvpkg upgrade --plan example.hello example.postcard
srvpkg upgrade --group example.hello example.postcard
srvpkg check
```

The list is local. The plan downloads and verifies both releases and
checks the exact pins without installing anything. The upgrade fetches
the packages again and changes them together, without enrolling them in
automatic updates. A held package blocks the group. Use
`srvpkg rollback --group example.hello example.postcard` to restore both
earlier releases. For a standalone package, use `srvpkg upgrade example.hello`.
The `vm-dependency-updates` guest exercises the manual upgrade after a
group rollback.

### Publish matching dependency upgrades

Start with Hello and Postcard revision 1 installed in the same profile.
Enable automatic updates for both in the guest.

```sh
srvpkg auto-refresh enable
srvpkg auto-update enable example.hello
srvpkg auto-update enable example.postcard
```

On the host, build Postcard with a new exact Hello requirement. Publish
both archives in one catalog generation.

```sh
.venv/bin/python repo.py hello --revision 2
.venv/bin/python repo.py postcard --revision 2 --hello-revision 2
.venv/bin/python repo.py publish build/hello-1.0.0-2.srvpkg build/postcard-1.0.0-2.srvpkg
```

Wait for the next desktop check or run the following in the guest.

```sh
srvpkg auto-update check
srvpkg list
srvapp run example.postcard -- --check
srvpkg rollback --group example.hello example.postcard
```

The updater activates the pair together. An incompatible third app or
missing opt-in keeps the original pair active. Run `make vm-dependency-updates`
to exercise the scheduled upgrade and group rollback in QEMU.

### Install missing dependencies automatically

Run `make vm-missing-dependencies` for a disposable desktop test. It starts
with standalone Postcard, upgrades it at login, launches the new release
using Hello's greeting, then rolls back and removes the unused dependency.

For a manual demonstration, start with a fresh mirror and profile. After
initializing the mirror and its certificate, publish only standalone
Postcard. Use a new mirror because published revisions are immutable.

```sh
.venv/bin/python repo.py postcard --standalone
.venv/bin/python repo.py publish build/postcard-1.0.0-1.srvpkg
.venv/bin/python repo.py serve --https
```

Configure the HTTPS source and trust the publisher as above. In the guest,
install Postcard and opt in to missing dependency installation.

```sh
srvpkg install --repo example.postcard
srvpkg auto-refresh enable
srvpkg auto-update enable example.postcard --install-missing
srvpkg auto-update status example.postcard
```

In a second host terminal, publish Hello and a Postcard upgrade that
requires it.

```sh
.venv/bin/python repo.py hello
.venv/bin/python repo.py postcard --revision 2 --hello-revision 1
.venv/bin/python repo.py publish build/hello-1.0.0-1.srvpkg build/postcard-1.0.0-2.srvpkg
```

Run `srvpkg auto-update check` in the guest or wait for the next desktop
check. Use `srvpkg list` to confirm both releases. Missing dependencies
must match requirements and the requesting publisher's trusted key. The
updater installs them without enrolling them for future upgrades.
Rolling back Postcard leaves Hello installed. Run
`srvpkg auto-update enable example.postcard` without the flag to allow
only upgrades of already installed packages.

### Recover an update that installed a dependency

Run `make vm-new-dependency-rollback` for a disposable guest test. It starts
with standalone Postcard, then installs Hello alongside a signed Postcard
update that aborts. Cleanup reclaims the rejected Postcard release while
Hello stays installed. The guest then enables removal, removes the unused
Hello and launches standalone Postcard again.

To enable recovery for the previous example, run
`srvpkg auto-rollback enable --coordinated --on-crash` before launching
the updated Postcard. Omit `--on-crash` for launch failures only.
Recovery checks the whole transaction and restores only packages that
had an earlier release. Newly installed dependencies cannot trigger
recovery themselves. They stay installed unless separately enabled
removal finds them unused.

### Remove unused dependencies after rollback

Run `make vm-rollback-auto-remove` to repeat the Postcard crash with
removal enabled before the update. To set up the same policies in a
profile with automatic catalog refresh enabled, run

```sh
srvpkg auto-update enable example.postcard --install-missing
srvpkg auto-rollback enable --coordinated --on-crash
srvpkg auto-remove enable
```

When Postcard returns to its standalone release, the launcher immediately
checks the profile for unused dependencies. The guest verifies that Hello
is inactive and two generations await cleanup. Shared, running, explicitly installed and
update-enrolled dependencies stay active. A failed maintenance pass leaves
the restored app in place. Retry with `srvpkg auto-remove check`.

### Keep a dependency or pause a package

To keep Hello after removing Postcard, mark it manual while installed.

```sh
srvpkg mark manual example.hello
srvpkg show example.hello
```

Use `srvpkg mark auto example.hello` while an active app pins that release
to restore automatic removal eligibility. This is available for current
installations without a retained rollback release. Marking a package
does not start cleanup.

To temporarily pause automatic changes while preserving enrollment, use

```sh
srvpkg hold example.hello
srvpkg holds
srvpkg auto-update plan example.hello
srvpkg unhold example.hello
```

Holds are local to a profile and survive manual removal. They block
automatic updates, new dependency installs and removal for the selected ID.
Manual changes and launch recovery remain available. The `vm-auto-remove`
test holds Hello while removing Postcard, then unholds it and runs cleanup.

### Remove unused dependencies automatically

Run `make vm-auto-remove` to exercise this policy in a disposable desktop
profile. To try it in the previous example, start after the upgrade that
installed Hello for Postcard.

```sh
srvpkg auto-remove status
srvpkg auto-remove enable
srvpkg rollback example.postcard
srvpkg auto-remove plan
srvpkg remove example.postcard
srvpkg list
srvpkg auto-remove disable
```

The preview keeps Hello because the other Postcard release still needs it.
Removing Postcard also deactivates Hello if nothing else needs it. To keep
Hello, explicitly run `srvpkg install --repo example.hello` before removing
Postcard. Use `srvpkg clean` or enable automatic cleanup to reclaim inactive files.

The setting starts disabled per profile. Only new implicit installations
from a repository plan or `--install-missing` qualify. The client checks
after a successful `remove`, `auto-update check`, manual rollback (including
`--group`) or automatic recovery. Run `srvpkg auto-remove check` for a local pass while
enabled. Preview works even with the policy disabled. The mirror needs no
extra metadata or network request.

### Reclaim inactive package generations

Run `make vm-auto-clean` for a disposable desktop test. The worker cleans an
interrupted installation at login. Postcard can still roll back and run.
Removing Postcard with both policies enabled then reclaims both Postcard
versions and the unused Hello installation.

To try cleanup in a guest profile, preview what it would reclaim, then
enable it and run a local pass.

```sh
srvpkg auto-clean status
srvpkg auto-clean plan
srvpkg auto-clean enable
srvpkg auto-clean check
```

This profile setting starts disabled. It works independently of
`auto-remove` and requires no mirror changes. Successful installs, removals,
manual or automatic rollbacks and automatic update checks trigger cleanup.
An enabled `auto-remove check`
also runs cleanup after processing dependencies. Active, rollback and
running generations are retained. Use `srvpkg auto-clean disable` to
return to manual cleanup, or `srvpkg clean` for a single pass at any time.

### Verify cleanup after rollback

Run `make vm-rollback-auto-clean` to enable both maintenance settings before
the Postcard crash. After recovery the guest runs `srvpkg auto-clean plan`
before any manual maintenance. These tests use the same signed update.

| Guest test | Removal | Cleanup | Expected immediately after recovery |
| --- | --- | --- | --- |
| `vm-new-dependency-rollback` | Off | On | Hello stays installed. The rejected Postcard release is gone. |
| `vm-rollback-auto-remove` | On | Off | Hello is inactive. Two generations await cleanup. |
| `vm-rollback-auto-clean` | On | On | Hello is inactive. No generations await cleanup. |

Manual rollback retains the displaced release so it can be selected again.
Launch and crash recovery discard the failed release as a rollback target.
Cleanup skips a generation while another process is running from it.
Retry with `srvpkg auto-clean check` after that process exits.

### Publish an upgrade

In a second host terminal, make a higher packaging revision. For an existing
signed profile package use `publish PATH` directly. The publisher accepts
only packages verified by the development publisher public key.

```sh
.venv/bin/python repo.py hello --revision 2
.venv/bin/python repo.py publish build/hello-1.0.0-2.srvpkg
```

For a standalone Hello upgrade, Postcard protects its exact dependency.
If you installed it and have no matching Postcard update, run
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

## Run the full test suite

```sh
make test
make -j4 vm-all
```

Run these commands in sequence from the repository root. The first runs
host integration tests against temporary profiles and loopback mirrors.
The second builds the matched guest image once and runs every VM scenario
in order, using a disposable disk and mirror for each. It requires QEMU.
The build can use multiple jobs. Only one guest runs at a time.

The VM run stops at the first failure. The last `Running` line gives the
individual make target to retry, for example `make vm-dependency-updates`.
Keep other builds and VM harnesses out of the shared checkout during the run.

## System packages

Use a separate base directory for a system mirror. Its TUF roles and system
publisher key are independent of the profile mirror. The example installs
System Hello for all users in a new SrvrOS system image.

```sh
make -j4 build
.venv/bin/python repo.py --base build/system init --system
.venv/bin/python repo.py --base build/system tls-init
.venv/bin/python repo.py --base build/system hello --revision 1
.venv/bin/python repo.py --base build/system publish build/system/hello-1.0.0-1.srvpkg
.venv/bin/python repo.py --base build/system check
.venv/bin/python repo.py --base build/system serve --https --port 9443
```

Transfer the public TUF root, system publisher PEM and private CA certificate
through a trusted channel. Compare their SHA-256 fingerprints with the
initialization output. In a second terminal on the same development host,
use the local copies as follows.

```sh
.venv/bin/python system_install.py https://127.0.0.1:9443 \
  --root build/system/private/root.json --system-key build/system/private/publisher.pub \
  --ca build/system/private/tls/ca.pem --store build/addons example.system-hello
make -C ../SrvrOS -j4 system-package-image \
  SYSTEM_PACKAGE_STORE="$PWD/build/addons" SYSTEM_PACKAGE_KEYS="$PWD/build/system/private/publisher.pub"
```

Omit `--ca` to use the build host's standard HTTPS trust. Plain HTTP is
limited to loopback development servers. The client pins the origin,
bootstrap root and publisher for that store, refreshes with python-tuf,
then downloads the requested IDs and their dependencies from that mirror.
The mirror limits archives to 36 MiB and individual files to 16 MiB.
One installation accepts up to 16 downloads and 256 MiB expanded. The
SrvrOS image tool verifies system scope, signatures, ownership and the
final dependency graph before switching generations.

Boot a disposable copy of `../SrvrOS/build/srvros-addons.exfat` with the
matched ISO. Check `/usr/share/system-hello/version`, then run
`srvapp run example.system-hello -- --check`. The store supports offline
`list`, `remove ID` and `rollback` using `../SrvrOS/tools/srvpkg_system.py`
with the same `--store` and `--system-key` options. Rebuild after changing
the selection. Use the live workflow below for add-ons to a running system.

Run `make vm-system-packages` for an HTTPS installation, upgrade,
rollback and launch from a disposable image. The guest launches the app
without a profile and from two separate profiles. Neither profile can
remove the system package.

### Live system installation

Run `make vm-live-system` to install and upgrade System Hello inside
SrvrOS, reboot the disposable disk, verify its files, roll back, launch
the restored app and remove it. The fixture provisions a private copy
of the boot image and leaves the regular guest image unchanged.

Run `make vm-power-recovery` to kill QEMU with a staged file awaiting
rename, then immediately before and after publication of the active
catalog. The test boots the same disposable disk without the publisher
key to check that startup services stay stopped. Trusted boots must
recover before service startup. The test checks each recovered revision,
launches the app and verifies downgrade protection and rollback. Only
the private test ISO has the installer with stop points.

`make test-power-media` runs the SrvrOS exFAT host driver against real
catalog and journal records on a disposable image. It injects write and
flush failures, abrupt cuts and half-writes during journal publication,
catalog replacement and journal removal. Clean volumes must contain a
complete old or new state. Dirty volumes must refuse import or remain
read-only. These tests cannot qualify a physical storage controller.

For a manual trial use the system mirror above. Transfer the **public**
hex key `build/system/private/publisher.hex` to the trusted image builder
as `initramfs/etc/srvpkg-system.pub`. Check it against the provisioned
publisher PEM before rebuilding the ISO. Keep the private key on the
publisher. Place the signed archive on the disposable guest volume at
`/fat/repo/first.srvpkg`. In the administrative shell run

```sh
srvpkg system verify /fat/repo/first.srvpkg
srvpkg system plan /fat/repo/first.srvpkg
srvpkg system install /fat/repo/first.srvpkg
srvpkg system check
srvapp run example.system-hello -- --check
srvpkg system remove example.system-hello
srvpkg system rollback
```

Local installs authenticate the publisher directly. Pass all dependencies
as additional archives. Stop app launches while applying changes. If
interrupted, run `srvpkg system recover` and `srvpkg system check` before
resuming use. On reboot, normal system init handles a pending journal
before starting services. See the
[SrvrOS live installation guide](https://github.com/PaulMDemers/SrvrOS/blob/main/docs/software-packages.md#live-system-installation)
for ownership, storage limits and recovery.

### Live installation over HTTPS

After publishing the system mirror, generate the guest policy on the
publisher. Use the origin reachable from the guest. For QEMU user
networking the host loopback server is available at `10.0.2.2`.

```sh
.venv/bin/python repo.py --base build/system system-config https://10.0.2.2:9443
```

Transfer `build/system/private/srvpkg-system.conf` through the image
builder's trusted channel as `initramfs/etc/srvpkg-system.conf`, alongside
the public publisher pin. Verify the policy fingerprint. The policy pins
the HTTPS origin, minimum generation and current TUF root. Keep it stable
for the lifetime of the guest disk. Trust the server's certificate through
the guest system CA bundle. In the connected administrative shell run

```sh
srvpkg system update
srvpkg system search Hello
srvpkg system plan --repo example.system-hello
srvpkg system install --repo example.system-hello
srvpkg system upgrade --plan
srvpkg system upgrade
```

The client resolves dependencies from that system catalog. A plan
downloads and verifies archives without installing them. Follow publisher
root changes with `srvpkg system rotate-root VERSION`. Run
`make vm-live-repository` for a complete test with a throwaway TLS CA,
a signed root change and a rollback to a launchable app.

### Review system packages on the desktop

In an administrative desktop session, open **Packages** and select
**System**. This option requires the boot policy and publisher pin.
Use **Refresh**, select a package and choose **Review**. Inspect the
list of shared changes before confirming. Choose **Profile** to
return to personal packages.

`make vm-system-browser` drives the desktop against a private mirror,
cancels a review, installs and upgrades an app, verifies the system
copy and checks that the profile stayed empty.

### Install the tree command

The `srvros.tree` system package installs one native command at
`/usr/bin/tree`. The build leaves it out of the base image. On the
publisher, use an initialized system mirror and the matched SrvrOS build.

```sh
make build
.venv/bin/python pack_tree.py --base build/system
.venv/bin/python repo.py --base build/system publish build/system/tree-1.0.0-1.srvpkg
.venv/bin/python repo.py --base build/system check
```

With the [live HTTPS policy](#live-installation-over-https) provisioned,
use the administrative shell on a disposable guest disk.

```sh
srvpkg system update
srvpkg system plan --repo srvros.tree
srvpkg system install --repo srvros.tree
srvpkg system check
/usr/bin/tree --version
/usr/bin/tree -L 1 /usr/bin
srvpkg system remove srvros.tree
```

Run `tree` to list the current directory in alphabetical order. Use `-a`
to include hidden entries, `-d` for directories only and `-L N` to limit
depth to 1–32 levels (default 32). Links appear with `@` and are skipped
during traversal. Use `pack_tree.py --revision 2` for the next package
revision and publish the new archive before upgrading the guest.

Run `make vm-tree` to test the native command in a disposable guest.

### Scheduled system upgrades

After a successful `srvpkg system update`, an administrator can opt in.
The service is disabled in new images. Choose the desired scope and
review the plan against the verified catalog before starting it.

```sh
srvpkg system auto-update refresh-only
srvpkg system auto-update check
srvpkg system auto-update enable
srvpkg system auto-update plan
service enable system-update
```

Stop after the first two commands and enable the service to refresh
only the catalog. Plain `enable` upgrades installed packages. Use
`enable --with-dependencies` only to also authorize new dependencies.
Use `srvpkg system hold PACKAGE-ID` to exclude a package from unattended
changes. List holds with `srvpkg system holds` and clear one with
`srvpkg system unhold PACKAGE-ID`. A required change to a held dependency
blocks the transaction. Manual CLI upgrades remain available.

A successful service check schedules the next check in six hours.
Inspect `srvpkg system auto-update status` and
`/fat/var/log/system-update.log`. A live rollback or root change
requires fresh enrollment. To revoke consent and stop the service, run

```sh
srvpkg system auto-update disable
service disable system-update
```

Run `make vm-automatic-system` to exercise enrollment, a supervised
upgrade and rollback on a disposable guest disk.

## Units

Build a signed profile package with no external app dependencies. After
`make build` and mirror initialization, run these commands on the publisher.

```sh
.venv/bin/python repo.py units
.venv/bin/python repo.py publish build/units-1.0.0-1.srvpkg
```

With the catalog and publisher trusted in a persistent profile, run
`srvpkg update` and `srvpkg install --repo org.srvrtools.units`. Launch
**Units** to convert as you type, or use the same conversion engine in
Terminal.

```sh
srvapp run org.srvrtools.units -- --convert 2.5 mi km
# 4.02336 km
```

Supported pairs work in either direction. Use `C F`, `mi km`, `in cm`,
`lb kg` or `GiB MiB`. Enter up to six decimal places with absolute
value under one million. Results round to the nearest millionth.
`make vm-units` exercises installation, conversion and removal on
a disposable guest.

## Scope

This is a local development mirror. The native client supports one pinned
root and one HTTPS origin per source, canonical compact TUF
1.0.31 metadata, one Ed25519 key per role, and up to 128 current releases in
indexes of up to 64 KiB each. It checks expiry and generation rollback using the stored
catalog. HTTPS supports DNS names and IPv4, TLS 1.2 and 1.3, and either
system trust or an explicit PEM CA file up to 8 KiB. The client saves
that choice with the catalog and refuses subsequent HTTP downgrades. For older local HTTP fixtures, use
`repo.py serve` on port 8080 and a separate test profile. The native client
resolves exact pins and bounded ranges within a limit of 16 downloads and 64 MiB of
expanded archives. One terminating `extras` delegation is supported for
profile packages. Nested delegations and wildcard paths are unsupported.
Offline root custody is optional. Public operation still requires trusted
time, protected storage and tested site-specific recovery procedures.

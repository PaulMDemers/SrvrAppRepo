# Recover a SrvrAppRepo publisher

Use this procedure for one profile or system publisher at a time. A restore
test checks files, release history and key availability without publishing,
starting a service, generating keys or contacting a remote repository.
A successful drill does not authorize cutover.

For a local interruption, [recover pending publications](publisher-recovery.md)
before deciding to restore a backup. A package key rotation or revocation
can change policy without increasing the catalog generation. Record the
exported policy digest separately after each change. Supply
`--policy-sha256 DIGEST` to `backup.py verify`, `drill` and `restore` to
require that exact policy. Historical inventory checks can include revoked
packages. Run `repo.py check` and channel health checks before cutover.

## Preserve publisher policy history

For [signed feeds](publisher-recovery.md#enroll-a-signed-publisher-feed),
keep the latest signed file and its SHA-256 independently. Use
`--feed-sha256 DIGEST` on local verify, drill and restore, or on
`backup_replica.py drill` and `restore`. These exact checks complement
the generation floors. A trusted old receipt alone cannot establish that
a more recent revocation exists. A drill can examine an expired feed.
Use `--require-fresh` to require an unexpired feed and catalog.

The scheduler checks publisher policy on every pass and captures a
change even inside the normal interval. Schedule it frequently enough for
the recovery window you need. Local and off-site receipts track policy
prefix hashes and the signed sequence and digest. Retention and signed
inventory transfer reject lost history or conflicting sequences. Restore
from a signed inventory also checks the chosen policy against the latest
receipt. An older retained snapshot can still be drilled in isolation.
Older receipts may lack this evidence. Take a new verified backup after
enrollment. Check the signed inventory fits the 1 MiB transfer limit
when retaining many copies of large histories.

Before cutover, compare the restored public feed and the independently
saved checkpoint. Never resume signing from a stale sequence. Follow
[authority recovery](publisher-recovery.md#restore-or-replace-the-feed-authority)
if the signing key or latest trusted state must be replaced.

## Prepare a recovery record

Use the [matched build and Python environment](../README.md#build-a-development-mirror).
Provide protected, encrypted storage for the backup, scratch space and
restored publisher. The files include **unencrypted private keys**. Keep
every destination outside Git, web roots and live publisher directories.
Use an isolated recovery host with the correct UTC time. Never send the
backup itself to a logging or alerting service.

Keep a separate, trusted record per publisher with the following details.

- Record the repository revisions, scope, bootstrap and current root
  fingerprints, root version and package publisher public key fingerprint.
- Record the working generation and the highest reserved generation across
  all stores. Preserve the latest known generation and timestamp fingerprint
  for every deployed channel. Update these records after each promotion,
  renewal, publication and rotation, including interrupted reservations.
- Record store locations, origins, expected channels, storage and retention
  policy, scheduler settings and independent client pins.
- Keep each backup's JSON receipt in a separate protected location. A SHA256
  digest proves equality to the selected receipt. It cannot identify the
  newest trustworthy receipt for you.

## Capture a consistent copy

Choose a new destination under an existing private parent. Pause manual
maintenance, key exchanges, collection and the renewal worker. Complete any
interrupted publication first. Keep the original publisher intact.

```sh
base=build/reference/profile
saved=/secure/backups/profile-001
.venv/bin/python backup.py create "$base" "$saved"
```

The publisher lock covers the copy. Verification runs on the copy after
that lock is released. The command checks the copied bytes against the
source inventory and validates the publisher. Save the successful receipt
including `sha256` before treating the backup as usable. Neither capture
nor restore replaces an existing destination. A successful copy appears
under `$saved/publisher`. Preserve relative symlinks and private file modes
when moving it. Discard incomplete copies after a crash only after checking
the destination and retaining the last known good backup.

The copy includes the publisher's private state, working public metadata
and pool, and the default `releases` store when present. This includes
withdrawal history, reservations, root histories, prepared publisher keys,
staged catalogs, promoted links, remaining GC files and storage settings.
The backup does not include unrelated build outputs at the publisher root.

For **every additional store** outside the publisher, add a repeatable
`--store NAME=PATH` to the create command. For example,
`--store regional=/srv/release-stores/regional` saves that store under
`publisher/stores/regional`. Stores already under `stores/NAME` are
included automatically. Check that all expected stores and channels
appear in the receipt. The tool cannot discover external stores.

Keep these items in separate recovery plans.

- Back up the [offline root signer](../README.md#keep-the-catalog-root-key-offline)
  and any [external extras signer](../README.md#sign-the-delegated-index-separately)
  under their own custody. Preserve requests and approvals. Never move the
  signer vault onto the publisher. A locally held root key is included in
  the publisher backup.
- Back up TLS material, the independent CA publisher and trust history,
  client provisioning files, service configuration and monitoring evidence
  separately. Capture excludes `private/tls`, `private/ca`, `public/trust`
  and each store's `.monitor` directory. A restored worker must produce a
  fresh heartbeat.

## Verify and automate a drill

Retrieve the expected fingerprint from the independent receipt. Set
`FLOOR` to the highest trusted reservation that the backup must cover.
The following example assumes a development channel. Set `DEV` to its
recorded minimum generation. Repeat `--min-channel` for every required
channel, including named stores such as `stores/regional/stable=12`.

```sh
.venv/bin/python backup.py verify "$saved" --sha256 "$EXPECTED" \
    --min-generation "$FLOOR" --min-channel "releases/development=$DEV"

.venv/bin/python backup.py drill "$saved" --scratch /secure/drills \
    --sha256 "$EXPECTED" --min-generation "$FLOOR" \
    --min-channel "releases/development=$DEV"
```

Run the drill from a scheduler after capture and periodically against the
copy retrieved from backup storage. Use an existing private scratch parent
with room for a full copy and package validation. The drill checks the
source fingerprint, restores into a fresh temporary directory, verifies
the restored bytes and then removes the temporary copy. Normal failures
and keyboard interrupts also trigger cleanup. After a machine failure,
inspect scratch space for leftover key material.

Verification checks the active private keys against their public identities,
publisher and store identities, root chains, signed metadata, package bytes,
signatures and dependency graphs for the working selection and complete
release generations. Superseded working pool archives are checked against
their content-addressed filenames. Pending removals are inventoried without
finishing them. Old metadata can be authenticated for historical inspection.
Normal serving and renewal still enforce expiry.

Record the JSON report and command exit code. Exit 0 means the requested
checks passed. Exit 1 signals a verification or I/O failure. Invalid CLI
arguments exit 2. Alert on failures, missed drills, missing stores and
unexpected changes to identity or generation. Inspect `expires` and
`expired` even on success. Add `--require-fresh` to reject an expired
working mirror or active channel. Expired inactive history alone is normal.
The working mirror can expire while its independently renewed channels
remain usable. Measure elapsed time and record the age of the latest
successful backup and drill.

The automated test suite also exercises a disposable restore followed by
a new publication to verify generation continuity. Run it locally with
`.venv/bin/python -m unittest -v tests.test_backup`. Never run a test
publication using a real publisher's restored keys.

## Schedule capture and retention

Use a separate job for each publisher. Prepare three existing, owner-only
directories (mode 0700) on protected storage. Keep them outside the publisher
and its stores, separate from each other and outside the checkout. Confirm
that the intended filesystems are mounted. The backup destination receives
private keys. Scratch space must hold a complete restored publisher. The
receipt directory is a separate source of trust. Protect it independently
and keep an additional copy of receipts and deployment records off-host.

Run a single scheduling pass with

```sh
base=build/reference/profile
copies=/secure/backups/profile
records=/secure/receipts/profile
scratch=/secure/drills/profile
.venv/bin/python backup_schedule.py "$base" "$copies" \
    --records "$records" --scratch "$scratch" --interval-hours 24
```

The first pass creates a backup. Subsequent invocations use the saved
capture time. Run this command hourly from a scheduler, or add
`--every-minutes 60` to keep it in the foreground. Repeat the same
`--store NAME=PATH` arguments used for manual capture. Only one job can
hold the receipt directory lock. Keep the same destination for a series.
The job blocks publisher writes during copying and releases that lock
before verification and the isolated restore drill. Allow for this copying
time when choosing a renewal window. Pause scheduling for manual repairs,
root exchanges and cutover.

Each pass prints one JSON object with status `completed`, `not-due` or
`error`. One-shot errors exit 1. Monitor the command's own output for
startup and record-writing errors. The foreground process retries on its
next poll. When a drill fails, the most recent successful drill time is
preserved and retention stops. Before the next capture is due, a retry
drills the saved snapshot again. Incomplete and undrilled copies need
operator review and never count toward the protected success count.
Reserve the timestamped `snapshot-…Z` names for this job. If copying
finishes before a crash or a receipt write fails, a snapshot newer than
the recorded state blocks further captures. Pause the job and move that
copy to protected quarantine for independent verification. Restore any
missing trusted records before resuming.

### Retire old backups

Every successful drill previews candidates. The default policy protects
the newest seven successfully drilled copies and every copy under 72 hours
old. Review the returned IDs before enabling deletion. For example, to
keep at least 14 successes and at least seven days of history, use

```sh
.venv/bin/python backup_schedule.py "$base" "$copies" \
    --records "$records" --scratch "$scratch" --every-minutes 60 \
    --interval-hours 24 --keep 14 --min-age-hours 168 --prune
```

Only `--prune` authorizes deletion. It runs after a successful drill,
including on the first pass if a capture is due. Use repeated
`--pin SNAPSHOT_ID` arguments on every invocation to retain additional
drilled copies. At least one drilled copy must be kept. The job checks
the replacement's publisher history, store coverage and channel generations
against each candidate. It rehashes all candidates against the protected
receipts before moving any. An unrelated directory or a manual backup
without a scheduler receipt is outside this policy.

Retirement removes the old copy and its corresponding local receipt.
An interrupted removal can leave a `.retiring-snapshot-*` directory or
a receipt without its backup. Further retirement stops for review. Preserve
the latest good copies, inspect the independent records and resolve the
interruption before retrying. Never lower the policy or discard a receipt
to silence a failed verification.

### Check backup and drill health

The receipt directory contains `backup-status.json` and per-snapshot JSON
receipts. Snapshot IDs identify directories below the destination. For
manual recovery, set `saved="$copies/$ID"`, read `EXPECTED` from the
trusted receipt's `sha256` field and obtain current generation floors
independently. Inspect expiry separately before serving.

Use [health monitoring](../README.md#schedule-backups-and-monitor-restore-drills)
with `--backup-records "$records"`. Set age limits above the capture
interval plus polling, copying and drill time. Missing, stale or future
timestamps, invalid records and failed jobs produce errors. On
`restore-drill-failed`, check free space, scratch permissions and the job
output. Retain the previous successful backup. Correct the problem and
retry the scheduler. Confirm that the latest capture and drill IDs match
and the alert clears. A healthy receipt alone cannot detect later damage
or loss of the destination volume.

## Replicate encrypted backups

Replication is optional. Use one off-site directory and one receipt
series per publisher. The scheduler encrypts the copy before transfer.
Local snapshots, recovery scratch and restored trees contain plaintext
keys. Keep these on protected encrypted volumes. A replica exposes its
timestamped filename and approximate size.

### Prepare the recovery identity and target

Install [age](https://manpages.debian.org/trixie/age/age.1.en.html) on
both hosts. On an isolated recovery host, create a native identity in
private storage and export only its public recipient.

```sh
umask 077
identity=/secure/recovery/profile.agekey
age-keygen -o "$identity"
age-keygen -y "$identity"
```

Keep a separately protected copy of the same identity and rehearse recovery.
Verify the printed public key through a trusted channel before putting it
in the publisher job. The publisher needs only that `age1…` string.
Protect the job configuration and the path used to locate the age binary.

Mount a separate off-site filesystem using authenticated transport. Use an
existing owner-only directory (0700) supporting POSIX modes, hard links,
file and directory fsync, and immediate readback. Check the mount source
before initialization.
The local marker helps detect a missing or switched mount after enrollment.
It cannot prove geographic separation or remote storage durability.

```sh
replica=/mnt/offsite/profile
.venv/bin/python backup_replica.py init "$replica"
```

Run initialization once. Preserve the returned target ID and the
`.srvrapprepo-target` file. Use independent storage protection against
deletion by the publishing host, such as immutable remote snapshots.

### Enable and monitor transfers

Use the local paths from [the scheduler setup](#schedule-capture-and-retention).
Set `RECIPIENT` to the verified public key. Start with a one-shot pass.

```sh
.venv/bin/python backup_schedule.py "$base" "$copies" \
    --records "$records" --scratch "$scratch" \
    --replica-dir "$replica" --recipient "$RECIPIENT"
```

Keep both options on every run. Add `--every-minutes 60` for foreground
polling. The first run includes the current snapshot if a new capture
isn't due. Earlier history stays local and remains subject to local
retention. Pin earlier snapshots you need to keep. The series binds the destination,
recipient and target ID. For key or destination changes, begin a separate
series with fresh local directories and a new target. Retain old identities
and receipts until all dependent copies have expired.

Allow space for a full encrypted archive in local scratch. The job writes
only ciphertext to the mount, publishes a new `SNAPSHOT_ID.tar.age` without
overwriting existing objects and hashes the uploaded bytes on readback.
Keep each verified `replica-SNAPSHOT_ID.json` from the records directory
off-host, independently of the replica. Preserve the deployment record and
generation floors alongside it. An unverified receipt cannot authorize a
restore. Local pruning leaves remote copies and their receipts intact.
Plan capacity for both the local and off-site retention periods.

With `health --backup-records`, check `replica_id` against `backup_id`.
The `backup-replication-pending` warning means a transfer is outstanding.
`backup-replication-failed` stops local pruning. Check the mount, marker,
space, recipient and job output. A retry checks an existing upload against
its recorded digest and catches up drilled snapshots missed during an
outage. A missing or changed copy detected during pre-prune verification
raises `backup-retention-failed`. Preserve conflicting files and investigate
before retrying. Never adopt a remote digest as the trusted receipt.

### Verify and retain off-site backups

After the first successful replication, run a separate job on the host
with the trusted records. Use the same mounted directory and records path
as the backup scheduler. Start with an immediate, non-deleting pass.

```sh
.venv/bin/python backup_maintenance.py "$replica" --records "$records" --force
```

A full verification reads each ciphertext and compares its size and SHA256
with the independently stored receipt. It checks the publisher, recipient,
target marker and snapshot IDs. A missing receipt, unexpected snapshot,
changed file, broken link or incomplete transfer stops the pass. Reserve
`snapshot-*.tar.age` names for this series. Unrelated files are left alone.
The job requires no age identity. Keep rehearsing decryption separately on
the recovery host.

Use a timer to call the one-shot command hourly without `--force`, or
start foreground polling as follows.

```sh
.venv/bin/python backup_maintenance.py "$replica" --records "$records" \
    --interval-hours 168 --every-minutes 60
```

The first pass runs immediately. The default interval between successful
passes is one week. The job reads `replica-maintenance.json` on restart,
reports `not-due` between passes and retries failed checks at the next poll.
Changing the interval starts a fresh pass. Schedule scans away from captures.
Both jobs lock the receipt directory for the duration of a pass. A conflict
returns an error and foreground jobs retry. Allow time and bandwidth to read
the entire off-site inventory.

Review the JSON fields `verified_count`, `verified_bytes`, `candidates` and
`removed`. The default preview keeps at least the newest 30 and all snapshots
younger than 720 hours, measured from capture time. Adjust `--keep` and
`--min-age-hours` independently of local retention. Supply every
`--pin SNAPSHOT_ID` on each invocation. For example, after reviewing a
preview with the same settings, enable removal with

```sh
.venv/bin/python backup_maintenance.py "$replica" --records "$records" \
    --keep 60 --min-age-hours 1440 --every-minutes 60 --prune
```

Only this job's `--prune` can retire remote ciphertext. It can act on its
first due pass. A local snapshot or receipt protects the corresponding
replica. Older receipts that lack release history are verified and kept.
A replacement must cover the publisher history, roots, stores and active
channel generations of each candidate. Removal requires a healthy current
capture, drill and transfer. The job checks the full inventory before
removing any eligible object and archives each retired receipt as
`retired-replica-SNAPSHOT_ID.json`. Keep independent storage protections
and off-host audit records.

Use `release.py health --backup-records` with the same records path. After
the first recorded attempt, health reports verification and retention
failures. Successful passes provide the ages and counts in
`replica_verification_age_seconds`, `replicas_checked` and `replicas_retained`.
A check more than six hours past its interval raises
`replica-verification-stale`. Monitor job exit status and JSON output for
startup, lock and record-writing failures as well.

On `replica-verification-failed` or `replica-retention-failed`, pause
pruning, inspect the job error and compare the mount and protected records
with independent copies. A `retiring-replica-*.json` receipt means removal
was interrupted. Stop both jobs. If the original object remains, verify it
against the pending receipt before moving the receipt back to its active
name. If removal was authorized and completed, confirm the retained copies
and archive the pending receipt under its retired name. Preserve evidence
and investigate any ambiguity. Run a fresh preview with `--force` and
confirm health before re-enabling removal.

### Transfer authenticated backup receipts

After the first verified transfer, use `backup_receipts.py` to send a
signed inventory from the publisher to the recovery host. This replaces
manual copying of the schedule and receipt files for unattended drills.
The inventory includes each retained replica's verified receipt plus
the latest capture and local drill times. It omits local storage paths,
private keys, plaintext backups and the ciphertext itself. Keep the receipt
route and accepted inventory independent of the replica volume.

#### Enroll the publisher

Use a new signing key per publisher and target. Prepare a protected
parent for the new key directory and a separate existing private outbox
(0700). Run on the publisher.

```sh
receipt_keys=/secure/receipt-keys/profile
receipt_outbox=/secure/receipt-outbox/profile
records=/secure/receipts/profile
.venv/bin/python backup_receipts.py keygen "$receipt_keys"
```

Transfer the printed public key to trusted configuration on the recovery
host as `RECEIPT_KEY`. Verify the value independently. Also pin
`PUBLISHER_SHA256` from the original publisher's public key file digest
(the `publisher_sha256` field of the recovery record) and `TARGET`
from the replica initialization record. Never take these values from
an incoming file. Keep `receipt-signing.pem` on the publisher, outside
the backup tree and served directories. Keep the status signing key on
the recovery host for the opposite direction.

#### Publish and receive the inventory

Run the publisher worker with the scheduler's trusted records.

```sh
.venv/bin/python backup_receipts.py publish --records "$records" \
    --key-dir "$receipt_keys" --outbox "$receipt_outbox" --every-minutes 15
```

The worker locks the records directory while collecting receipts. A conflict
with another job causes a retry at the next poll. It requires a matching
capture, successful local drill and completed replication. An unverified
receipt, incomplete retirement or missing evidence for a removed receipt
stops publication. The inventory is limited to one MiB. Monitor capacity
and keep the independent receipt archive. Never truncate an inventory to
make it fit.

Expose only `backup-receipts.signed.json` on an access-controlled HTTPS
endpoint or private read-only mount. The file contains operational metadata
including publisher identity, release history and storage identifiers.
Preserve the exact bytes. Keep the private key and source records out of
the shared directory. Provisioning the endpoint remains an operator task.

On the recovery host, create an empty owner-only destination (0700). Set
`RECEIPT_URL` to the full HTTPS URL for the inventory.

```sh
trusted=/secure/incoming/profile
.venv/bin/python backup_receipts.py receive --destination "$trusted" \
    --public-key "$RECEIPT_KEY" --publisher-sha256 "$PUBLISHER_SHA256" \
    --target "$TARGET" --url "$RECEIPT_URL" --every-minutes 5
```

Use `--ca-file FILE` for a private CA. Alternatively replace the URL with
`--inbox /mnt/receipt-exchange/profile` for a private mount. The same HTTPS
and mount restrictions as [status delivery](#receive-on-the-publisher)
apply. Omit `--every-minutes` on either host for one-shot operation.
Check exit status and JSON output on both hosts. Polling retries failed
passes. An identical delivery reports `unchanged` and retains its original
issue time. The default maximum delivery age is 60 minutes, configurable
with `--max-age-minutes`.

A valid inventory atomically replaces the accepted file. Verification
errors leave the previous file intact. The signer and receiver use their
previous signed files to reject older transfers, earlier snapshots,
decreasing reservations and conflicting receipts for the same snapshot.
Protect both files across restarts. Keep UTC clocks synchronized.
[Enroll the existing directories](#rotate-and-revoke-transfer-signing-keys)
before changing the receipt signing key to preserve ordering checks.

### Recover from an encrypted replica

For a signed inventory, set `ID` to a retained snapshot ID and `FLOOR` to
the minimum reservation from the independent deployment record. The example
requires stable at or above generation `STABLE`. Use the original target
marker and the pinned receipt public key.
Omitting `--snapshot-id` selects the latest snapshot in that inventory.

```sh
replica=/mnt/offsite/profile
scratch=/secure/drills/profile
identity=/secure/recovery/profile.agekey
inventory="$trusted/backup-receipts.signed.json"
.venv/bin/python backup_replica.py verify "$replica" --receipt "$inventory" \
    --receipt-key "$RECEIPT_KEY" --snapshot-id "$ID"
.venv/bin/python backup_replica.py restore "$replica" /secure/restored/profile \
    --receipt "$inventory" --receipt-key "$RECEIPT_KEY" --snapshot-id "$ID" \
    --identity "$identity" --scratch "$scratch" --min-generation "$FLOOR" \
    --min-channel "releases/stable=$STABLE"
```

Manual recovery can use an archived signed inventory during a prolonged
outage. It verifies the signature and target without enforcing the live
delivery deadline. Check the selected generation and channel floors against
independent records before cutover. Supply the same receipt and key options
to `backup_replica.py drill` for a disposable rehearsal.

For an externally authenticated individual receipt, use a trusted file and
the corresponding ciphertext in a private directory. Set `ID` to the
snapshot ID and `FLOOR` from current records. Add the same `--min-channel`
requirements used for [local recovery](#verify-and-automate-a-drill).
The example requires an active stable channel at or above `STABLE`.

```sh
receipt="/secure/receipts/profile/replica-$ID.json"
scratch=/secure/drills/profile
.venv/bin/python backup_replica.py verify "$replica" --receipt "$receipt"
.venv/bin/python backup_replica.py drill "$replica" --receipt "$receipt" \
    --identity "$identity" --scratch "$scratch" --min-generation "$FLOOR" \
    --min-channel "releases/stable=$STABLE"
.venv/bin/python backup_replica.py restore "$replica" /secure/restored/profile \
    --receipt "$receipt" --identity "$identity" --scratch "$scratch" \
    --min-generation "$FLOOR" --min-channel "releases/stable=$STABLE"
```

Verification compares ciphertext against the trusted receipt. Only a
drill or restore tests decryption and validates the reconstructed publisher.
Plan scratch space for the encrypted archive, decrypted tar and unpacked
tree. A drill removes the test tree. Restore creates a new destination
with a verified `publisher` subdirectory. Inspect metadata expiry or add
`--require-fresh`. Follow the cutover checks below using the recovered tree
and omit the second restore.

### Automate off-site restore drills

Use a dedicated recovery host with the matched checkout, build tools
and age. This job needs access to the decryption identity and handles
the publisher's plaintext keys. Only enable unattended drills if your
key custody policy permits that access. Keep the identity off the
publisher and the remote store. For a physically offline identity,
continue with the manual drill above.

Prepare separate owner-only directories (0700) and files (0600).

- Mount the replica directory read-only, including its original
  `.srvrapprepo-target` marker. Its path may differ from the publishing host.
- Provide read-only access to the accepted signed receipt inventory.
  The worker verifies it with the separately pinned public key before
  decryption. For existing externally authenticated deployments only,
  omit `--receipt-key` and provide the original `backup-status.json` and
  latest verified `replica-SNAPSHOT_ID.json` together in a separate directory.
- Supply a protected native age identity usable without an interactive
  prompt. Keep it outside the replica, receipts, scratch and status paths.
- Use private encrypted scratch with room for a staged ciphertext, the
  decrypted archive and the restored tree. Use a separate persistent status
  directory per series. Preserve that directory across restarts.

Run one immediate rehearsal on the recovery host. Supply current generation
and channel floors from independent deployment records. This example assumes
the stable channel is required.

```sh
replica=/mnt/offsite/profile
trusted=/secure/incoming/profile
status=/secure/drill-results/profile
scratch=/secure/drills/profile
identity=/secure/recovery/profile.agekey
.venv/bin/python backup_offsite_drill.py "$replica" --records "$trusted" \
    --receipt-key "$RECEIPT_KEY" --max-receipt-age-minutes 60 \
    --status-dir "$status" --identity "$identity" --scratch "$scratch" \
    --min-generation "$FLOOR" --min-channel "releases/stable=$STABLE" --force
```

Repeat the command from an hourly timer without `--force`, or replace
`--force` with `--every-minutes 60` for foreground polling. The first
drill runs immediately. Later successful passes wait `--interval-hours`
(default 168). The worker locks the status directory and retries an
interrupted or failed drill on the next poll. Update floors when releases
change and use `--force` to test a new policy immediately.

Signed drills require delivery within `--max-receipt-age-minutes` (default
60). This deadline is independent of the age of the replica itself.
The latest capture, local drill and confirmed transfer must agree. The
default `--max-replica-age-hours 30` assumes daily transfers. A stale or
future capture, an older generation or changed ciphertext for a previously
tested ID stops selection. A drill checks ciphertext, decryption, publisher
identity, the reconstructed tree, release metadata, keys and channel floors.
Where recorded, it also compares restored release history with the replica
receipt. Expired metadata produces a warning by default. Add
`--require-fresh` to fail the drill on expiry. No promotion or cutover occurs.
After an abrupt host failure, inspect scratch for leftover sensitive files
before bringing the worker back online.

### Transfer authenticated drill status

The recovery job writes `offsite-drill.json` in its status directory.
A separate signer publishes a signed report on each poll, including failed
and running attempts. The publisher receives only the signed file. The
transfer job never needs the age identity, decrypted tree or repository
signing keys. Use [receipt transfer](#transfer-authenticated-backup-receipts) for recovery
records. This return channel is for drill reports only.

#### Prepare a dedicated signing key

On the recovery host, choose a new key directory under protected storage.
Use separate paths for each publisher and replica target. The following
command creates the directory (0700) and its private key (0600) once.

```sh
keys=/secure/status-keys/profile
.venv/bin/python backup_status.py keygen "$keys"
```

Copy the 64-character `public_key` value to the publisher's trusted
configuration as `STATUS_KEY`. Verify the value independently with the
recovery host operator. Never learn this pin from the delivery endpoint.
Keep `status-signing.pem` on the recovery host, outside any served path,
backup source, receipt directory or scratch space.

#### Publish the report

Use the status directory from the drill setup. Prepare a separate private
outbox (0700) and permit only the signing worker to write to it.

```sh
status=/secure/drill-results/profile
outbox=/secure/status-outbox/profile
.venv/bin/python backup_status.py publish --status-dir "$status" \
    --key-dir "$keys" --outbox "$outbox" --every-minutes 15
```

The worker writes `offsite-drill.signed.json` atomically. Expose only that
file through an access-controlled HTTPS endpoint or a read-only mount.
Use a private relay if the recovery host does not accept inbound requests.
The signed file contains operational metadata in clear text, including the
publisher fingerprint, target ID, timestamps and the last tested replica.
Keep it off public mirrors. Preserve the exact bytes and disable caching.
No server or system service is installed by these commands.

#### Receive on the publisher

Prepare a private destination directory (0700) separate from the source
and the scheduler's trusted records. Use the independently pinned public
key. Set `STATUS_URL` to the full HTTPS URL for this one file.

```sh
records=/secure/receipts/profile
received=/secure/received/profile
.venv/bin/python backup_status.py receive --records "$records" \
    --destination "$received" --public-key "$STATUS_KEY" \
    --url "$STATUS_URL" --every-minutes 5
```

The receiver uses system CA trust by default. Add `--ca-file FILE` for a
private CA. HTTP, redirects, embedded credentials, URL queries and fragments
are rejected. For mounted delivery replace `--url "$STATUS_URL"` with
`--inbox /mnt/status/profile`. Use a private mounted directory and file
owned by the receiving account. Omit `--every-minutes` on either worker
to run one pass under a timer. Monitor both commands' JSON output and exit
status. A one-shot error returns 1 and a polling worker retries.

The receiver validates the signature, publisher, target and last-success
receipt. It rejects future or stale delivery timestamps, earlier attempts
and conflicting completed results. An identical delivery returns
`unchanged` without updating the stored timestamp. The default maximum
delivery age is 60 minutes. Adjust `--max-age-minutes` for the actual
schedule and keep both hosts' UTC clocks synchronized.

Protect the accepted file and the signer's previous output across restarts.
They record the newest accepted state. A failed transfer leaves the prior
accepted report in place. Check worker failures immediately even if that
report is still fresh. For [key rotation](#rotate-and-revoke-transfer-signing-keys),
keep both directories in place. Never discard a pin or a previous result
to silence an error.

### Monitor off-site drill health

Use the same pinned key and received file on every monitored pass.
The local monitor verifies the signature again and compares the result
with the trusted replica receipt.

```sh
base=build/reference/profile
records=/secure/receipts/profile
report=/secure/received/profile/offsite-drill.signed.json
.venv/bin/python release.py --base "$base" health --backup-records "$records" \
    --offsite-drill-status "$report" --offsite-drill-key "$STATUS_KEY" \
    --max-status-age-minutes 60 --max-offsite-drill-age-hours 174
.venv/bin/python release.py --base "$base" renew-due --monitor --every-minutes 15 \
    --backup-records "$records" --offsite-drill-status "$report" \
    --offsite-drill-key "$STATUS_KEY"
```

Check delivery jobs and the pinned key on `offsite-status-missing`,
`offsite-status-invalid` or `offsite-status-stale`. A fresh delivery
updates `offsite_status_age_seconds` independently of the last restore.
With a key configured, unsigned input is rejected. Existing deployments
that already authenticate delivery externally can continue using their
trusted plain `offsite-drill.json` with `--offsite-drill-status` alone.

The default deadline of 174 hours allows six hours beyond a weekly drill.
Adjust it for the chosen cadence and transfer delays. The monitor compares
the report with the publisher, target and retained receipt. Keep the last
tested replica and receipt until a new drill succeeds. Use an off-site
retention pin if necessary.

- On `offsite-drill-failed`, inspect the phase. Check mount and receipt sync
  for `selection`, identity, space and channel floors for `restore`, and
  recorded history and publisher identity for `validation`. Use the manual
  drill on the recovery host for further diagnostics. A failure preserves
  the previous success and still raises an immediate alert.
- A first attempt in progress reports `offsite-drill-pending`. An attempt
  still running after six hours reports `offsite-drill-stalled`. Check the
  worker and status delivery for missing, stale or future-dated reports.
  A missing or inconsistent receipt invalidates the reported success.
- Monitor the job's own exit status and JSON too. A one-shot error exits 1.
  A `schedule` error can prevent status updates. Check startup permissions,
  locking and clock synchronization. Confirm a successful retry and the
  resolved alert before treating the incident as closed.

### Rotate and revoke transfer signing keys

Manage the two channels independently. Use a distinct signing key per
channel and a separate private trust directory per endpoint.

| Channel | Signing command | Sender | Receiver |
| --- | --- | --- | --- |
| `receipts` | `backup_receipts.py` | Publisher | Recovery host |
| `status` | `backup_status.py` | Recovery host | Publisher |

**Enroll each endpoint once.** Upgrade and pause the affected workers.
On each host set `packets` to its existing owner-only `--outbox` or
`--destination` directory and `trust` to a new path outside it. Confirm
`CURRENT` against the independently provisioned public key. This example
uses receipts. Set `channel=status` for drill reports.

```sh
channel=receipts
.venv/bin/python backup_trust.py init "$channel" "$trust" \
    --packet-dir "$packets" --public-key "$CURRENT"
.venv/bin/python backup_trust.py show "$channel" "$trust"
```

Enrollment verifies the signature of any existing packet. Preserve the
policy, the local `.managed-*.json` enrollment marker and the latest packet
together. Keep paths stable. Expose only the signed packet through the
exchange. Resume the workers with the following changes.

| Command | Local configuration |
| --- | --- |
| `publish` | Add `--trust-dir "$trust"` and keep `--key-dir` on the sender. |
| `receive` | Replace `--public-key` with `--trust-dir "$trust"` on the receiver. |
| `backup_offsite_drill.py` and `backup_replica.py verify/drill/restore` | Replace `--receipt-key` with `--receipt-trust-dir "$trust"` on the recovery host. |
| `release.py health` and `renew-due --monitor` | Keep `--offsite-drill-status` and replace `--offsite-drill-key` with `--offsite-drill-trust-dir "$trust"` on the publisher. |

The updated commands refuse single-key operation on enrolled endpoints.
By default, apply changes separately to each host, including standby
receivers. To automate this, [enroll endpoints in distribution](#distribute-transfer-keys-across-hosts)
and manage rotation at the authority. A host still running older software or using a separate
single-key configuration will not learn about revocation.

**Planned handoff**

1. On the sender generate a key in a fresh private directory with
   `.venv/bin/python backup_receipts.py keygen "$new_keys"` or
   `.venv/bin/python backup_status.py keygen "$new_keys"`. Provision the
   full 64-character `public_key` as `NEXT` through an independent trusted
   channel. Keep the private key on the sender.
2. Run the following on the receiver first, then on the sender. Staging
   permits verification with either key. Only the active key may sign.

   ```sh
   .venv/bin/python backup_trust.py stage "$channel" "$trust" --public-key "$NEXT"
   ```

3. On the sender stop the signing worker, activate the replacement and
   restart publishing with `--key-dir "$new_keys"` and the same outbox
   and trust directory.

   ```sh
   .venv/bin/python backup_trust.py activate "$channel" "$trust" --public-key "$NEXT"
   ```

4. On the receiver confirm a successful delivery. Run `show` and check
   that `packet_key` equals `NEXT`. This identifies the local signature
   only. Check freshness and the normal drill or monitoring results too.
   Once the receiver accepts the staged signer, an old signer cannot
   replace its packet. Run the same `activate` command on the receiver
   to retire the previous pin. Retire the old private key under your
   key custody procedure.

**Emergency revocation**

Stop the affected jobs. Revoke the suspected key immediately on each
receiver, then on the sender. Verify the `revoked` list on each host.

```sh
.venv/bin/python backup_trust.py revoke "$channel" "$trust" --public-key "$SUSPECT"
.venv/bin/python backup_trust.py show "$channel" "$trust"
```

Revoking a staged key cancels its use. Revoking the active key blocks
signing and live verification until a replacement is explicitly activated.
Retired and revoked keys cannot be staged again. An invalid status signature
raises `offsite-status-invalid`. An enrolled drill rechecks its inventory
even between scheduled restores and reports a selection failure on rejection.

Investigate accepted results against independent receipts, generation
floors and drill records. A revocation cannot undo earlier actions. Once
the hosts are trusted, provision a fresh key and stage and activate it on
**both** hosts before resuming delivery. Confirm the new signature,
repeat the restore drill and check publisher health. The exact previous
packet can still serve as a checkpoint for ordering checks. It cannot
authorize recovery or establish health under a revoked key. If the file is
missing or damaged, investigate and recover trusted state before retrying.

### Distribute transfer keys across hosts

Use one independently provisioned authority and policy stream per channel
and deployment. Each sender and receiver needs the [local enrollment](#rotate-and-revoke-transfer-signing-keys)
above. Start when they agree on the same active pin and there is no staged
successor. Keep every private transfer key on its sender. Only the authority
can sign the public key list. It cannot use its own authority key as a
transfer signer.

**Publish the policy.** On the authority host set `CURRENT` to the verified
active transfer public key. Use separate private paths for each channel.
The example below uses `receipts`. Repeat for `status` with its own keys.

```sh
channel=receipts
keys=/secure/receipts-authority
policies=/secure/receipts-policies
mkdir -m 700 "$policies"
.venv/bin/python backup_distribution.py keygen "$keys"
.venv/bin/python backup_distribution.py init "$channel" "$policies" \
    --key-dir "$keys" --public-key "$CURRENT"
.venv/bin/python backup_distribution.py renew "$channel" "$policies" \
    --key-dir "$keys" --every-minutes 15
```

Run the last command under supervision. The private policy file is the
authority's durable revision history. Keep it protected across restarts.
Expose only its current signed contents through a read-only HTTPS endpoint
or copy the file atomically to an owner-only mounted exchange. Use
`receipts-keys.signed.json` or `status-keys.signed.json`. Never let the
exchange write back to the authority. Each renewal signs a new revision
even when the key set stays the same.

**Enroll each endpoint.** Deliver the `authority`, `stream` and current
`revision` from the authority command output independently of the exchange
as `AUTHORITY`, `STREAM` and `FLOOR`. Set `trust` to the existing local
trust directory for this channel and `URL` to the full signed file URL.
The first command pins the authority and applies its verified snapshot
in one local update. The second runs continuously.

```sh
.venv/bin/python backup_distribution.py enroll "$channel" "$trust" \
    --authority-key "$AUTHORITY" --stream "$STREAM" --min-revision "$FLOOR" --url "$URL"
.venv/bin/python backup_distribution.py sync "$channel" "$trust" \
    --url "$URL" --every-minutes 2
```

Add `--ca-file FILE` to both commands for a private CA or replace
`--url "$URL"` with `--inbox DIR` for a private mount. Omit
`--every-minutes` for a single renewal or sync. Monitor JSON output and
exit status. A failed poll retries on the next interval. Older revisions,
conflicting copies and invalid signatures leave the previous policy intact.
A receiver that misses several revisions can catch up from one snapshot.

**Rotate at the authority.** On the sender, optionally replace
`--key-dir` with `--keyring-dir "$ring"` on the existing `publish` worker.
Keep `--trust-dir`. Use a private directory (0700) with one private key
directory per full public pin, such as `$ring/$CURRENT/receipt-signing.pem`.
Generate the next key on the sender with the channel's `keygen` command
and place its directory at `$ring/$NEXT`. Verify `NEXT` independently
before using it on the authority host.

```sh
.venv/bin/python backup_distribution.py stage "$channel" "$policies" \
    --key-dir "$keys" --public-key "$NEXT"
```

Check `backup_trust.py show "$channel" "$trust"` on the hosts. Confirm
`staged` equals `NEXT`, `distribution_current` is true and
`distribution.revision` has reached the stage revision. Then activate.

```sh
.venv/bin/python backup_distribution.py activate "$channel" "$policies" \
    --key-dir "$keys" --public-key "$NEXT"
```

The keyring worker selects the active key on every pass. A missing or
mismatched key stops that pass. A worker using a fixed `--key-dir` must
be restarted with the replacement directory. Hosts poll independently.
A receiver can reject the old packet between activation and the next
delivery. Check `packet_key`, delivery age and drill health after cutover.

**Revoke immediately.** Stop affected jobs and run on the authority host

```sh
.venv/bin/python backup_distribution.py revoke "$channel" "$policies" \
    --key-dir "$keys" --public-key "$SUSPECT"
```

Run a one-shot sync on reachable hosts and confirm the revocation. Use
local `backup_trust.py revoke` for immediate containment, including on
isolated hosts. Sync preserves local revocations. Follow the emergency
investigation procedure above before staging and activating a fresh key.
For an authority compromise, isolate the stream, stop the workers and
[block the authority](#replace-a-distribution-signing-authority) on each host.

**Outages.** Revocation takes effect on each host at successful sync.
An isolated host can continue using its cached policy until one hour
after the signed issue time. An expired or future policy blocks signing,
receiving and live verification, including recovery and health checks.
Restore clock synchronization, renewal and delivery, then confirm a fresh
revision. Keep the policy and ordering records intact throughout recovery.

### Replace a distribution signing authority

This procedure changes the online key that signs the public key list.
It is independent of repository root keys, backup encryption identities
and the keys used for receipt and status delivery. Repeat it separately
for `receipts` and `status`. Upgrade the authority and every follower
before the first handoff. Older workers cannot verify the new format.

**Prepare before an incident.** Generate a separate recovery key on
an offline host. Keep its private directory offline with a protected
backup. Confirm the public pin independently on every sender and receiver.

```sh
.venv/bin/python backup_authority.py keygen "$offline_keys"
```

On each enrolled host set `OLD` to the current distribution authority's
public pin, `RECOVERY` to the offline public pin and `trust` to that
endpoint's existing trust directory. Pin once.

```sh
.venv/bin/python backup_authority.py pin "$channel" "$trust" \
    --authority-key "$OLD" --recovery-key "$RECOVERY"
.venv/bin/python backup_trust.py show "$channel" "$trust"
```

Keep independent copies of each signed policy file and its verified
`distribution.stream`, `distribution.digest`, `distribution.revision`
and authority pin. The digest identifies the canonical signed JSON
object. Use the value from `show` or the distribution command output.
Save a new verified copy after each authority change. Protect the last
known good copy from automatic replacement.

**Planned rotation.** Renew once, pause the old renewal worker and
all policy changes, then confirm the same revision and digest on the
followers. Complete the handoff within the policy's one-hour lifetime.
Generate a new online key on the replacement host with
`.venv/bin/python backup_distribution.py keygen "$new_keys"`. Independently
verify its public pin as `NEXT`. Copy the signed policy into a private
directory on each of the offline and replacement hosts, retaining its
original filename. Keep the approval file outside the policy and key
directories.

On the offline host use `STREAM` and `DIGEST` from your trusted record.
Verify the channel, old and new pins, stream and revision before issuing
one approval. Retain a record of it and avoid competing approvals.

```sh
.venv/bin/python backup_authority.py approve "$channel" "$copy" \
    --key-dir "$offline_keys" --authority-key "$OLD" --next-key "$NEXT" \
    --stream "$STREAM" --digest "$DIGEST" --approval "$approval"
```

Transfer only the approval file to the replacement host. Use owner-only
files (0600) and directories (0700). On that host `policies` must
contain the exact approved copy. Install and resume renewal.

```sh
.venv/bin/python backup_authority.py install "$channel" "$policies" \
    --key-dir "$new_keys" --recovery-key "$RECOVERY" --approval "$approval"
.venv/bin/python backup_distribution.py renew "$channel" "$policies" \
    --key-dir "$new_keys" --every-minutes 15
```

Serve the new signed policy at the established exchange. Normal
`backup_distribution.py sync` checks the offline approval, authority
history, revision and successor signature before changing the local pin.
Renewals carry the approval so an offline follower can catch up. Confirm
the new authority, current policy and expected transfer pins on every host.
Retire the old online private key under your key custody procedure.

**Emergency recovery.** Stop affected jobs, isolate the old signer and
block it on every reachable follower before attempting replacement.

```sh
.venv/bin/python backup_authority.py block "$channel" "$trust" --authority-key "$OLD"
```

Blocking is local and persistent. It stops signing and verification
with cached policy and rejects normal renewals and planned rotations.
Isolate unreachable hosts until you can check their state. Preserve
evidence and investigate accepted transfers separately.

Use a clean replacement host, a fresh online key and an independently
verified policy copy for this authority. The copy may have expired.
Record the highest revision observed across the authority, followers
and independent records as `HIGH`. Run the offline approval command
above with **`--recover-through "$HIGH"`**. Install as above. The first
replacement policy starts at `HIGH + 1`. A follower with a newer or
conflicting history rejects the transition. Investigate any discrepancy
before continuing.

Recovery revokes the snapshot's active and staged transfer keys. Hosts
also revoke locally accepted live keys absent from the recovered copy.
After synchronizing, stage and activate fresh transfer keys, deliver
new packets and verify the restore drill and publisher health. Preserve
ordering checkpoints and local revocations. If the offline key is
unavailable, follow the [recovery key procedure](#rotate-or-revoke-an-offline-recovery-key).
If verified policy history is missing, stop and arrange independent
trust provisioning. The exchange cannot reset a recovery pin.

### Rotate or revoke an offline recovery key

Perform these steps separately for `receipts` and `status`. Upgrade all
workers before changing pins. Pause online authority handoffs until each
sender and receiver has the new pin. Normal policy renewal can continue.
For suspected compromise, **start with emergency revocation below**.

Check `backup_trust.py show "$channel" "$trust"` on each endpoint
against independent records. Set `AUTHORITY` to the current online
`distribution.authority`, `STREAM` to `distribution.stream` and
`OLD` to the existing offline `recovery_key`. Investigate any disagreement
before proceeding. Protect the trust directory and its key history.

**Planned rotation**

1. Generate the replacement on a separate offline host. Verify the full
   new public pin as `NEXT` independently on both offline hosts and each
   endpoint. Use private directories and new output paths outside the
   key directories. Keep each private key on its own host.

   ```sh
   .venv/bin/python backup_authority.py keygen "$new_offline"
   .venv/bin/python backup_recovery.py request "$channel" \
       --key-dir "$new_offline" --authority-key "$AUTHORITY" --stream "$STREAM" \
       --recovery-key "$OLD" --output "$request"
   ```

2. Transfer the signed request to the old offline host. Confirm the
   expected channel, stream, authority and replacement pin, then sign
   the request with the current offline key.

   ```sh
   .venv/bin/python backup_recovery.py endorse "$channel" \
       --key-dir "$old_offline" --authority-key "$AUTHORITY" --stream "$STREAM" \
       --next-key "$NEXT" --request "$request" --output "$change"
   ```

3. Deliver the resulting change file (mode 0600) to each enrolled host.
   Run the following for each local trust directory within 24 hours of
   request creation. Use the independently confirmed value of `NEXT`.

   ```sh
   .venv/bin/python backup_recovery.py apply "$channel" "$trust" \
       --authority-key "$AUTHORITY" --next-key "$NEXT" --change "$change"
   .venv/bin/python backup_trust.py show "$channel" "$trust"
   ```

4. Check that `recovery_key` equals `NEXT` and `recovery_retired` contains
   `OLD`. Verify the authority, transfer pins and delivery health. If a
   host missed the window, issue a fresh request for the same pair and
   repeat endorsement for that host. Retire the old private key only
   after all endpoints are accounted for.

**Emergency revocation**

Isolate unreachable endpoints. On each reachable endpoint run the
following immediately, using the exact suspect public pin.

```sh
.venv/bin/python backup_recovery.py revoke "$channel" "$trust" \
    --authority-key "$AUTHORITY" --recovery-key "$OLD"
.venv/bin/python backup_trust.py show "$channel" "$trust"
```

Check `recovery_revoked`. Revoking the current key leaves
`recovery_pending` set to its pin. This blocks new authority handoffs.
An already trusted online authority can still renew policy and deliver
transfer key changes. If it may also be compromised, [block the online
authority](#replace-a-distribution-signing-authority) and investigate
previously accepted approvals. Replacing a recovery key preserves that
block. Revoking a retired key leaves the active key in place.

Generate and verify a fresh replacement as in step 1. Add `--emergency`
to the request command and write the signed request to `"$change"`.
Skip endorsement. Apply and verify as in step 3. This requires a matching
local revocation and explicit confirmation of the new pin. Check that
`recovery_pending` is gone, `recovery_key` equals `NEXT` and `OLD` remains
revoked. Do not use the original enrollment command to reset trust.

**Keep the signed change records.** Archive each applied change file
with the independent deployment record. When the current online authority
was installed under an earlier recovery pin, pass
`--recovery-change "$change"` to **both** `backup_authority.py approve`
and `install` at the next authority handoff. Repeat the option in order
for every recovery key change since that authority was installed.
Archived changes remain usable for this history check after the 24-hour
application window. Omit the option for the first online authority handoff
or when its previous approval already used the current recovery pin.

### Distribute recovery key changes across hosts

Use this optional worker to deliver the [signed changes above](#rotate-or-revoke-an-offline-recovery-key)
to each sender and receiver. An independent offline approver verifies the
intended successor and signs the complete ordered history. Planned rotation
also requires signatures from both recovery keys. The approver can revoke a
key, but cannot activate an emergency replacement on its own.

**Set up once per channel and deployment.** Upgrade all workers. Confirm
the same current recovery pin and distribution stream on each enrolled
endpoint. On a separate offline host set `OLD` to that pin, `STREAM` to
the stream identifier and `channel` to `receipts` or `status`. Use distinct
private directories for the approver key and authoritative history.

```sh
mkdir -m 700 "$history"
.venv/bin/python backup_recovery_feed.py keygen "$approver_keys"
.venv/bin/python backup_recovery_feed.py init "$channel" "$history" \
    --key-dir "$approver_keys" --stream "$STREAM" --recovery-key "$OLD"
```

Preserve the history across updates. After each publication, transfer
only `receipts-recovery.signed.json` or `status-recovery.signed.json` to
the exchange. Replace the served file atomically. Keep all private keys
off the exchange. Retain the signed request and endorsement files
separately for future online authority changes.

**Enroll each endpoint.** Provision `APPROVER` and `DIGEST` independently
from the publication output fields `approver` and `digest`. Use the latest
file and its matching digest. A late joiner must already trust the current
recovery key. Use the endpoint's existing trust directory and the full
HTTPS URL of the recovery file.

```sh
.venv/bin/python backup_recovery_feed.py enroll "$channel" "$trust" \
    --approver-key "$APPROVER" --digest "$DIGEST" --url "$URL"
.venv/bin/python backup_recovery_feed.py sync "$channel" "$trust" \
    --url "$URL" --every-minutes 2
```

Run the second command under supervision. Use `--ca-file FILE` for a
private CA or replace `--url "$URL"` with `--inbox DIR` for an owner-only
private mount. Omit the interval for a single pass. Continue running the
ordinary transfer policy sync worker separately.

**Publish a planned rotation.** Pause online authority handoffs. Create
the request and endorsement on the two offline hosts as described above.
On the independent approver host verify the successor pin `NEXT`, current
online authority pin `AUTHORITY` and stream against trusted records. Use
the endorsed change file outside the key and history directories.

```sh
.venv/bin/python backup_recovery_feed.py change "$channel" "$history" \
    --key-dir "$approver_keys" --stream "$STREAM" --authority-key "$AUTHORITY" \
    --next-key "$NEXT" --change "$change"
```

Publish the updated file to the exchange. Followers check the full history,
both signatures and the 24-hour request window. A successful poll can
apply several missed rotations in order.

**Revoke a suspect pin.** On the approver host run the command below and
immediately publish the updated file. Use local `backup_recovery.py revoke`
for urgent containment while waiting for delivery. Isolate unreachable hosts.

```sh
.venv/bin/python backup_recovery_feed.py revoke "$channel" "$history" \
    --key-dir "$approver_keys" --stream "$STREAM" --recovery-key "$OLD"
```

For an active key, revocation blocks new authority handoffs. Normal online
policy renewal can continue. If the online authority is also suspect, block
it separately. Create a fresh emergency request with `--emergency` as
described above. Publish it with the same `change` command using the
emergency request as `"$change"`. The worker applies the revocation and
reports `confirmation-required`. Independently verify `NEXT` on each host
and confirm with a one-shot sync.

```sh
.venv/bin/python backup_recovery_feed.py sync "$channel" "$trust" \
    --url "$URL" --confirm-next-key "$NEXT"
```

**Check delivery.** Compare each worker's JSON `digest` with the approver's
latest publication digest. Both `seen` and `applied` must equal the published
`events` count. Confirm the expected `recovery_key` and withdrawal history
with `backup_trust.py show` before resuming authority handoffs. This feed
changes only on publication. An unchanged poll alone cannot establish that
the exchange has delivered the latest revocation.

An expired request or pending confirmation pauses new authority handoffs.
For `expired`, verify the outstanding changes independently, reissue a
fresh request for the same pair, and use the local recovery procedure on
the affected host. Sync again to record progress. Investigate conflicting
histories and failed polls before continuing. Never truncate or restart
the feed. This implementation supports up to 256 events and 512 KiB per
feed. Replacing the approver or migrating a full history requires
independent provisioning.

## Restore and cut over

1. Stop publishing and isolate the original writer, including every
   scheduled worker. Preserve the failed machine and deployment records.
   If key compromise is suspected, keep the publisher offline and review
   key replacement and client trust before restoring service.
2. Select the latest independently verified backup. Compare its identity,
   root history, withdrawal state, reservation and channel floors with
   independent records. If a newer generation or signing approval may
   exist, stop. Recover the missing state or follow the
   [interrupted exchange procedure](../README.md#recover-an-interrupted-exchange).
   Never lower a floor, edit the reservation or issue conflicting metadata.
3. Restore to a new protected destination while isolated.

   ```sh
   target=/secure/recovery/profile-001
   .venv/bin/python backup.py restore "$saved" "$target" --sha256 "$EXPECTED" \
       --min-generation "$FLOOR" --min-channel "releases/development=$DEV"
   base="$target/publisher"
   .venv/bin/python release.py --base "$base" health --full --require-channel development
   .venv/bin/python repo.py --base "$base" check
   ```

4. Run the same checks for each required channel and use
   `--store "$base/stores/NAME"` for each additional store. Compare the
   reported generation and timestamp fingerprint to the deployment record.
   Inspect pending collection with `release.py gc` before enabling removal.
   Resolve expired metadata before serving the affected tree. Once there
   is exactly one authoritative writer and all floors are accounted for,
   [publish and explicitly promote a fresh selection](../README.md#stage-and-promote-a-release)
   if needed. Obtain external signing approval when required. An expired
   root needs an approved trust recovery plan.
5. Restore the separate TLS and service configuration. Serve only approved
   public channel directories at their original origins. Run the
   [HTTPS audit](release-audit.md) using independent client pins and floors.
   Check a disposable client's refresh and a representative installation.
6. Enable one renewal worker and verify a new
   [monitored heartbeat](../README.md#monitor-repository-health). Resume
   collection in preview mode first. Save a new backup and disaster record.
   On failure, stop cutover and preserve both copies. Do not restart the
   former writer after the recovered publisher has advanced.

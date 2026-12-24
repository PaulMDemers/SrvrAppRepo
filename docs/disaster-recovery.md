# Recover a SrvrAppRepo publisher

Use this procedure for one profile or system publisher at a time. A restore
test checks files, release history and key availability without publishing,
starting a service, generating keys or contacting a remote repository.
A successful drill does not authorize cutover.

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

# @absolutejs/recovery

Use a separate recovery account and isolated Linux workers to protect managed resources. The package supplies encrypted capture, exact version restore drills, signed receipts and a Bun verifier. The platform supplies verified enrollment, storage credentials, a durable scheduler, an authoritative receipt ledger and operator controls. No job activates restored data.

## Enrollment

Assign one immutable plan per database and its registered files. Tenant, project, environment, target, revision, engine and vault are opaque ASCII IDs. Use a distinct revision per database, covering source identity, approved file registry, trust roots and retention policy. Rotate it whenever the binding changes. Vault is AWS account ID followed by a slash and the exact bucket. Never accept plan fields, source connections, credential paths, Docker images, file loaders or signing keys from a workload.

```ts
import { createRecoveryAuthority, projectRecovery } from "@absolutejs/recovery"
const authority = createRecoveryAuthority({
  plan, writerPublicKey, drillPublicKey,
  read: (scope, signal) => ledger.current(scope, signal)
})
const recoveryAuthority = projectRecovery([authority])
const report = await recoveryAuthority.inspect(plan.target)
```

Use distinct pinned Ed25519 public PEMs. Store the exact signed body strings and signatures. A current read returns latest (newest backup receipt), tested (the exact backup receipt restored), drill (independent drill receipt), backupState and drillState. Under one consistent read, return verified only for known current successful jobs with retained versions. Return failed or unknown after a failed job, uncertain completion, missing object, enrollment change or ledger rollback. A signed historical success cannot by itself establish currency. The verifier checks the scope and target, both signatures, exact receipt linkage, backup age below 26 hours, drill age below eight days and backup freshness at drill time. A read times out after five seconds. Pass the same authority to Deploy 0.39.1 for migration, readiness and verified deployment. Doctor 0.109 accepts the JSON report with --recovery --evidence report.json.

## Host worker contract

Install the packaged linux directory on dedicated hosts. Use Python 3.12 with pip install --require-hashes -r requirements.txt, age, the database tools below and a restricted local Docker daemon. Use fixed host-controlled PATH, no swap, strict memory and wall-time budgets, private logs and one process per job. The Python modules disable core dumps and set umask 077. Place linux on PYTHONPATH. Use separate IAM roles, scoped short sessions, an isolated network for drills and separate write and read credentials. Never log exceptions containing command output.

```python
from jobs import capture, drill
from recovery import postgres
# On the writer, inside a verified consistent cutover window
backup = capture(plan, writer_s3, target, recipients, writer_key,
                 lambda: postgres(pg), registered, read_file)
# On the isolated drill host, from a committed exact receipt
proof = drill(plan, restore_s3, target, backup, writer_public_key,
              age_identity_bytes, drill_key, pinned_image)
```

Use boto3 S3 clients and a target dictionary containing only Bucket and ExpectedBucketOwner. Use cryptography Ed25519 keys. Supply two distinct age X25519 public recipients, one for the automated host and one independently held offline. Periodically test the actual offline identity on an isolated machine. Preserve verification keys and identities through expiry. The writer receives no decryption key. Persist every returned receipt atomically with its job result. Resolve uncertain uploads by independent exact version inventory. Do not substitute an older backup or automatically retry an ambiguous write.

Register the complete source manifest as (opaque immutable file ID, byte count, SHA-256 hex) tuples. read_file(id, size) must fetch only the exact approved private version with a bounded read. Hold a database and file writer fence across capture or independently prove a consistent immutable snapshot. No automatic URL discovery. Protect the manifest and file bytes inside the archive. Cap inputs at 1 GiB total and 10,000 files. Budget several times that in RAM. The service must reject larger resources before dispatch.

- PostgreSQL 18 uses recovery.postgres with a trusted psycopg connection dictionary including dbname and verified TLS. Install /usr/lib/postgresql/18/bin/pg_dump. Provide full read-only database visibility and use a dedicated database. The dump shares an exported snapshot with table and schema inventories (500 tables and one million rows per table maximum). Restore in a preloaded official postgres 18 image pinned by digest. Roles, ACLs, external services, publications and subscriptions require separate provisioning.
- MySQL 8 uses mysql8.source(database, absolute_client_defaults_path) with verified TLS and a frozen source. Use matching MySQL 8 clients and server, full metadata visibility, InnoDB base tables with primary keys, no views, triggers, events or stored routines. Re-export from an isolated official mysql 8 image and compare the full deterministic dump. Differences fail the drill. The available local Docker tests run clients in the fixture container.
- SQLite uses jobs.sqlite(absolute_path) on a fenced local database. The backup API includes committed WAL data. The isolated worker restores into memory with trusted schema disabled, checks integrity, foreign keys and the logical dump. No image is needed. Use a dedicated sandbox per worker. Never open tenant databases on the control plane.

Use a digest-pinned, preloaded official image, dedicated daemon and enforced resource limits. With STATE_DIRECTORY set to a private directory per job, run cleanup.py after worker interruption against the same local unix DOCKER_HOST. Verify guest removal before success. Configure Linux worker isolation even when the container has no network.

## Operations

linux/stack.yaml is a CloudFormation reference for a dedicated recovery account with distinct pre-existing roles, versioning, conditional writes, 30-day governance retention, lifecycle cleanup and SNS alarms. Confirm the operator subscription and verify IAM denial of deletion and retention bypass. Scope worker sessions further to the exact prefix. Governance permits privileged overrides. Monitor those separately. Emit hourly Healthy (0 or 1) and immediate Failed (1) metrics in AbsoluteJS/Recovery with Job (backup or restore) and Bucket dimensions. Aggregate the worst status across every enrolled resource in the bucket. A daily backup and weekly drill are required. Alarm on missing reports. A scheduler and provisioned hosts are required.

Only offer operator selection of retained, verified versions. A drill destroys its sandbox. For disaster recovery, require a separate reviewed restore into a fresh destination, reconcile later writes, test the restored application and obtain explicit approval before changing traffic. There is no in-place restore or continuous point-in-time recovery API.

Run bun run check:package and PYTHONPATH=linux python tests/test_drill.py with local postgres:18 and mysql:8 images. Set EVIDENCE to a temporary file for both the Python run and bun test tests to test cross-runtime receipt verification. The fixture uses simulated S3 and disposable databases.

## Streaming managed files in 0.2

Run the Linux library functions in `linux/archive_set.py` under separate backup and restore principals. Coordinate the database snapshot and Blob pin under an application write fence or an independently consistent snapshot. Pass the exact pin inventory and a bounded byte iterator over pinned versions to `capture_set`. Persist its signed receipt and the pin together. Protect the database, index and every segment for the same retention window. The database archive retains the 1 GiB limit. Files support up to 64 GiB each, 10,000 files, 16,384 segments of at most 8 MiB and an 8 MiB index per set.

Use `drill_set` on an isolated worker. It restores the database, verifies each signed encrypted segment by exact object version and checks complete file hashes. The default drill reads back disposable memory. For a staged restore pass a callback accepting version, offset and bytes and returning the SHA-256 of independently read-back staged bytes. Keep partial output isolated and discard it on failure. Never promote automatically.

For Blob release use `verifyBlobRelease({plan,writerPublicKey,drillPublicKey},backup,drill,pinDigest)` with independent pinned keys and the catalog digest. Keep pins on any uncertainty. Only audited abandonment after proving workers stopped provides an alternate release path. The existing single-archive command cannot verify a set.

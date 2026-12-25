# @absolutejs/recovery

Use a separate recovery account and isolated Linux workers to protect managed resources. The package supplies encrypted capture, exact version restore drills, signed receipts and a Bun verifier. The platform supplies verified enrollment, storage credentials, a durable scheduler, an authoritative receipt ledger and operator controls. No job activates restored data.

## Plan identity

Assign one immutable plan per database and its registered files. Tenant, project, environment, target, revision, engine and vault are opaque ASCII IDs. Use a distinct revision per database, covering source identity, approved file registry, trust roots and retention policy. Rotate it whenever the binding changes. Vault is AWS account ID followed by a slash and the exact bucket. Never accept plan fields, source connections, credential paths, Docker images, file loaders or signing keys from a workload.

## Managed recovery in 0.3

Install Queue 0.16.2 for the schedules entry point. Configure a live Agency client and durable Queue schedule store. Keep all credentials and authority callbacks server-side. Never accept a plan, approval, scratch location, signing key or storage client from the workload.

```ts
import { managedRecovery, managedProject } from "@absolutejs/recovery"
import { recoverySchedule } from "@absolutejs/recovery/schedules"
const authority = managedRecovery({
  plan, writerPublicKey, drillPublicKey,
  read: (scope, signal) => controlPlane.currentEvidence(scope, signal)
})
const recoveryAuthority = managedProject([authority])
for (const kind of ["daily", "weekly"] as const) {
  const { scheduler, definition } = recoverySchedule({
    plan, kind, agency, store, authorize, verifyReview,
    run: (work, dispatch) => workers.run(work, dispatch),
    lookup: work => workers.lookup(work)
  })
  await host.installOrResume(scheduler, definition)
}
```

The host installs each definition once through revision-checked Queue review, then runs Queue's supervisor. Stagger the weekly task after the daily drill. Bind worker messages to the authenticated occurrence, propagate abort and recheck dispatch.authorize before sensitive phases. Return only after completion. Map lookup to Controller.lookup(job). If a result is uncertain, review both the Queue and Agency records before resuming. This package does not run an unattended daemon on import.

### Control plane and migration

Install linux/ledger.py DDL in an independent PostgreSQL database. Restrict the tables to the controller, protect backups against rollback and forbid changes to history. Alternative Ledger implementations must atomically compare the expected revision, update the head and append the event with any staged part, accepted version or content removal. Keep operation fences permanently. Use a separate scoped database principal or service per trust boundary. Do not use restored workload state as control-plane evidence.

Use linux/managed.py Controller with independent Ed25519 public keys. Its authorize(scope,action,job) callback checks live host permission, including inspection where job is None. The verify callback independently verifies the inventory, active fence, historical proof, stopped worker, reviewed outcome, pin closure or offline exercise as requested. Require current operator permission and exact actor, reason and evidence references. Store no secrets in review fields.

1. Stop old workers. Verify all retained objects and receipts independently. Call enroll once with the complete list of migration.reference values and review evidence. Include a verified empty roster for a new plan. Quarantine discrepancies and keep activation blocked. Rotate the plan revision when identity, policy or keys change.
2. For every retained single archive and file set, use historical_drill with the original plan, vault and trusted keys. Run prepare_history with an authorized read-only source, then publish and drill with that historical verifier. The new encrypted set wraps original signed receipts and exact encrypted versions. Preserve original objects, decryption keys and verification keys. Keep current and historic keys isolated. Never skip a failed entry. Back up signed root receipts independently of the ledger.
3. Establish a new daily baseline, weekly exercise and operator-attested offline exercise before enabling protection. Contract 1 evidence cannot establish managed readiness.

### Daily execution

- Run prepare with the exact Queue job and due time, a context manager holding a verified write fence, Blob pin and read callbacks, database source, two distinct age recipients, signing key and workspace. Use ledger.postgres_fence on the same control database and resource for every participant. Hold writer=True across every coordinated database and Blob change. The exclusive lock covers the snapshot and pin. It cannot constrain writers that bypass the protocol. Use a stronger host freeze where needed.
- The workspace tuple contains an absolute private encrypted scratch directory, a positive database or individual file byte limit up to 64 GiB, and a trusted attestation callback. Verify encryption, available space and a hard filesystem quota externally. Budget for temporary copies, MySQL re-export and SQLite journaling. Clean abandoned workspaces after proving worker exit. Configure explicit restore capacity in bytes for disposable database guests. PostgreSQL and MySQL guests use bounded tmpfs and need enough memory for expanded tables and indexes. Use the PostgreSQL connection dictionary, MySQL database and defaults-file pair, or SQLite path described below. Keep SQLite rows individually bounded.
- Persist 8 MiB encrypted segments in durable staging. Bound each set to 16,384 data segments and 8 MiB per index. Provision control-plane capacity for encrypted payloads, WAL, audit history and concurrent tenants. Staging contents are cleared after publication or reviewed abandonment. The reference rewrites a per-scope JSON head, so benchmark large inventories and use normalized storage where necessary.
- Run publish with a write-only S3 client and a separate reconciliation service. Use separate roles and process boundaries. Expose scoped lookup calls over authenticated RPC, never give the writer reconciliation credentials. Scope the reconciler session to the exact keys. Use single-attempt SDK settings, bounded deadlines and thread-safe clients. Check immutable versions, checksums and governance retention. Interrupted sends retain exact bytes. Only a reviewed resume with verified worker exit can continue. An authoritative empty version listing permits a conditional create. A matching existing version is reused. Conflicts, delete markers and incomplete reads block progress.
- On the restore host run drill using the independent signing key and automated age identity. Run close with the reconciliation service and a host callback that independently verifies the backup and drill via verifyBlobRelease, performs audited Blob release and verifies closure by lookup. If closure committed before a crash, confirm that exact closure instead of repeating it. Require reviewed abandonment and proof of released or absent pins for interrupted preparation. Never activate a restored resource automatically.
- Run drill with weekly=True under a separate weekly occurrence. Use check_archive on a separately retained receipt for emergency practice, including the offline age identity on an isolated operator machine. Attest that exercise through attest with independent evidence every 90 days or sooner. Never put the offline identity in automated jobs.

### Monitoring and deployment

Read Controller.evidence using the independent retention service and pass its result to managedRecovery. For large rosters perform checks continuously and serve only a complete report from the current ledger revision, invalidating it immediately on change or failure. The authority allows five seconds for reads. The retention scan must finish within one minute. Incomplete or overdue evidence fails closed. Use managedProject with the complete independently selected roster, Deploy 0.40 and Doctor 0.111. Enrolled migrations require the latest daily restore within 26 hours of capture, a successful weekly exercise within eight days, current version protection and a current offline review.

Run heartbeat with authoritative expected scopes and a complete map of individual signed-evidence inspection reports for each bucket and role at least hourly. A missing member or unhealthy report fails the aggregate. The offline key warning starts seven days before expiry. Confirm the SNS subscription and test missed runs and alert routing before relying on it. The template adds a distinct ReconcilerRole. The normal lifecycle policy retains locked originals.

## Legacy evidence and migration inputs

The following formats and APIs remain available for historical verification and offline migration. Their limits apply to legacy archives.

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

## Private recovery workers in 0.4

The fleet kit runs one backup, one restore and one reconciliation worker in a dedicated single-zone VPC. Keep Queue and Agency in control. No worker accepts inbound connections. The operator must supply the reviewed AMIs, service endpoints, IAM provisioning access and platform hooks below. Installing the package creates no AWS resources.

### Provisioning and rollout

1. Bake the packaged linux directory into /opt/absolute-recovery/linux with a root-owned venv at /opt/absolute-recovery/venv using the hash-locked requirements.txt. Preinstall age, engine tools, cloud-init, the unprivileged recovery user and the packaged service and timer in /etc/systemd/system. Leave the timer disabled until cloud-init writes the role configuration. Preload reviewed database images on the isolated restore host, with a dedicated rootless container runtime and no privileged host Docker socket. Use bounded encrypted scratch under /var/lib/absolute-recovery. Keep PostgreSQL control state outside the workers. An instance replacement destroys its local scratch.
2. On a separate trusted operator machine, verify the emergency public age recipient independently. Generate a fresh secret prefix per provisioning run. Disable debug logging, core dumps and shell tracing. The command generates four independent transport keys, separate backup and restore signing keys and an automated restore identity. It writes private material directly to Secrets Manager. The output contains public pins only. On interruption inventory the prefix and resolve any partial results before another run. Keep historical public keys and controlled restore access for retained sets. Drain and review any signing key transition before changing the active fleet.

    python linux/keys.py --account "$ACCOUNT" --region "$REGION" --prefix "$PREFIX" --recipient "$OFFLINE_PUBLIC" --approval "CREATE/$ACCOUNT/$REGION/$PREFIX" --output pins.json

3. Merge the pins with the public config fields shown in linux/fleet.example.json. Replace all examples. Verify each AMI owner, build provenance, root name and capacity, regional S3 prefix list, zone, operator address and both service identities. The control service private DNS name must equal host. Require verified private DNS and TLS for source access too. Allow only the backup worker to access the source endpoint. Approve endpoint connections on the service side. Use a fresh stack or review an update preserving the vault. Keep original backups and finish the existing reviewed inventory migration. Old external workers and roles must be drained and retired independently.

    python linux/operator_fleet.py public.json create
    python linux/operator_fleet.py public.json review --change "$ARN"
    python linux/operator_fleet.py public.json apply --change "$ARN" --approval "$REVIEWED_DIGEST"
    python linux/operator_fleet.py public.json challenge
    python linux/operator_fleet.py public.json inspect --challenge "$RECEIVED_NONCE"
    python linux/operator_fleet.py public.json activate --challenge "$RECEIVED_NONCE"

Use update instead of create for a new fleet on the same stack. Wait for the change set, inspect its full changes and template, then record independent exact approval. Apply requires a durable hold and stopped workers. Leave the hold in force on failure. Wait for stack completion and confirmed email subscription before challenge. A separate operator must confirm the exact 48-character suffix from the alarm email through the audited host channel within 30 minutes. After activation archive evidence and remove the one-off test alarm only. Run Doctor with --recovery --evidence on the fresh inspect output. This report covers rollout only. Continue checking recovery-readiness separately for migration admission.

### Host integration

Provide a trusted recovery_operator module. Its verify(kind, fleet, detail) checks image provenance, privateService owner and DNS, drained claims, executed stack identity, worker identity including live instance role, endpoints, secret version and running timer, and canary evidence from a full isolated restore on the replacements. hold(record) checks an independent approval and atomically closes admission for both fleets. record(fleet, challengeHash, issuedMs) starts the challenge. confirmed(fleet, challengeHash) returns the independent confirmation time in milliseconds. activate(report) must atomically consume the current approval and challenge, recheck the hold and grant jobs only to these exact workers. Reject stale or missing evidence. Never activate a restored database.

Install broker.DDL in the control database alongside ledger.DDL. Construct broker.Dispatch with verified role public keys and a separately pinned control signer. Expose only POST /recovery/v1/{role} over private TLS with a 16 KiB input cap, passing bytes to handle(role, raw). Return its signed bytes as HTTP 200 and sanitize failures. Map remoteRecoverySchedule from @absolutejs/recovery/schedules to offer and lookup over a trusted host channel. Propagate cancellation and enforce deadlines. The permit callback must check the current fleet, exact scope, schedule and live Agency grant for every offer, claim, renewal and completion. Permit only approved polls and separately authorized lookups and reviews. confirm("complete", task) must verify the exact committed Controller state and return its evidence digest. A lost poll or expired claim stays held. Require stopped-worker proof, review and authoritative confirmation or abandonment through Dispatch.review and the Controller recovery procedure. Never reissue an uncertain phase.

On each AMI provide recovery_host.attest(config) and bind(task, guard). Attest the instance and approved fleet independently. Resolve the exact plan, transactional ledger, verify and authorize callbacks and role-specific capabilities as used in linux/worker.py perform. Use a scoped authenticated control proxy for ledger calls, pin release and version inspection. The writer needs a reconciliation proxy and a verified source fence covering snapshot and pin. Keep all read credentials off the writer. Check guard during long operations and before side effects. Fail closed on renewal loss. Send complete per-bucket managed.heartbeat reports at least hourly from trusted monitoring with fresh independent evidence. Test both the failure and missed-run alarms. Run the daily and weekly schedules separately and maintain offline key attestations.

For offline verification use tests/fleet_fixture.py to render the generated stack for cfn-lint, tests/fleet_drill.py for simulated AWS activation and tests/worker_drill.py with DATABASE_URL pointing only at a disposable PostgreSQL database. Set PYTHONPATH=linux. The fixtures never contact AWS.

## Reviewed return to service in 0.5

Use this opt-in flow for native managed archive sets. Historical wrappers remain drill-only until independently restored and recaptured under a verified native plan. A successful drill never activates a target. The controller has no default write-release or traffic policy. Platform integrations must implement the checks below and exercise them on disposable resources before live use.

### Replacement infrastructure

1. Use a separate operator identity and isolated staging environment. Keep the original database, files and application intact. Provide a trusted recovery_operator.claim_provision(config_bytes, approval_digest) which verifies the account, subnet group, restricted security group, KMS key, reviewed costs and permissions, and durably consumes the operation once before submission. Reserve a fresh instance name forever. Never grant the staging role access to the original database.
2. Use the public JSON shape in tests/aws_drill.py in the repository. Specify account, region, 64-hex scope and operation, engine (postgres or mysql), exact engine version (PostgreSQL 18 or MySQL 8), instance, database, size in GiB, class, group, subnets, vpc, kms and expires in Unix milliseconds within 15 minutes. Confirm actual regional availability. Run python linux/cloud.py config.json for the plan without AWS calls. Only after review run python linux/cloud.py config.json --create "$DIGEST" on the operator host. RDS manages the admin password. Keep the resource ID independently. On timeout, inspect the claimed instance and audit history without submitting again. No automatic cleanup or live modification is performed.
3. Wait for availability. Provide a fresh private encrypted directory under a private 0700 parent and a dedicated restoration credential. Construct replacement.Replacement(root, guard, rds) with rds equal to (client, config, resource_id, user, password, trusted_CA_path), or omit rds for SQLite. Use boto3 clients configured with keys.ONE, verified TLS and separate least-privilege roles. Bind the exact endpoint and database resource to the approved target. Ensure restore SQL is independently reviewed and sandboxed. Restrict database permissions, outbound network access and client tooling. PostgreSQL owners and privileges must be independently provisioned and checked before service. Reject extra objects, schema drift and unreviewed extensions. Keep all staged files protected, mounted read-only for the application until release. Their filenames are SHA-256 digests of canonical [key,version,revision] tuples. Retain the protected mapping with the host.
4. Dedicate a simple Route 53 CNAME and an existing TXT record at _recovery.<name> containing a quoted positive decimal revision, both with the configured TTL (1–300 seconds). Use absolute lowercase names ending in a dot. Require exclusive record ownership, protect the revision from reset, and verify the hosted zone and account independently. cloud.Routes(client, zone_id, name, ttl) changes both records in one exact delete/create batch. Keep old writers fenced even after DNS convergence.

### Controller contract

Use cutover.Cutover(controller, host, routes) with the independent production PostgreSQL ledger. Persist its route head and history outside both environments. All operations take the expected ledger revision. Store the independent evidence for each review under its digest. Exclude untrusted callers from the controller and low-level adapters. All timestamps use Unix milliseconds.

- Stage with stage(expected, plan, backup, destination, client=..., identity=..., workspace=..., capacity=..., image=...). The plan binds operation, target, originalTarget, artifact and originalArtifact as 64-hex identifiers, original and replacement CNAME destinations, DNS revision and verified incident time. host.verify(kind,state,detail) checks current scope and authority at every stage. Enforce fresh exclusive targets in isolated, host.bind_target and the destination guard, then verify independently in readback. A failed or interrupted stage stays held. Never reuse its target.
- Freeze both environments, including background jobs and outbound adapters. Provide independent complete inventories even when the original is unavailable. compare(revision, report) requires original and replacement maps of rows, schema and files with opaque 64-hex IDs and exact digests, a pending operation map, complete=true, evidence and fence digests, and reviews for exactly the differences. Index reviews by fingerprint([category,key,oldDigestOrNull,newDigestOrNull]) or fingerprint(["pending",key,digest]). Each contains action (accept-gap or quarantine), actor digest and evidence digest. Independently verify completeness and each disposition in complete-inventory. Pin the full report under its comparison digest. Enforce frozen, current-comparison, approved-release and quarantine against authoritative state. Never replay external effects. Block unknown history.
- Generate challenge(revision, action, expires) for switch. Two independent verified operators must approve this exact challenge within ten minutes. host.approver(challenge, approval) returns the stable 64-hex human identity after verification. Enforce separation and current permissions at dispatch, including revocation checks. execute(revision, action, expires, approvals) claims the action before the network request. verify(revision) requires INSYNC, exact record readback, old-fenced, independent traffic and application probes and quarantine. A failed probe leaves both sides held.
- Obtain two new approvals for release and execute separately. host.release(state, detail) must atomically verify the same fence, target, permissions and expiry and enable one writer only. Check single-writer independently. Use report(revision) with Doctor --recovery --evidence. Recovery time runs from the verified incident to confirmed write service. Backup age at incident measures the snapshot interval, not actual lost rows.
- After a lost response never repeat the call. Require stopped-worker proof and independent-outcome verification. Use challenge(rev, action, expires, evidence, change) and resolve(rev, action, evidence, expires, approvals, change) for an independently located routed change ID, verified no-effect, active, still-held or staging abandon decision. Require proof that no change is pending before declaring no-effect. On uncertainty keep the hold. For rollback freeze both environments again, compare with rollback=True and a fresh fence, independently reconcile all post-switch writes, recheck the original release and repeat both approvals. No automatic data overwrite.

The host must implement the authority and fence transactionally and reject unknown checks. Treat reports as sensitive and obtain them via a trusted channel. All AWS tests use offline fixtures. The kit does not establish a live recovery time objective.

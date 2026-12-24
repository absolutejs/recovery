import { createHash, createPublicKey, verify } from "node:crypto";

export type Plan = {
  tenant: string;
  project: string;
  environment: string;
  target: string;
  revision: string;
  engine: "postgres" | "mysql" | "sqlite";
  vault: string;
};
export type Receipt = { body: string; signature: string };
export type Evidence = {
  latest: Receipt;
  tested: Receipt;
  drill: Receipt;
  // From the authoritative scheduler. A failed or unresolved job must not be hidden by an older success.
  backupState: "verified" | "failed" | "unknown";
  drillState: "verified" | "failed" | "unknown";
};
const hour = 3600000;
const sha = (s: string) => createHash("sha256").update(s).digest("hex");
function check(ok: unknown): asserts ok {
  if (!ok) throw Error("Invalid recovery evidence");
}
export function binding(plan: Plan) {
  const values = [
    plan.tenant,
    plan.project,
    plan.environment,
    plan.target,
    plan.revision,
    plan.engine,
    plan.vault,
  ];
  check(
    values.every(
      (v) => typeof v === "string" && /^[a-zA-Z0-9._:/-]{1,180}$/.test(v),
    ) && ["postgres", "mysql", "sqlite"].includes(plan.engine),
  );
  return sha(JSON.stringify(values));
}
type Key = ReturnType<typeof createPublicKey>;
function open(r: Receipt, key: Key, scope: string, kind: string, now: number) {
  const { body, signature } = r;
  check(
    typeof body === "string" &&
      body.length <= 4096 &&
      typeof signature === "string" &&
      signature.length === 88 &&
      verify(null, Buffer.from(body), key, Buffer.from(signature, "base64")),
  );
  const value = JSON.parse(body);
  check(
    value.contract === 1 &&
      value.scope === scope &&
      value.kind === kind &&
      Number.isSafeInteger(value.at) &&
      value.at > 0 &&
      value.at <= now &&
      /^[0-9a-f]{64}$/.test(value.hash) &&
      typeof value.hash === "string",
  );
  if ("archiveSet" in value || "pin" in value)
    check(
      typeof value.archiveSet === "string" &&
        /^[a-f0-9]{48}$/.test(value.archiveSet) &&
        typeof value.pin === "string" &&
        /^[a-f0-9]{64}$/.test(value.pin),
    );
  return value;
}
export type Authority = {
  plan: Plan;
  writerPublicKey: string;
  drillPublicKey: string;
  read: (scope: string, signal: AbortSignal) => Promise<Evidence>;
};
/** Pin both trust roots and scope at enrollment. Read current job state for every gate. */
export function createRecoveryAuthority(config: Authority) {
  const plan = { ...config.plan },
    scope = binding(plan),
    read = config.read;
  const writer = createPublicKey(config.writerPublicKey),
    driller = createPublicKey(config.drillPublicKey);
  check(
    writer.asymmetricKeyType === "ed25519" &&
      driller.asymmetricKeyType === "ed25519" &&
      !writer.equals(driller),
  );
  async function inspect(target: string) {
    const signal = AbortSignal.timeout(5000);
    const base = {
      kind: "recovery-readiness",
      contract: 1,
      package: "@absolutejs/recovery",
      scope,
    } as const;
    try {
      check(target === plan.target);
      const evidence = structuredClone(
        await Promise.race([
          read(scope, signal),
          new Promise<never>((_, fail) =>
            signal.addEventListener("abort", () => fail(Error()), {
              once: true,
            }),
          ),
        ]),
      );
      const now = Date.now();
      check(
        !signal.aborted &&
          evidence.backupState === "verified" &&
          evidence.drillState === "verified",
      );
      function backup(r: Receipt) {
        const b = open(r, writer, scope, "backup", now);
        check(
          typeof b.key === "string" &&
            new RegExp("^backups/" + scope + "/[a-f0-9]{48}\\.age$").test(
              b.key,
            ) &&
            typeof b.version === "string" &&
            b.version.trim() &&
            b.version !== "null" &&
            Number.isSafeInteger(b.bytes) &&
            b.bytes > 0 &&
            Number.isSafeInteger(b.files) &&
            b.files >= 0,
        );
        return b;
      }
      const latest = backup(evidence.latest),
        tested = backup(evidence.tested),
        drill = open(evidence.drill, driller, scope, "drill", now);
      check(
        drill.pin === tested.pin &&
          drill.archiveSet === tested.archiveSet &&
          drill.hash === sha(evidence.tested.body) &&
          tested.at <= latest.at &&
          tested.at <= drill.at &&
          drill.at - tested.at < 26 * hour,
      );
      const expiresAt = Math.min(latest.at + 26 * hour, drill.at + 192 * hour);
      return {
        ...base,
        observedAt: now,
        backupAt: latest.at,
        drillAt: drill.at,
        expiresAt,
        healthy: now < expiresAt,
        bytes: latest.bytes,
        files: latest.files,
      };
    } catch {
      return { ...base, observedAt: Date.now(), healthy: false, expiresAt: 0 };
    }
  }
  return { scope, inspect };
}
// Require the full, host-approved resource roster. Missing evidence never reduces the roster.
export function projectRecovery(
  authorities: ReadonlyArray<ReturnType<typeof createRecoveryAuthority>>,
) {
  check(authorities.length > 0 && authorities.length <= 128);
  const plans = authorities.map(({ scope, inspect }) => ({ scope, inspect }));
  const ids = plans.map((a) => a.scope).sort();
  check(new Set(ids).size === plans.length);
  const scope = sha(JSON.stringify(ids));
  return {
    scope,
    async inspect(target: string) {
      const reports = await Promise.all(plans.map((a) => a.inspect(target)));
      const observedAt = Date.now();
      const base = {
        package: "@absolutejs/recovery",
        contract: 1,
        kind: "recovery-readiness",
        scope,
        observedAt,
      };
      if (
        reports.some(
          (r, i) =>
            r.scope !== plans[i]?.scope ||
            !r.healthy ||
            !("backupAt" in r) ||
            r.expiresAt <= observedAt,
        )
      )
        return { ...base, healthy: false, expiresAt: 0 };
      return {
        ...base,
        healthy: true,
        backupAt: Math.min(
          ...reports.map((r) => ("backupAt" in r ? r.backupAt : 0)),
        ),
        drillAt: Math.min(
          ...reports.map((r) => ("drillAt" in r ? r.drillAt : 0)),
        ),
        expiresAt: Math.min(...reports.map((r) => r.expiresAt)),
      };
    },
  };
}

/** Verify a completed independent restore of this exact file set. */
export function verifyBlobRelease(
  config: Omit<Authority, "read">,
  backup: Receipt,
  drill: Receipt,
  pinDigest: string,
) {
  try {
    const scope = binding(config.plan),
      writer = createPublicKey(config.writerPublicKey),
      reader = createPublicKey(config.drillPublicKey);
    check(
      writer.asymmetricKeyType === "ed25519" &&
        reader.asymmetricKeyType === "ed25519" &&
        !writer.equals(reader),
    );
    const now = Date.now(),
      b = open(backup, writer, scope, "backup", now),
      d = open(drill, reader, scope, "drill", now);
    return (
      typeof pinDigest === "string" &&
      b.pin === pinDigest &&
      d.pin === pinDigest &&
      d.archiveSet === b.archiveSet &&
      d.hash === sha(backup.body) &&
      d.at >= b.at
    );
  } catch {
    return false;
  }
}

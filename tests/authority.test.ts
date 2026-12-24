import { test, expect } from "bun:test";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { binding, createRecoveryAuthority, type Plan } from "../src/index";
const plan: Plan = {
  tenant: "t",
  project: "p",
  environment: "prod",
  target: "host",
  engine: "sqlite",
  vault: "123456789012/fixture",
  revision: "1",
};
const scope = binding(plan);
function keys() {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return {
    pem: publicKey.export({ format: "pem", type: "spki" }).toString(),
    receipt: (kind: string, at: number, hash: string) => {
      const body = JSON.stringify({
        contract: 1,
        kind,
        at,
        scope,
        hash,
        bytes: 42,
        version: "v",
        files: 0,
        key: "backups/" + scope + "/" + "a".repeat(48) + ".age",
      });
      return {
        body,
        signature: sign(null, Buffer.from(body), privateKey).toString("base64"),
      };
    },
  };
}
const writer = keys(),
  reader = keys();
function fixture(age = 1000) {
  const now = Date.now(),
    tested = writer.receipt("backup", now - age, "a".repeat(64));
  const latest = writer.receipt("backup", now, "b".repeat(64));
  const drill = reader.receipt(
    "drill",
    now - age,
    createHash("sha256").update(tested.body).digest("hex"),
  );
  return {
    latest,
    tested,
    drill,
    backupState: "verified" as const,
    drillState: "verified" as const,
  };
}
const config = {
  plan,
  writerPublicKey: writer.pem,
  drillPublicKey: reader.pem,
  read: async () => fixture(),
};
test("separate restore proof can cover a prior daily backup", async () => {
  const a = createRecoveryAuthority(config);
  expect((await a.inspect("host")).healthy).toBe(true);
  expect((await a.inspect("other")).healthy).toBe(false);
  expect(() =>
    createRecoveryAuthority({ ...config, drillPublicKey: writer.pem }),
  ).toThrow();
});
test("reject stale, changed, wrong scope, mismatched and failed evidence", async () => {
  const f = fixture();
  for (const read of [
    async () => fixture(9 * 86400000),
    async () => ({ ...f, drillState: "failed" as const }),
    async () => ({ ...f, tested: f.latest }),
    async () => ({ ...f, latest: { ...f.latest, body: f.latest.body + " " } }),
    async () => {
      throw Error("sensitive");
    },
  ])
    expect(
      (await createRecoveryAuthority({ ...config, read }).inspect("host"))
        .healthy,
    ).toBe(false);
  expect(
    (
      await createRecoveryAuthority({
        ...config,
        plan: { ...plan, tenant: "other" },
      }).inspect("host")
    ).healthy,
  ).toBe(false);
});
if (process.env.EVIDENCE)
  test("verify actual Linux receipts", async () => {
    const f = await Bun.file(process.env.EVIDENCE!).json();
    const a = createRecoveryAuthority({
      ...f,
      read: async () => ({
        latest: f.backup,
        tested: f.backup,
        drill: f.drill,
        backupState: "verified",
        drillState: "verified",
      }),
    });
    expect((await a.inspect("host")).healthy).toBe(true);
  });

import { projectRecovery } from "../src/index";
test("full roster fails closed when a resource cannot be verified", async () => {
  const first = createRecoveryAuthority(config);
  const other = createRecoveryAuthority({
    ...config,
    plan: { ...plan, revision: "2" },
  });
  expect((await projectRecovery([first]).inspect("host")).healthy).toBe(true);
  expect((await projectRecovery([first, other]).inspect("host")).healthy).toBe(
    false,
  );
  expect(() => projectRecovery([first, first])).toThrow();
  expect(() => projectRecovery([])).toThrow();
});

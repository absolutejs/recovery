import { test, expect } from "bun:test";
import { managedRecovery, managedProject, type Plan } from "../src/index";
import { recoverySchedule, remoteRecoverySchedule } from "../src/schedules";
import {
  createAgency,
  allowAllPolicy,
  createMemoryAgencyStore,
  createMemoryAgencyResults,
} from "@absolutejs/agency";
import { createSyntheticScheduleStore } from "@absolutejs/queue";
const plan: Plan = {
  tenant: "t",
  project: "p",
  environment: "prod",
  revision: "1",
  target: "host",
  engine: "sqlite",
  vault: "123456789012/fixture",
};
test.skipIf(!process.env.CONTROL_EVIDENCE)(
  "daily, exercise, retention, and offline review are mandatory",
  async () => {
    const config = await Bun.file(process.env.CONTROL_EVIDENCE!).json();
    const { data } = config;
    const authority = (overrides = {}) =>
      managedRecovery({
        ...config,
        read: async () => ({ ...data, ...overrides }),
      });
    expect((await managedProject([authority()]).inspect("host")).healthy).toBe(
      true,
    );
    for (const change of [
      { drill: data.exercise },
      { retentionAt: 1 },
      { offlineDue: Date.now() - 1 },
      { offlineAt: Date.now() + 999999 },
      { backup: data.drill },
      { exercise: data.drill },
      { revision: 0 },
    ]) {
      expect((await authority(change).inspect("host")).healthy).toBe(false);
    }
  },
);
test("Queue admission and Agency complete only with the matching durable receipt", async () => {
  let now = 100;
  const client = createAgency({
    tenantId: "t",
    authorize: () => true,
    policyRevision: () => "1",
    policy: allowAllPolicy(),
    store: createMemoryAgencyStore(),
    results: createMemoryAgencyResults(),
    now: () => now,
  });
  const fixture = createSyntheticScheduleStore({ synthetic: true });
  const jobs = new Set<string>();
  const options = {
    kind: "daily" as const,
    plan,
    now: () => now,
    store: fixture,
    agency: {
      client,
      tenant: "t",
      durable: true as const,
      actor: { userId: "u", agentId: "a", scopes: ["execute"] },
      executor: "worker",
      effects: ["write"],
    },
    authorize: async () => true,
    verifyReview: async () => true,
    run: async ({ job }: { job: string }) => {
      jobs.add(job);
    },
    lookup: async ({ job }: { job: string }) =>
      jobs.has(job) ? ("complete" as const) : ("unknown" as const),
  };
  expect(() => recoverySchedule(options)).toThrow();
  const { scheduler, definition } = recoverySchedule({
    ...options,
    store: { ...fixture, durable: true },
  });
  await scheduler.review({
    action: "configure",
    expected: 0,
    actor: "admin",
    evidence: "fixture",
    definition,
  });
  now += definition.every;
  expect(await scheduler.tick()).toBe("completed");
  await scheduler.tick();
  expect(jobs.size).toBe(1);
  expect([...jobs][0]).toMatch(/^[a-f0-9]{64}$/);

  const events: string[] = [];
  const { scheduler: remote, definition: remoteDef } = remoteRecoverySchedule({
    ...options,
    plan: { ...plan, revision: "2" },
    fleet: "a".repeat(64),
    store: {
      ...createSyntheticScheduleStore({ synthetic: true }),
      durable: true,
    },
    bridge: {
      offer: async (t) => {
        events.push(t.phase);
      },
      lookup: async () => "complete" as const,
    },
  });
  expect(remoteDef.configuration).not.toBe(definition.configuration);
  await remote.review({
    action: "configure",
    expected: 0,
    actor: "admin",
    evidence: "fixture",
    definition: remoteDef,
  });
  now += remoteDef.every;
  expect(await remote.tick()).toBe("completed");
  expect(events).toEqual(["capture", "verify", "close"]);
});

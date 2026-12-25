import {
  createManagedScheduler,
  type ManagedSchedulerOptions,
  type ScheduleOccurrence,
  type ScheduledDispatch,
} from "@absolutejs/queue";
import { createHash } from "node:crypto";
import { binding, type Plan } from "./index";
type Work = {
  kind: "daily" | "weekly";
  scope: string;
  job: string;
  due: number;
};
type Options = Omit<
  ManagedSchedulerOptions,
  | "tenant"
  | "configuration"
  | "task"
  | "synthetic"
  | "enqueue"
  | "agency"
  | "id"
> & {
  agency: NonNullable<ManagedSchedulerOptions["agency"]>;
  plan: Plan;
  kind: Work["kind"];
  run: (work: Work, dispatch: ScheduledDispatch) => Promise<void>;
  lookup: (work: Work) => Promise<"complete" | "unknown">;
};
export function recoverySchedule(options: Options) {
  const {
    plan,
    kind,
    run,
    lookup,
    agency,
    store,
    authorize,
    verifyReview,
    now,
  } = options;
  if (!agency || store.durable !== true || !["daily", "weekly"].includes(kind))
    throw Error("Durable Queue and Agency required");
  const scope = binding(plan),
    id = "recovery-" + scope + "-" + kind,
    tenant = plan.tenant;
  function work(o: Omit<ScheduleOccurrence, "input">): Work {
    if (o.tenant !== tenant || o.id !== id || o.configuration !== scope)
      throw Error("Recovery schedule mismatch");
    const job = createHash("sha256")
      .update(
        JSON.stringify([
          tenant,
          id,
          scope,
          o.generation,
          o.key,
          o.due,
          o.expires,
        ]),
      )
      .digest("hex");
    return { kind, job, scope, due: o.due };
  }
  function exact(o: ScheduleOccurrence) {
    const req = work(o);
    if (req.job !== o.input) throw Error("Recovery request mismatch");
    return req;
  }
  const scheduler = createManagedScheduler({
    tenant,
    id,
    configuration: scope,
    agency,
    store,
    authorize,
    verifyReview,
    now,
    task: {
      prepare: async (o) => work(o).job,
      execute: async (o) => {
        await o.authorize();
        o.signal.throwIfAborted();
        await run(exact(o), o);
      },
      lookup: async (o) =>
        (await lookup(exact(o))) === "complete" ? "complete" : "unknown",
    },
  });
  return {
    scheduler,
    definition: {
      configuration: scope,
      enabled: true,
      every: (kind === "daily" ? 1 : 7) * 86400000,
      ttlMs: 86400000,
      catchUp: "latest" as const,
    },
  };
}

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
  expires: number;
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
  return schedule(options);
}
function schedule(options: Options, fleet?: string) {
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
    configuration = fleet
      ? createHash("sha256")
          .update(JSON.stringify([scope, fleet]))
          .digest("hex")
      : scope,
    id = "recovery-" + scope + "-" + kind,
    tenant = plan.tenant;
  function work(o: Omit<ScheduleOccurrence, "input">): Work {
    if (o.tenant !== tenant || o.id !== id || o.configuration !== configuration)
      throw Error("Recovery schedule mismatch");
    const job = createHash("sha256")
      .update(
        JSON.stringify([
          tenant,
          id,
          scope,
          ...(fleet ? [fleet] : []),
          o.generation,
          o.key,
          o.due,
          o.expires,
        ]),
      )
      .digest("hex");
    return { kind, job, scope, due: o.due, expires: o.expires };
  }
  function exact(o: ScheduleOccurrence) {
    const req = work(o);
    if (req.job !== o.input) throw Error("Recovery request mismatch");
    return req;
  }
  const scheduler = createManagedScheduler({
    tenant,
    id,
    configuration,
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
      configuration,
      enabled: true,
      every: (kind === "daily" ? 1 : 7) * 86400000,
      ttlMs: 86400000,
      catchUp: "latest" as const,
    },
  };
}
export type RecoveryDispatch = {
  fleet: string;
  scope: string;
  job: string;
  due: number;
  deadline: number;
  phase: "capture" | "verify" | "close" | "exercise";
};
export type WorkerBridge = {
  offer: (task: RecoveryDispatch, signal: AbortSignal) => Promise<void>;
  lookup: (
    task: RecoveryDispatch,
    signal: AbortSignal,
  ) => Promise<"complete" | "unknown" | "abandoned">;
};
/** Only the host broker can issue work. Queue and Agency retain schedule ownership. */
export function remoteRecoverySchedule(
  options: Omit<Options, "run" | "lookup"> & {
    fleet: string;
    bridge: WorkerBridge;
  },
) {
  const { fleet, bridge } = options;
  if (!/^[a-f0-9]{64}$/.test(fleet))
    throw Error("Missing approved recovery fleet");
  const tasks = (w: Work): RecoveryDispatch[] => {
    const phases: RecoveryDispatch["phase"][] =
      w.kind === "daily" ? ["capture", "verify", "close"] : ["exercise"];
    return phases.map((phase) => ({
      fleet,
      scope: w.scope,
      job: w.job,
      phase,
      due: w.due,
      deadline: w.expires,
    }));
  };
  return schedule(
    {
      ...options,
      run: async (w, dispatch) => {
        for (const task of tasks(w)) {
          await dispatch.authorize();
          dispatch.signal.throwIfAborted();
          await bridge.offer(
            { ...task },
            AbortSignal.any([dispatch.signal, AbortSignal.timeout(10000)]),
          );
          for (;;) {
            await dispatch.authorize();
            dispatch.signal.throwIfAborted();
            const state = await bridge.lookup(
              { ...task },
              AbortSignal.any([dispatch.signal, AbortSignal.timeout(10000)]),
            );
            if (state === "complete") break;
            if (state !== "unknown" || Date.now() >= task.deadline)
              throw Error("Recovery task requires review");
            await new Promise<void>((resolve, reject) => {
              const done = () => {
                dispatch.signal.removeEventListener("abort", abort);
                resolve();
              };
              const timer = setTimeout(done, 3000);
              const abort = () => {
                clearTimeout(timer);
                reject(Error("Recovery authorization ended"));
              };
              dispatch.signal.addEventListener("abort", abort, { once: true });
              if (dispatch.signal.aborted) abort();
            });
          }
        }
      },
      lookup: async (w) => {
        for (const t of tasks(w))
          if (
            (await bridge.lookup(t, AbortSignal.timeout(5000))) !== "complete"
          )
            return "unknown";
        return "complete";
      },
    },
    fleet,
  );
}

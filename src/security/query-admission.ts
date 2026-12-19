export interface WorkLimits {
  max_active: number;
  per_principal: number;
  deadline_ms: number;
}

function denied(text: string) {
  return { isError: true as const, content: [{ type: "text" as const, text }] };
}

/** Never release a slot on cancellation while the underlying work is still running. */
export class QueryAdmission {
  private active = 0;
  private readonly counts = new Map<string, number>();

  constructor(private readonly limits: WorkLimits) {}

  async run<T>(principal: string, client: AbortSignal | undefined, task: (signal: AbortSignal) => Promise<T>) {
    const count = this.counts.get(principal) ?? 0;
    if (this.active >= this.limits.max_active || count >= this.limits.per_principal) {
      return denied("Overloaded: query capacity exhausted. Retry later.");
    }
    const timeout = AbortSignal.timeout(this.limits.deadline_ms);
    const signal = client ? AbortSignal.any([client, timeout]) : timeout;
    const cancelled = () => denied(timeout.aborted ? "QueryTimeout: request deadline exceeded." : "QueryCancelled");
    if (signal.aborted) return cancelled();
    this.active++;
    this.counts.set(principal, count + 1);
    let stop!: () => void;
    const interrupted = new Promise<ReturnType<typeof denied>>((resolve) => {
      stop = () => resolve(cancelled());
      signal.addEventListener("abort", stop, { once: true });
    });
    const work = (async () => {
      try {
        return await task(signal);
      } finally {
        signal.removeEventListener("abort", stop);
        this.active--;
        const remaining = this.counts.get(principal)! - 1;
        if (remaining) this.counts.set(principal, remaining);
        else this.counts.delete(principal);
      }
    })();
    return Promise.race([work, interrupted]);
  }
}

export function guardedDispatch(signal: AbortSignal, permit?: () => Promise<void>) {
  return async () => {
    signal.throwIfAborted();
    await permit?.();
    signal.throwIfAborted();
  };
}

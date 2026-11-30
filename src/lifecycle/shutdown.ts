/**
 * Graceful shutdown: stop taking new work, let in-flight tool calls finish,
 * then close the HTTP server, database engine and other resources.
 */

/** Counts in-flight tool calls and reports when they have all finished. */
export class InflightTracker {
  private active = 0;
  private drainingFlag = false;
  private idleWaiters: Array<() => void> = [];

  /** Marks one call as started; call the returned function when it ends. */
  enter(): () => void {
    this.active++;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.active--;
      if (this.active === 0) {
        const waiters = this.idleWaiters;
        this.idleWaiters = [];
        for (const resolve of waiters) resolve();
      }
    };
  }

  get inflight(): number {
    return this.active;
  }

  /** True once shutdown has started: new calls must be refused. */
  get draining(): boolean {
    return this.drainingFlag;
  }

  startDrain(): void {
    this.drainingFlag = true;
  }

  /** Resolves true when no calls are in flight, or false after the timeout. */
  waitForIdle(timeoutSeconds: number): Promise<boolean> {
    if (this.active === 0) return Promise.resolve(true);
    return new Promise<boolean>((resolve) => {
      const timer = setTimeout(() => {
        this.idleWaiters = this.idleWaiters.filter((w) => w !== onIdle);
        resolve(false);
      }, Math.max(0, timeoutSeconds) * 1000);
      timer.unref?.();
      const onIdle = () => {
        clearTimeout(timer);
        resolve(true);
      };
      this.idleWaiters.push(onIdle);
    });
  }
}

export interface ShutdownStep {
  name: string;
  run: () => Promise<unknown> | unknown;
}

export interface GracefulShutdownOptions {
  inflight: InflightTracker;
  /**
   * Seconds to keep serving after the signal (while /readyz reports 503) so a
   * load balancer can stop routing traffic here.
   */
  preStopDelaySeconds?: number;
  /** Seconds to wait for in-flight calls before closing anyway. */
  drainTimeoutSeconds?: number;
  /** Cleanup steps run in order after draining (errors are logged, not fatal). */
  steps: ShutdownStep[];
  signals?: NodeJS.Signals[];
  log?: (message: string) => void;
  exit?: (code: number) => void;
}

function envSeconds(name: string, fallback: number): number {
  const value = Number.parseFloat(process.env[name]?.trim() ?? "");
  return Number.isFinite(value) && value >= 0 ? value : fallback;
}

/**
 * Runs the shutdown sequence once. Exposed separately from signal handling so
 * it can be tested and reused.
 */
export async function runGracefulShutdown(
  options: Omit<GracefulShutdownOptions, "signals" | "exit">
): Promise<{ drained: boolean }> {
  const log = options.log ?? ((m: string) => process.stderr.write(`[mcp-secure-db] ${m}\n`));
  const preStop =
    options.preStopDelaySeconds ?? envSeconds("MCP_SECURE_DB_SHUTDOWN_DELAY_SECONDS", 0);
  const drainTimeout =
    options.drainTimeoutSeconds ?? envSeconds("MCP_SECURE_DB_DRAIN_TIMEOUT_SECONDS", 25);

  options.inflight.startDrain();
  log(`shutdown: draining (in-flight calls: ${options.inflight.inflight})`);
  if (preStop > 0) {
    await new Promise((r) => setTimeout(r, preStop * 1000));
  }
  const drained = await options.inflight.waitForIdle(drainTimeout);
  if (!drained) {
    log(`shutdown: drain timeout reached with ${options.inflight.inflight} call(s) still running`);
  }
  for (const step of options.steps) {
    try {
      await step.run();
    } catch (err: any) {
      log(`shutdown: step '${step.name}' failed: ${err?.message ?? err}`);
    }
  }
  log("shutdown: complete");
  return { drained };
}

/**
 * Installs signal handlers that run the graceful shutdown sequence. A second
 * signal while shutting down exits immediately with code 1.
 */
export function installGracefulShutdown(options: GracefulShutdownOptions): void {
  const exit = options.exit ?? ((code: number) => process.exit(code));
  let shuttingDown = false;
  const onSignal = (signal: NodeJS.Signals) => {
    if (shuttingDown) {
      (options.log ?? ((m: string) => process.stderr.write(`[mcp-secure-db] ${m}\n`)))(
        `shutdown: second ${signal} received, exiting now`
      );
      exit(1);
      return;
    }
    shuttingDown = true;
    void runGracefulShutdown(options).then(
      () => exit(0),
      () => exit(1)
    );
  };
  for (const signal of options.signals ?? (["SIGINT", "SIGTERM"] as NodeJS.Signals[])) {
    process.on(signal, onSignal);
  }
}

let processShutdownClaimed = false;

/**
 * Called by an entry point (the CLI) that installs its own shutdown handling,
 * so the library's default handler for `mcp-use start` stays out of the way.
 */
export function claimProcessShutdown(): void {
  processShutdownClaimed = true;
}

export function isProcessShutdownClaimed(): boolean {
  return processShutdownClaimed;
}

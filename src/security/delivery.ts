import { AsyncLocalStorage } from "node:async_hooks";
import { channel } from "node:diagnostics_channel";
import type { IncomingMessage, ServerResponse } from "node:http";

// A write accepted by the transport is irreversible, even if the socket
// closes before the client sees the complete message.
export class Delivery {
  private closed = false;
  private refunds: Array<() => Promise<void>> = [];
  private counters: Array<() => void> = [];

  async register(refund: () => Promise<void>, count: () => void) {
    if (this.closed) {
      await refund();
      throw new Error("Delivery aborted before transport write.");
    }
    this.refunds.push(refund);
    this.counters.push(count);
  }

  write() {
    if (this.closed) return;
    this.refunds.length = 0;
    for (const count of this.counters.splice(0)) count();
  }

  async close() {
    this.closed = true;
    this.counters.length = 0;
    const refunds = this.refunds.splice(0);
    await Promise.all(refunds.map(fn => fn()));
  }
}

export const delivery = new AsyncLocalStorage<Delivery>();

let installed = false;
export function observeHttpDelivery() {
  if (installed) return;
  installed = true;
  channel("http.server.request.start").subscribe(message => {
    const { request, response } = message as { request: IncomingMessage; response: ServerResponse };
    if (request.method !== "POST") return;
    const scope = new Delivery();
    delivery.enterWith(scope);
    const write = response.write;
    const end = response.end;
    const canDeliver = (chunk: unknown) =>
      (typeof chunk === "string" || chunk instanceof Uint8Array) && chunk.length > 0 &&
      !response.destroyed && !response.writableEnded && !response.socket?.destroyed && response.statusCode < 400;
    response.write = function (...args: Parameters<typeof write>) {
      const eligible = canDeliver(args[0]);
      const result = write.apply(response, args);
      if (eligible) scope.write();
      return result;
    } as typeof write;
    response.end = function (...args: Parameters<typeof end>) {
      const eligible = canDeliver(args[0]);
      const result = end.apply(response, args);
      if (eligible) scope.write();
      return result;
    } as typeof end;
    response.once("close", () => void scope.close().catch(() => {
      process.stderr.write("[mcp-secure-db] usage reconciliation pending after disconnect\n");
    }));
  });
}

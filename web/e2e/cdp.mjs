/**
 * A minimal Chrome DevTools Protocol client — the E2E harness's only browser
 * dependency. Node 22.4+ ships a global WebSocket, so no npm package is
 * needed: a request is JSON {id, method, params}, responses are promise-
 * matched by id, and events dispatch to registered listeners.
 *
 * Scope:
 *   send / on / close and nothing else — every decision built on top (waits,
 *   selectors, scenarios) belongs to the harness.
 */

/** Connect to a CDP endpoint; resolves once the socket is open. */
export function connect(wsUrl) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl);
    let nextId = 0;
    const pending = new Map();
    const listeners = new Map();

    // A dead socket fails everything in flight and the connect itself.
    const failAll = (err) => {
      for (const entry of pending.values()) {
        entry.reject(err);
      }
      pending.clear();
      reject(err);
    };

    ws.addEventListener("open", () => {
      resolve({
        send(method, params = {}) {
          return new Promise((res, rej) => {
            const id = ++nextId;
            pending.set(id, { resolve: res, reject: rej });
            ws.send(JSON.stringify({ id, method, params }));
          });
        },
        on(event, callback) {
          if (!listeners.has(event)) {
            listeners.set(event, []);
          }
          listeners.get(event).push(callback);
        },
        close() {
          ws.close();
        },
      });
    });

    ws.addEventListener("message", (event) => {
      let msg;
      try {
        msg = JSON.parse(String(event.data));
      } catch {
        return; // not JSON — nothing in the protocol produces that
      }
      if (msg.id !== undefined && pending.has(msg.id)) {
        const entry = pending.get(msg.id);
        pending.delete(msg.id);
        if (msg.error !== undefined) {
          entry.reject(new Error(`CDP ${msg.error.code}: ${msg.error.message}`));
        } else {
          entry.resolve(msg.result);
        }
      } else if (msg.method !== undefined) {
        for (const callback of listeners.get(msg.method) ?? []) {
          callback(msg.params ?? {});
        }
      }
    });

    ws.addEventListener("error", (event) => {
      failAll(new Error(`CDP socket error: ${event.message ?? "unknown"}`));
    });
    ws.addEventListener("close", (event) => {
      failAll(new Error(`CDP socket closed (${event.code})`));
    });
  });
}
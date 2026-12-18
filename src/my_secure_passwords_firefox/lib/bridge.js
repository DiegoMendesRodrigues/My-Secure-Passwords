// The connection of the extension to the application, through the native
// host that Firefox starts, with the identity and the pinned key of the
// application kept in the browser.

import { fromBase64, toBase64 } from "./bytes.js";
import { BridgeError, connect, newIdentity } from "./session.js";

const HOST = "my_secure_passwords";
const SERVER_KEY = "serverKey";

// ---- Storage -------------------------------------------------------------

function openDatabase() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open("msp", 1);
    request.onupgradeneeded = () => request.result.createObjectStore("keys");
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

async function readKey(name) {
  const db = await openDatabase();
  return new Promise((resolve, reject) => {
    const request = db.transaction("keys").objectStore("keys").get(name);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

async function writeKey(name, value) {
  const db = await openDatabase();
  return new Promise((resolve, reject) => {
    const tx = db.transaction("keys", "readwrite");
    tx.objectStore("keys").put(value, name);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

async function loadIdentity() {
  let identity = await readKey("identity");
  if (!identity) {
    identity = await newIdentity();
    await writeKey("identity", identity);
  }
  return identity;
}

// ---- The native host -----------------------------------------------------

export class NativeTransport {
  constructor() {
    this.port = null;
    this.waiting = null;
    this.chain = Promise.resolve();
  }

  ensurePort() {
    if (this.port) return;
    const port = browser.runtime.connectNative(HOST);
    port.onMessage.addListener((message) => {
      const waiting = this.waiting;
      this.waiting = null;
      if (waiting) waiting.resolve(message);
    });
    port.onDisconnect.addListener(() => {
      const text = String((port.error && port.error.message) || "");
      const waiting = this.waiting;
      this.waiting = null;
      if (this.port === port) this.port = null;
      if (waiting) {
        waiting.reject(
          new BridgeError(/no such native application/i.test(text) ? "host_missing" : "app_not_running"),
        );
      }
    });
    this.port = port;
  }

  // One frame at a time: the host answers in order.
  send(frame) {
    const run = () =>
      new Promise((resolve, reject) => {
        try {
          this.ensurePort();
          this.waiting = { resolve, reject };
          this.port.postMessage(frame);
        } catch {
          this.waiting = null;
          this.port = null;
          reject(new BridgeError("app_not_running"));
        }
      });
    const result = this.chain.then(run, run);
    this.chain = result.catch(() => {});
    return result;
  }

  close() {
    const port = this.port;
    this.port = null;
    if (port) port.disconnect();
  }
}

// ---- The bridge ----------------------------------------------------------

const DROP = new Set(["closed", "bad_frame", "bad_counter", "bad_state", "app_closed", "app_not_running", "revoked"]);

export class Bridge {
  constructor(transport = new NativeTransport(), name = "Firefox") {
    this.transport = transport;
    this.name = name;
    this.current = null;
    this.pairing = null; // {code} while the user must confirm
    this.pairError = null;
  }

  async pinnedKey() {
    const stored = (await browser.storage.local.get(SERVER_KEY))[SERVER_KEY];
    return stored ? fromBase64(stored) : null;
  }

  async session() {
    if (this.current && !this.current.closed) return this.current;
    const serverKey = await this.pinnedKey();
    if (!serverKey) throw new BridgeError("not_paired");
    const identity = await loadIdentity();
    const { session } = await connect((frame) => this.transport.send(frame), {
      identity,
      serverKey,
    });
    this.current = session;
    return session;
  }

  drop() {
    this.current = null;
  }

  // Ask the application; a broken conversation is opened again once.
  async request(type, fields = {}) {
    for (let attempt = 0; ; attempt++) {
      try {
        const session = await this.session();
        return await session.ask(type, fields);
      } catch (error) {
        if (!(error instanceof BridgeError)) throw error;
        if (DROP.has(error.code)) {
          this.drop();
          if (error.code === "revoked") await browser.storage.local.remove(SERVER_KEY);
        }
        if (attempt === 0 && ["closed", "bad_frame", "bad_counter", "bad_state"].includes(error.code)) continue;
        throw error;
      }
    }
  }

  // What the popup shows: {phase, code?, error?}
  async status() {
    if (this.pairing) return { phase: "pairing", code: this.pairing.code };
    try {
      await this.session();
      return { phase: "ready" };
    } catch (error) {
      if (!(error instanceof BridgeError)) return { phase: "error", error: "failed" };
      if (error.code === "not_paired") {
        const failed = this.pairError;
        this.pairError = null;
        return { phase: "unpaired", error: failed };
      }
      if (error.code === "revoked") return { phase: "unpaired" };
      if (["app_not_running", "app_closed", "host_missing"].includes(error.code)) {
        return { phase: "unavailable", error: error.code };
      }
      return { phase: "error", error: error.code };
    }
  }

  // Start pairing; the answer is read through status().
  startPairing() {
    if (this.pairing) return;
    this.pairing = { code: null };
    this.pairError = null;
    this.drop();
    (async () => {
      try {
        const identity = await loadIdentity();
        const { session, serverKey } = await connect((frame) => this.transport.send(frame), {
          identity,
          pair: true,
          name: this.name,
          onCode: (code) => {
            this.pairing.code = code;
          },
        });
        await browser.storage.local.set({ [SERVER_KEY]: toBase64(serverKey) });
        this.current = session;
      } catch (error) {
        this.pairError = error instanceof BridgeError ? error.code : "failed";
      } finally {
        this.pairing = null;
      }
    })();
  }

  async forget() {
    this.drop();
    this.transport.close();
    await browser.storage.local.remove(SERVER_KEY);
  }
}

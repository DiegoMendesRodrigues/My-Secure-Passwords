// The protocol with the application: handshake, pairing and encrypted
// requests. It mirrors core/browser_bridge.py and uses only WebCrypto, so
// it runs in Firefox and in Node (the interoperability tests).
//
// A transport is `async (frameObject) => replyObject`; it throws or returns
// {t:"error", code} when the host cannot reach the application.

import {
  concat,
  counterBytes,
  fromBase64,
  fromHex,
  lengthPrefixed,
  toBase64,
  toHex,
  utf8,
} from "./bytes.js";

const subtle = globalThis.crypto.subtle;
export const PROTOCOL_VERSION = 1;
const LABEL = utf8("msp-browser-v1");

export class BridgeError extends Error {
  constructor(code, extra = {}) {
    super(code);
    this.code = code;
    this.extra = extra;
  }
}

async function sha256(bytes) {
  return new Uint8Array(await subtle.digest("SHA-256", bytes));
}

// A new signing identity. The private key cannot be exported.
export async function newIdentity() {
  const pair = await subtle.generateKey({ name: "Ed25519" }, false, [
    "sign",
    "verify",
  ]);
  const publicRaw = new Uint8Array(await subtle.exportKey("raw", pair.publicKey));
  return { privateKey: pair.privateKey, publicRaw };
}

export async function keyId(publicRaw) {
  return toHex(await sha256(publicRaw)).slice(0, 32);
}

function nonceFor(counter) {
  return concat(new Uint8Array(4), counterBytes(counter));
}

export class Session {
  constructor(sendKey, recvKey, transport) {
    this.sendKey = sendKey;
    this.recvKey = recvKey;
    this.transport = transport;
    this.sendCounter = 0;
    this.recvCounter = 0;
    this.nextId = 1;
    this.closed = false;
  }

  async open(reply) {
    if (reply.t === "error") {
      this.closed = true;
      throw new BridgeError(reply.code);
    }
    if (reply.t !== "m" || reply.n !== this.recvCounter) {
      this.closed = true;
      throw new BridgeError("bad_frame");
    }
    let plain;
    try {
      plain = await subtle.decrypt(
        {
          name: "AES-GCM",
          iv: nonceFor(reply.n),
          additionalData: concat(utf8("s2c"), counterBytes(reply.n)),
        },
        this.recvKey,
        fromBase64(reply.d),
      );
    } catch {
      this.closed = true;
      throw new BridgeError("bad_frame");
    }
    this.recvCounter += 1;
    return JSON.parse(new TextDecoder().decode(plain));
  }

  // Send a request and return the answer fields; throws BridgeError.
  async ask(type, fields = {}) {
    if (this.closed) throw new BridgeError("closed");
    const counter = this.sendCounter++;
    const id = this.nextId++;
    const body = utf8(JSON.stringify({ id, type, ...fields }));
    const data = await subtle.encrypt(
      {
        name: "AES-GCM",
        iv: nonceFor(counter),
        additionalData: concat(utf8("c2s"), counterBytes(counter)),
      },
      this.sendKey,
      body,
    );
    let reply;
    try {
      reply = await this.transport({ t: "m", n: counter, d: toBase64(new Uint8Array(data)) });
    } catch (error) {
      this.closed = true;
      throw error;
    }
    const answer = await this.open(reply);
    if (answer.id !== id) {
      this.closed = true;
      throw new BridgeError("bad_frame");
    }
    if (!answer.ok) throw new BridgeError(answer.error || "failed", answer);
    return answer;
  }
}

// The code that both sides show while pairing.
export async function pairingCode(transcript) {
  const digest = await sha256(concat(utf8("sas"), transcript));
  const value = new DataView(digest.buffer).getUint32(0, false) % 1000000;
  return String(value).padStart(6, "0");
}

// Open a conversation.
//   identity   {privateKey, publicRaw}
//   serverKey  Uint8Array of the pinned key of the application (not when pairing)
//   pair       true to pair (the user approves in the application)
//   name       what the application shows for this browser
//   onCode     called with the 6 digit code before the user is asked
// Returns {session, serverKey}.
export async function connect(transport, { identity, serverKey, pair, name, onCode }) {
  const ephemeral = await subtle.generateKey({ name: "X25519" }, false, ["deriveBits"]);
  const ephemeralPublic = new Uint8Array(await subtle.exportKey("raw", ephemeral.publicKey));
  const kind = pair ? "pair" : "hello";
  const kid = await keyId(identity.publicRaw);
  const first = { t: kind, v: PROTOCOL_VERSION, e: toBase64(ephemeralPublic) };
  if (pair) {
    first.pk = toBase64(identity.publicRaw);
    first.name = name;
  } else {
    first.kid = kid;
    if (!serverKey) throw new BridgeError("not_paired");
  }
  const reply = await transport(first);
  if (reply.t === "error") throw new BridgeError(reply.code);
  if (reply.t !== "challenge") throw new BridgeError("bad_frame");
  const nonce = fromBase64(reply.n);
  const serverEphemeral = fromBase64(reply.e);
  const appKey = pair ? fromBase64(reply.ik) : serverKey;
  const who = pair ? identity.publicRaw : fromHex(kid);
  const transcript = concat(
    LABEL,
    lengthPrefixed(utf8(kind), ephemeralPublic, serverEphemeral, nonce, who, appKey),
  );
  const verifier = await subtle.importKey("raw", appKey, { name: "Ed25519" }, false, ["verify"]);
  const genuine = await subtle.verify(
    { name: "Ed25519" },
    verifier,
    fromBase64(reply.s),
    concat(utf8("server"), transcript),
  );
  if (!genuine) throw new BridgeError("bad_server");
  if (pair && onCode) onCode(await pairingCode(transcript));
  const signature = new Uint8Array(
    await subtle.sign({ name: "Ed25519" }, identity.privateKey, concat(utf8("client"), transcript)),
  );
  const peer = await subtle.importKey("raw", serverEphemeral, { name: "X25519" }, false, []);
  const secret = await subtle.deriveBits({ name: "X25519", public: peer }, ephemeral.privateKey, 256);
  const material = await subtle.importKey("raw", secret, "HKDF", false, ["deriveBits"]);
  const keys = new Uint8Array(
    await subtle.deriveBits(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: nonce,
        info: concat(LABEL, utf8(" keys"), await sha256(transcript)),
      },
      material,
      512,
    ),
  );
  const sendKey = await subtle.importKey("raw", keys.slice(0, 32), "AES-GCM", false, ["encrypt"]);
  const recvKey = await subtle.importKey("raw", keys.slice(32), "AES-GCM", false, ["decrypt"]);
  const session = new Session(sendKey, recvKey, transport);
  const done = await transport({ t: "auth", s: toBase64(signature) });
  const ready = await session.open(done);
  if (!ready.ok) throw new BridgeError("failed");
  return { session, serverKey: appKey };
}

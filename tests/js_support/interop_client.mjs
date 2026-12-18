// A client of the bridge for the Python tests: it runs the JavaScript
// protocol of the extension against the Python server. Every frame it
// sends is a line on stdout; the answer comes back as a line on stdin.

import { createInterface } from "node:readline";

import { BridgeError, connect, newIdentity } from "../../src/my_secure_passwords_firefox/lib/session.js";

const lines = createInterface({ input: process.stdin })[Symbol.asyncIterator]();

async function transport(frame) {
  process.stdout.write(JSON.stringify({ frame }) + "\n");
  const { value } = await lines.next();
  return JSON.parse(value);
}

function report(result) {
  process.stdout.write(JSON.stringify({ done: result }) + "\n");
}

const identity = await newIdentity();
try {
  // 1. Pair; the code is reported so that the test can compare it.
  let code = null;
  const paired = await connect(transport, { identity, pair: true, name: "Firefox test", onCode: (c) => (code = c) });
  const status = await paired.session.ask("status");
  const echo = await paired.session.ask("generate", { options: { length: 12 } });
  // 2. A new conversation with the pinned key, no question this time.
  const again = await connect(transport, { identity, serverKey: paired.serverKey });
  const found = await again.session.ask("find", { origin: "https://www.example.com" });
  let refused = null;
  try {
    await again.session.ask("find", { origin: "http://www.example.com" });
  } catch (error) {
    refused = error.code;
  }
  // 3. A wrong pinned key must be refused before anything is sent.
  let impostor = null;
  try {
    const other = await newIdentity();
    await connect(transport, { identity, serverKey: other.publicRaw });
  } catch (error) {
    impostor = error instanceof BridgeError ? error.code : String(error);
  }
  report({ code, status: status.state, length: echo.password.length, found: found.credentials, refused, impostor });
} catch (error) {
  report({ error: String(error && error.code ? error.code : error) });
}
process.exit(0);

import assert from "node:assert/strict";
import { test } from "node:test";

import { fromBase64, fromHex, lengthPrefixed, toBase64, toHex, utf8 } from "../../src/my_secure_passwords_firefox/lib/bytes.js";
import { BridgeError, keyId, newIdentity, pairingCode } from "../../src/my_secure_passwords_firefox/lib/session.js";

test("base64 and hex round trip", () => {
  const bytes = new Uint8Array([0, 1, 2, 254, 255]);
  assert.deepEqual(fromBase64(toBase64(bytes)), bytes);
  assert.deepEqual(fromHex(toHex(bytes)), bytes);
  assert.throws(() => fromBase64(5));
});

test("parts are joined with their lengths, as the server does", () => {
  assert.deepEqual([...lengthPrefixed(utf8("ab"), new Uint8Array())], [0, 2, 97, 98, 0, 0]);
});

test("the pairing code has six digits and depends on the transcript", async () => {
  const one = await pairingCode(utf8("one"));
  const two = await pairingCode(utf8("two"));
  assert.match(one, /^\d{6}$/);
  assert.notEqual(one, two);
});

test("the identity key cannot be exported", async () => {
  const identity = await newIdentity();
  assert.equal(identity.publicRaw.length, 32);
  await assert.rejects(crypto.subtle.exportKey("pkcs8", identity.privateKey));
  assert.match(await keyId(identity.publicRaw), /^[0-9a-f]{32}$/);
});

test("a pairing is refused before sending when the key of the app is unknown", async () => {
  const { connect } = await import("../../src/my_secure_passwords_firefox/lib/session.js");
  const identity = await newIdentity();
  await assert.rejects(
    connect(async () => assert.fail("nothing may be sent"), { identity, pair: false }),
    (error) => error instanceof BridgeError && error.code === "not_paired",
  );
});

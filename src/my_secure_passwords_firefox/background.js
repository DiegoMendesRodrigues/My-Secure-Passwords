// Orchestrates the extension: talks to the application, finds the page the
// user is on, and hands credentials to the content script only at the
// moment of a fill that the user asked for.

import { Bridge } from "./lib/bridge.js";
import { BridgeError } from "./lib/session.js";

const bridge = new Bridge();

// The origin of a tab, or null when the page cannot be filled. The address
// comes from the browser, never from the page.
function originOf(url) {
  try {
    const parsed = new URL(url);
    if (parsed.protocol === "https:") return parsed.origin;
    if (parsed.protocol === "http:" && ["localhost", "127.0.0.1"].includes(parsed.hostname)) {
      return parsed.origin;
    }
  } catch {
    // not an address
  }
  return null;
}

async function tabOrigin(tabId) {
  const tab = await browser.tabs.get(tabId);
  return originOf(tab.url);
}

async function matches(tabId) {
  const origin = await tabOrigin(tabId);
  if (!origin) return { origin: null, credentials: [] };
  const answer = await bridge.request("find", { origin });
  return { origin, credentials: answer.credentials };
}

async function fill(tabId, credential) {
  const origin = await tabOrigin(tabId);
  if (!origin) return { result: "bad_page" };
  const form = await browser.tabs.sendMessage(tabId, { type: "detect" }).catch(() => null);
  if (!form || (!form.login && !form.userOnly)) return { result: "no_form" };
  const secret = await bridge.request("get_secret", { credential, origin });
  if (secret.denied) return { result: "denied" };
  // The user may have taken a while: be sure the tab is still on the page
  // the credential was released for before handing it over.
  if ((await tabOrigin(tabId)) !== origin) return { result: "moved" };
  const done = await browser.tabs
    .sendMessage(tabId, {
      type: "fill",
      origin,
      username: secret.username,
      password: form.userOnly ? undefined : secret.password,
    })
    .catch(() => null);
  return { result: done && done.filled ? "filled" : "no_form" };
}

function failure(error) {
  return { result: "error", error: error instanceof BridgeError ? error.code : "failed" };
}

// ---- Logins to offer to save --------------------------------------------
// What the user sent in a form is kept in memory only, for the tab it came
// from, until the user answers, two minutes pass, or the tab closes.

const pending = new Map();
const PENDING_SECONDS = 120;
const MAX_TEXT = 1024;

function dropPending(tabId) {
  pending.delete(tabId);
  browser.action.setBadgeText({ tabId, text: "" }).catch(() => {});
}

function expired(entry) {
  return Date.now() - entry.at > PENDING_SECONDS * 1000;
}

async function markReady(tabId) {
  const entry = pending.get(tabId);
  if (!entry || entry.ready) return;
  entry.ready = true;
  try {
    const verdict = await bridge.request("lookup", {
      origin: entry.origin,
      username: entry.username,
      password: entry.password,
    });
    if (verdict.state === "new" && entry.username) {
      entry.kind = "save";
    } else if (verdict.state === "changed") {
      entry.kind = "update";
      entry.credential = verdict.credential;
      entry.name = verdict.name;
      entry.username = verdict.username;
    } else {
      dropPending(tabId);
      return;
    }
    await browser.action.setBadgeText({ tabId, text: "!" });
    await browser.action.setBadgeBackgroundColor({ tabId, color: "#006494" });
  } catch {
    dropPending(tabId);
  }
}

// From a content script: the user sent a form, or the page accepted it.
function fromPage(message, sender) {
  const tab = sender.tab;
  if (!tab || sender.frameId !== 0) return;
  const origin = originOf(tab.url);
  if (!origin) return;
  if (message.type === "submitted") {
    const { username, password } = message;
    if (
      typeof username !== "string" ||
      typeof password !== "string" ||
      !password ||
      username.length > MAX_TEXT ||
      password.length > MAX_TEXT
    ) {
      return;
    }
    pending.set(tab.id, { origin, username, password, ready: false, at: Date.now() });
  } else if (message.type === "settled") {
    markReady(tab.id);
  }
}

browser.tabs.onUpdated.addListener(async (tabId, change) => {
  if (change.status !== "complete") return;
  const entry = pending.get(tabId);
  if (!entry || entry.ready) return;
  if (expired(entry)) {
    dropPending(tabId);
    return;
  }
  const form = await browser.tabs.sendMessage(tabId, { type: "detect" }).catch(() => null);
  // A page that loads without asking for a password: the login worked.
  if (form && !form.password) markReady(tabId);
});

browser.tabs.onRemoved.addListener((tabId) => pending.delete(tabId));

function pendingFor(tabId) {
  const entry = pending.get(tabId);
  if (!entry || !entry.ready || !entry.kind || expired(entry)) {
    if (entry && expired(entry)) dropPending(tabId);
    return null;
  }
  return { kind: entry.kind, host: new URL(entry.origin).hostname, name: entry.name || "", username: entry.username };
}

async function answerPending(tabId, accept) {
  const entry = pending.get(tabId);
  if (!entry || !entry.ready || expired(entry)) return { result: "gone" };
  if (!accept) {
    dropPending(tabId);
    return { result: "dismissed" };
  }
  const answer =
    entry.kind === "update"
      ? await bridge.request("update_password", {
          credential: entry.credential,
          origin: entry.origin,
          password: entry.password,
        })
      : await bridge.request("save", {
          origin: entry.origin,
          username: entry.username,
          password: entry.password,
          title: new URL(entry.origin).hostname,
        });
  dropPending(tabId);
  return { result: answer.denied ? "denied" : entry.kind === "update" ? "updated" : "saved" };
}

// ---- A new password -------------------------------------------------------

async function generate() {
  const answer = await bridge.request("generate", { options: { length: 20 } });
  return { result: "ok", password: answer.password, score: answer.score };
}

async function fillNew(tabId, password) {
  const origin = await tabOrigin(tabId);
  if (!origin || typeof password !== "string" || !password || password.length > MAX_TEXT) {
    return { result: "bad_page" };
  }
  const done = await browser.tabs.sendMessage(tabId, { type: "fillNew", origin, password }).catch(() => null);
  return { result: done && done.filled ? "filled" : "no_form" };
}

browser.runtime.onMessage.addListener((message, sender) => {
  if (sender.id === browser.runtime.id && message && sender.tab && !String(sender.url).startsWith(browser.runtime.getURL(""))) {
    fromPage(message, sender);
    return undefined;
  }
  // Only the popup of this extension may command it, not a content script
  // (whose messages come from the address of a web page).
  if (
    sender.id !== browser.runtime.id ||
    !message ||
    !String(sender.url).startsWith(browser.runtime.getURL("popup/"))
  ) {
    return undefined;
  }
  switch (message.cmd) {
    case "status":
      return bridge.status();
    case "pair":
      bridge.startPairing();
      return bridge.status();
    case "unpair":
      return bridge.forget().then(() => bridge.status());
    case "matches":
      return matches(message.tabId).catch(failure);
    case "fill":
      return fill(message.tabId, String(message.credential)).catch(failure);
    case "pending":
      return Promise.resolve(pendingFor(message.tabId));
    case "answer":
      return answerPending(message.tabId, Boolean(message.accept)).catch(failure);
    case "generate":
      return generate().catch(failure);
    case "fillNew":
      return fillNew(message.tabId, message.password).catch(failure);
    default:
      return undefined;
  }
});

// The keyboard shortcut: fill when one credential matches, else ask.
browser.commands.onCommand.addListener(async (command) => {
  if (command !== "fill-login") return;
  const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
  if (!tab) return;
  try {
    const { credentials } = await matches(tab.id);
    if (credentials.length === 1) {
      await fill(tab.id, credentials[0].id);
      return;
    }
  } catch {
    // fall through: the popup explains what is wrong
  }
  await browser.action.openPopup().catch(() => {});
});

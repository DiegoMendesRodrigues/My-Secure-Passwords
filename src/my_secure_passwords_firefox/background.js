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

browser.runtime.onMessage.addListener((message, sender) => {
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

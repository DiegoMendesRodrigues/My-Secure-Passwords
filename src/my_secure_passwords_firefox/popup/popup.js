// The popup: the state of the connection and the credentials of the page.

const $ = (id) => document.getElementById(id);
const text = (key, ...args) => browser.i18n.getMessage(key, args) || key;

for (const element of document.querySelectorAll("[data-i18n]")) {
  element.textContent = text(element.dataset.i18n);
}

// Normally the tab the popup was opened on; the test page names another.
const requested = Number(new URLSearchParams(location.search).get("tab")) || null;
let timer = null;

async function activeTab() {
  if (requested) return requested;
  const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
  return tab ? tab.id : null;
}

function show({ message = "", code = "", pair = false, retry = false, unpair = false, list = [], generate = false }) {
  $("generate").hidden = !generate;
  $("message").textContent = message;
  $("code").textContent = code;
  $("code").hidden = !code;
  $("pair").hidden = !pair;
  $("retry").hidden = !retry;
  $("unpair").hidden = !unpair;
  const items = $("list");
  items.replaceChildren();
  for (const item of list) {
    const row = document.createElement("li");
    const button = document.createElement("button");
    button.textContent = item.name;
    const small = document.createElement("small");
    small.textContent = item.username;
    button.append(small);
    button.addEventListener("click", () => choose(item.id));
    row.append(button);
    items.append(row);
  }
}

async function choose(credential) {
  const tabId = await activeTab();
  show({ message: text("filling") });
  const answer = await browser.runtime.sendMessage({ cmd: "fill", tabId, credential });
  const messages = {
    filled: "filled",
    denied: "denied",
    no_form: "noForm",
    moved: "moved",
    bad_page: "badPage",
  };
  if (answer.result === "filled") {
    window.close();
    return;
  }
  show({ message: text(messages[answer.result] || "failed"), retry: true });
}

async function refresh() {
  clearTimeout(timer);
  const state = await browser.runtime.sendMessage({ cmd: "status" });
  $("prompt").hidden = true;
  if (state.phase === "ready") await showPending();
  if (state.phase === "pairing") {
    show({ message: state.code ? text("pairingCode") : text("pairingWait"), code: state.code || "" });
    timer = setTimeout(refresh, 600);
    return;
  }
  if (state.phase === "unpaired") {
    const failed = state.error ? text("pairFailed") + " " : "";
    show({ message: failed + text("unpaired"), pair: true });
    return;
  }
  if (state.phase === "unavailable") {
    show({
      message: text(state.error === "host_missing" ? "hostMissing" : "unavailable"),
      retry: true,
    });
    return;
  }
  if (state.phase !== "ready") {
    show({ message: text("failed"), retry: true });
    return;
  }
  const tabId = await activeTab();
  const found = await browser.runtime.sendMessage({ cmd: "matches", tabId });
  if (found.result === "error") {
    show({ message: text(found.error === "locked" ? "unavailable" : "failed"), retry: true });
    return;
  }
  if (!found.origin) {
    show({ message: text("badPage"), unpair: true });
    return;
  }
  const host = new URL(found.origin).hostname;
  if (found.credentials.length === 0) {
    show({ message: text("noMatch", host), unpair: true, generate: true });
    return;
  }
  show({ message: text("chooseAccount", host), list: found.credentials, unpair: true, generate: true });
}

async function showPending() {
  const tabId = await activeTab();
  const entry = await browser.runtime.sendMessage({ cmd: "pending", tabId });
  $("prompt").hidden = !entry;
  if (!entry) return;
  if (entry.kind === "update") {
    $("promptText").textContent = text("promptUpdate", entry.name, entry.host);
    $("accept").textContent = text("updateButton");
  } else {
    $("promptText").textContent = text("promptSave", entry.username, entry.host);
    $("accept").textContent = text("saveButton");
  }
}

async function answer(accept) {
  const tabId = await activeTab();
  const reply = await browser.runtime.sendMessage({ cmd: "answer", tabId, accept });
  const done = { saved: "saved", updated: "updated", denied: "denied", dismissed: null, gone: null };
  await refresh();
  if (done[reply.result]) $("message").textContent = text(done[reply.result]);
  else if (reply.result === "error") $("message").textContent = text("failed");
}

$("pair").addEventListener("click", async () => {
  await browser.runtime.sendMessage({ cmd: "pair" });
  refresh();
});
$("retry").addEventListener("click", refresh);
$("accept").addEventListener("click", () => answer(true));
$("dismiss").addEventListener("click", () => answer(false));

let generated = "";
$("makePassword").addEventListener("click", async () => {
  const reply = await browser.runtime.sendMessage({ cmd: "generate" });
  if (reply.result !== "ok") {
    $("message").textContent = text("failed");
    return;
  }
  generated = reply.password;
  $("generatedPassword").value = generated;
  $("score").textContent = text("strength", String(reply.score));
  $("generated").hidden = false;
});
$("fillNew").addEventListener("click", async () => {
  const tabId = await activeTab();
  const reply = await browser.runtime.sendMessage({ cmd: "fillNew", tabId, password: generated });
  $("message").textContent = text(reply.result === "filled" ? "newFilled" : "noNewForm");
});
$("unpair").addEventListener("click", async () => {
  await browser.runtime.sendMessage({ cmd: "unpair" });
  refresh();
});

refresh();

// Answers the background script (is there a login form here, fill it) and
// tells it when the user sends a form with a password. It never asks for
// credentials, and what it sees goes only to the background script of this
// extension, never to the page.

const forms = globalThis.mspForms;
let lastReport = null;

browser.runtime.onMessage.addListener((message, sender) => {
  if (sender.id !== browser.runtime.id || !message) return undefined;
  if (message.type === "detect") {
    return Promise.resolve(forms.detect(document));
  }
  // The page may have moved to another site while the user was asked.
  const moved = message.origin !== location.origin;
  if (message.type === "fill") {
    if (moved) return Promise.resolve({ filled: false, moved: true });
    return Promise.resolve(forms.fill(document, message.username, message.password));
  }
  if (message.type === "fillNew") {
    if (moved) return Promise.resolve({ filled: false, moved: true });
    return Promise.resolve(forms.fillNew(document, message.password));
  }
  return undefined;
});

function report(data) {
  const key = `${data.username}\u0000${data.password}`;
  const now = Date.now();
  if (lastReport && lastReport.key === key && now - lastReport.at < 1500) return;
  lastReport = { key, at: now };
  browser.runtime
    .sendMessage({ type: "submitted", username: data.username, password: data.password, isNew: data.isNew })
    .catch(() => {});
  // A page that stays (it does not load another one) and no longer asks
  // for a password has accepted the login.
  setTimeout(() => {
    if (!forms.hasPasswordField(document)) browser.runtime.sendMessage({ type: "settled" }).catch(() => {});
  }, 2500);
}

// Only what the user does counts: a script of the page cannot make this
// extension offer to save anything.
document.addEventListener(
  "submit",
  (event) => {
    if (!event.isTrusted) return;
    const data = forms.collect(event.target instanceof HTMLFormElement ? event.target : document);
    if (data) report(data);
  },
  true,
);

document.addEventListener(
  "click",
  (event) => {
    if (!event.isTrusted || !(event.target instanceof Element)) return;
    const button = event.target.closest("button, input[type=submit], input[type=button], [role=button]");
    // Forms report themselves when they are sent; this is for pages that
    // send the login by script, without a form (and not for a button that
    // only shows the password).
    if (!button || button.form || button.closest("form")) return;
    const data = forms.collect(document);
    if (data) report(data);
  },
  true,
);

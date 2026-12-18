// Answers the background script: is there a login form here, and fill it.
// It never asks for credentials and never sends what it sees to anyone
// but the background script of this extension.

browser.runtime.onMessage.addListener((message, sender) => {
  if (sender.id !== browser.runtime.id || !message) return undefined;
  if (message.type === "detect") {
    return Promise.resolve(globalThis.mspForms.detect(document));
  }
  if (message.type === "fill") {
    // The page may have moved to another site while the user was asked.
    if (message.origin !== location.origin) return Promise.resolve({ filled: false, moved: true });
    return Promise.resolve(globalThis.mspForms.fill(document, message.username, message.password));
  }
  return undefined;
});

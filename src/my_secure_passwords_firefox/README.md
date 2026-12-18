# My Secure Passwords for Firefox

The Firefox extension of My Secure Passwords. It finds the login form of the
page, asks the desktop application for the credentials of that site and
fills them in. The vault never leaves the application: the extension keeps no
copy, and it talks to the application only through the native messaging host
that Firefox starts (`my_secure_passwords.native_host`).

What it does: `docs/BROWSER_EXTENSION.md`. Installing, building and testing
it: `INSTALL.md`. How it works and why it is safe: see "Plano da fase 22" in
`docs/IMPLEMENTATION_PLAN.md` and `core/browser_bridge.py`.

## Layout

| File | Role |
|---|---|
| `manifest.json` | Manifest V3; permissions `nativeMessaging`, `storage` and the hosts `https://*/*`, `localhost`, `127.0.0.1` |
| `background.js` | Finds the page of a tab, asks the application, hands the credential to the page at the moment of the fill |
| `lib/session.js` | The protocol (handshake, pairing, encrypted requests); WebCrypto only |
| `lib/bridge.js` | The native host connection and the storage of the keys |
| `content/forms.js`, `content/content.js` | Find and fill the login fields (hidden fields are never filled) |
| `popup/` | Connection state, pairing code and the accounts of the page |

## Development

```powershell
cd src\my_secure_passwords_firefox
npm install
npm test        # forms and protocol (jsdom, Node)
npm run lint    # web-ext lint
```

* `tests/test_js_interop.py` runs this protocol against the Python server.
* `scripts/firefox_e2e.py` drives a real, headless Firefox (needs the
  application closed): it pairs, lists the accounts and fills a local page.
* To try it by hand: in My Secure Passwords open Tools > Browser integration,
  switch it on and install the connection files; in Firefox open
  `about:debugging`, "Load Temporary Add-on" and pick `manifest.json`.

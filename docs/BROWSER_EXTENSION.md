# Firefox extension

[Português (Brasil)](BROWSER_EXTENSION.pt-BR.md)

The Firefox extension of My Secure Passwords fills your logins on web pages,
saves new ones and generates passwords. **The vault never leaves the desktop
application**: the extension keeps no copy of your data, and the application
must be open with the vault unlocked. Source: `src/my_secure_passwords_firefox`.
Installing, building and testing it: [INSTALL.md](../INSTALL.md).

## What it does

| Feature | How it works |
|---|---|
| Detect login fields | Finds the login form of the page (also the user name step of a two-step login). Hidden fields are never used; sign-up and change-password forms are not treated as logins. |
| Find credentials by site | The popup lists the credentials that match the site of the tab, including several accounts for the same site. A credential matches the registrable domain (Public Suffix List, private suffixes included); IP addresses and `localhost` need the exact host. |
| Fill user name and password | Click the icon and choose an account, or press `Ctrl+Shift+L` (fills directly when only one account matches). The application asks you to confirm each fill unless you turn that off in *Tools > Browser integration*. A two-step login gets the user name first. |
| Save new credentials | After you log in with an account the vault does not have, the icon shows a `!`. Click it, then *Save*. The application always asks first, and creates the credential in the *Browser* category. |
| Update existing passwords | After you log in with a changed password, the popup offers *Update*. The application always asks first. |
| Generate passwords | *Generate a password* in the popup (20 characters, with the strength from 0 to 10) and *Fill the new password fields* (the fields marked `new-password`, or the new and repeat fields of a change form; the current password is left alone). |
| Associate sites with credentials | In the application, the credential's *Browser sites* field adds other addresses and *exact host* limits it to one address. The extension follows it. |
| Local database or web service | The application is the only one that opens the vault, so the extension works the same with a local file or with the web service. |

## Safety

* **Explicit authorization.** A browser is paired once: the extension and the
  application each show a six-digit code, and you allow the connection in the
  application after comparing them. Up to 8 browsers; each can be revoked in
  *Tools > Browser integration*.
* **Nothing is stored in the browser** except its own key and the public key
  of the application it paired with. What you type in a login form is held in
  memory for at most two minutes, only to offer to save it.
* **The address comes from the browser**, never from the page, and the
  application checks it again before it releases a password. https only
  (`http` for `localhost`).
* **Only real user actions** (not scripts of the page) can start an offer to
  save, and only the extension's own popup can ask to fill or save.
* **Locking the vault** stops the extension until you unlock it.
* **No network of its own.** The extension talks only to the application on
  the same computer; see the [privacy policy](../PRIVACY_POLICY.md) (3.3) and
  the [threat model](THREAT_MODEL.md) (H).

## How it is built

`Firefox` → native messaging → `msp-native-host` (a small program with no
dependencies) → a local channel (a named pipe on Windows, a Unix socket on
Linux, only for the current user) → the application. The conversation is an
Ed25519-authenticated X25519 exchange with AES-256-GCM; the protocol is in
`core/browser_bridge.py` (Python) and `lib/session.js` (JavaScript) and the two
are tested against each other. The design and the phases are in
[IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md) (Portuguese, "Plano da fase
22"); the texts for the add-on page are in [AMO_LISTING.md](AMO_LISTING.md).

## Limits

* Firefox 130 or later. Only the top frame of a page is filled.
* Firefox from Snap or Flatpak reaches the application through the desktop
  portal and may not work.
* In the Microsoft Store (MSIX) build the connection with the browser is not
  verified yet; see [PACKAGING.md](PACKAGING.md).

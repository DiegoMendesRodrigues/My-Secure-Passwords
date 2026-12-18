# Spike F22.0: Firefox extension, Native Messaging and WebCrypto

Date: 18/12/2026. Machine: Windows 11, Firefox 162.0.1, Python 3.15, Node 24.
The test code was throwaway (kept out of the repository) and its registry key was removed afterwards.

## What was tested here (Windows, real Firefox)

A temporary MV3 extension (`web-ext run`, clean profile, fixed gecko id) with `nativeMessaging`, a host registered under
`HKCU\Software\Mozilla\NativeMessagingHosts`, and a host script behind a `.bat` launcher.

| Question | Result |
|---|---|
| `connectNative` starts the host and exchanges messages | **Works.** Firefox ran the host with argv = manifest path and extension id, as documented. |
| Message size | A 200 KB message went through both ways without trouble. |
| `.bat` as the host path | Works for the spike, but the final host must be an `.exe` (no console window, no shell). |
| WebCrypto X25519 `deriveBits` | **Works** in Firefox 162; private key can be created non-extractable. |
| ECDH on both sides gives the same secret; HKDF-SHA-256 then AES-256-GCM with AAD | **Works** (round trip OK). |
| Non-extractable private key kept in IndexedDB and used again | **Works.** The pairing key can survive restarts without being exportable by script. |
| Ed25519 signing | Available too (option for signing the challenge). |
| Host starts only for the listed extension | Manifest `allowed_extensions` used; not tested against a different extension. |

Decision: keep the design (X25519 pairing key, non-extractable, in IndexedDB). Set `strict_min_version` to the first Firefox with X25519 in WebCrypto (check on MDN; 162 is confirmed).

## Not testable here (research only, to be confirmed on real machines)

- **Firefox snap (Ubuntu).** Native Messaging works through the WebExtensions portal of `xdg-desktop-portal`; it needs a recent portal (Ubuntu 24.04 has it; 22.04 needed an update), the pref `widget.use-xdg-desktop-portal.native-messaging`, and the manifest in `~/.mozilla/native-messaging-hosts/` or `/usr/lib/mozilla/native-messaging-hosts/`. Bugs about regressions exist (Bugzilla 1930119). Decision: support it as "best effort", document the Mozilla `.deb` as the safe route, test on an Ubuntu VM before F22.6.
- **Flatpak Firefox.** Same portal; not researched in depth. Same decision.
- **MSIX of this app (F10).** An MSIX package cannot write the registry outside its container, so the host registration from inside the package would be invisible to Firefox. Decision: the integration is installed by a step that runs outside the package (per-user installer or a small command the user runs), writing the manifest to `Documents\My Secure Passwords\browser\` and the key under `HKCU`; the host `.exe` lives in that folder, not inside the package. If the Store rejects this, the Firefox integration ships only with the normal installer. Confirm with a real MSIX when F10 exists.
- **Firefox MSIX (Store build of Firefox).** Where it reads native manifests is unclear. Test when a machine with it is available; not a blocker.

## Consequences for the plan

1. F22.2: the host is a small `.exe` (PyInstaller, stdlib only) plus a manifest writer; no `.bat`.
2. F22.2: the manifest and host live in a user-chosen, non-virtualized folder; removing the integration deletes both and the registry key.
3. F22.4: no change to the crypto design.
4. F22.6: the install guide lists Linux Firefox sources: Mozilla `.deb`/tarball (supported), snap and Flatpak (best effort).
5. Open item for the developer: accept JavaScript/WebExtension code in the repository (CLAUDE.md stack) before F22.4.

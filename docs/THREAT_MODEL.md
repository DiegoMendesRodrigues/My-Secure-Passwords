# Threat model

This document says what My Secure Passwords protects, against whom, how,
and what it does **not** protect. It describes version 0.1.0 and is
reviewed before every release. Report a flaw in it (or in the code) to
`support@mysecurepasswords.aplicativoia.online`.

Related documents: [vault-format.md](vault-format.md) (file and record
format), [API.md](API.md) (web service), [../PRIVACY_POLICY.md](../PRIVACY_POLICY.md).

## 1. What is protected

| Asset | Where it lives |
|---|---|
| The master password | In the head of the user. Never stored, never sent, never logged. Kept in memory only while a vault is being opened or its password changed. |
| The credentials (names, descriptions, URLs, user names, passwords, structure fields, expiry dates, SSH private keys, notes, card and document data) | Encrypted records in the vault: a SQLite file, or the web service. |
| Attachments (up to 3 files of 3 MB per credential) | Encrypted records of their own. |
| Saved leak-check reports | Encrypted records of their own. |
| The access token of the web service | The credential store of the operating system (Windows Credential Manager, Linux Secret Service). |
| The data key (DEK) and the key-encryption key (KEK) | Memory of the running application while the vault is unlocked. The DEK is also stored encrypted by the KEK in the vault header. |

## 2. Cryptographic design in one paragraph

The master password goes through **Argon2id** (random 16-byte salt;
parameters written in the vault header) to make a 256-bit KEK. A random
256-bit DEK, wrapped by the KEK, encrypts every record with
**AES-256-GCM**. Each record is one blob whose authenticated data (AAD)
include the vault id, the record id, its type and its parent, so a blob
cannot be moved to another record, retyped or moved to another category
without the application noticing. Changing the master password re-wraps
only the DEK. The exact layout is in [vault-format.md](vault-format.md).
Libraries: `cryptography` (AES-GCM) and `argon2-cffi`; nothing is
implemented by hand. Random values come from `secrets` / the operating
system.

## 3. Who we defend against

| Adversary | Can do | Goal |
|---|---|---|
| **A. Thief of the vault file or of a backup** (stolen laptop, cloud-drive leak, copied `.mspbackup`) | Read the file and attack it offline for as long as they like. | Learn the credentials. |
| **B. Operator or intruder of the web service** (hosting staff, someone who steals the database or the server files) | Read and change everything the service stores; see every request, IP address and token hash; serve old or missing data. | Learn the credentials; tamper with them. |
| **C. Network attacker** | Watch or change traffic between the application and the service or the leak service. | Steal the token or the data; impersonate the service. |
| **D. Other local user or program with the privileges of the same user** | Read files, the clipboard, take screenshots, read process memory if allowed. | Steal secrets while the application runs. |
| **E. Shoulder surfer or someone at an unlocked computer** | Use the computer while the user is away. | Read or copy credentials. |
| **F. Abuser of the registration** (anyone on the Internet) | Send many requests to the service. | Create vaults, exhaust the service, guess tokens. |
| **G. Malicious file** (an import file, an attachment, a crafted SSH server or agent client) | Be opened or processed by the application. | Run code, leak data. |
| **H. Malicious web page or extension** | Ask the browser integration for passwords, fake the address of a site, make the extension save or fill something. | Steal credentials through the browser. |

## 4. Threats and how they are handled

### A. Stolen vault file or backup

- Everything sensitive is inside AES-256-GCM blobs; without the DEK the
  file is noise. Only `id`, `type`, `parent_id`, `depth`, `version` and
  `updated_at` are readable (the structure of the vault: how many
  categories and credentials there are, which credential is in which
  category, when each changed).
- The DEK is protected by Argon2id, which is slow and memory-hard (new
  vaults use 256 MiB, 10 passes and 4 lanes; a header outside the accepted
  range of 64-512 MiB, 3 or more passes is refused), so guessing the master password is expensive. **The
  strength of the master password is the limit**: a short or common
  password can be guessed offline. The application requires 8 characters
  and shows a strength bar, but cannot make a user choose well. A long
  passphrase is recommended.
- Tampering with a blob, swapping two blobs or moving a record is detected
  by the GCM tag and the AAD.
- A backup (`.mspbackup`) is encrypted with the master password of the day
  it was made. **Anyone who knows that old password can open that backup**,
  even after the password was changed; delete old backups.

### B. Compromised or malicious web service

- The service never receives the master password, the KEK or the DEK. It
  stores the header and opaque blobs, so a leak of the database gives the
  attacker the same material as threat A: an offline attack on the master
  password. The Argon2id parameters are chosen by the client and written
  in the header, but the service serves that header, so it could **replace
  it**. The application refuses parameters outside the accepted range and
  remembers the cost of the last opening, asking the user before accepting
  a **larger** one (which could exhaust memory or time). A header with a
  *smaller* cost that is still inside the range (the minimum is 64 MiB and
  3 passes) is accepted without a question; it cannot reveal the master
  password by itself, but would make a later offline attack cheaper for a
  service that also holds the vault. A wrong header cannot decrypt the DEK
  without the right master password, so the worst result is a failed opening.
- The access token is a random 256-bit value unrelated to the master
  password; the service keeps only its SHA-256, so a database leak does not
  give the attacker a usable token.
- **What a malicious service can still do:** refuse service; delete
  records; **roll back** a record or the whole vault to an older valid
  state (each blob is authentic but old); hide records; learn the metadata
  and sizes above, the times of use and the IP address of the user. The AAD
  stops it from forging or rearranging records, not from replaying old
  ones. The client does not keep a local copy in remote mode, so it cannot
  detect a rollback by itself. This is a known limit of a single-vault
  zero-knowledge store; use backups.
- Moving a vault between a file and the service copies the records without
  re-encrypting them and checks each one by count and hash.

### C. Network attacker

- The application talks to the service only over **HTTPS** (an `http`
  address is accepted only for the computer itself), with certificate
  checking of the operating system / `httpx` defaults. The service refuses
  plain HTTP.
- The token travels in an HTTP header, never in the URL, so it does not
  reach logs of proxies or the address bar.
- The leak check talks to `api.pwnedpasswords.com` over HTTPS and sends
  only the first 5 hexadecimal characters of each SHA-1, with padding (see
  [../PRIVACY_POLICY.md](../PRIVACY_POLICY.md)). A network attacker who
  breaks TLS could answer with false results, never learn a password.
- The update check (*Help > Check for updates…*) makes one `GET` request
  over HTTPS to the version page of the project web site, without
  redirects, a 10-second timeout and a 16 KiB limit on the answer. The
  answer is read as JSON data, never evaluated, and only a short version
  number is accepted. A network attacker who breaks TLS could hide or invent
  a newer version; the worst result is a button that opens the project web
  site in the browser. Nothing is downloaded or run by the application.

### D. Local attacker with the same user account

This is the hardest case, and the protection is **best effort**.

- Encrypted at rest: other users and offline readers get nothing.
- While the vault is **unlocked**, the DEK and the decrypted records are in
  the memory of the process. The application reduces the exposure:
  Windows: the process denies memory read/write to other programs (access
  control list) and produces no crash dumps with memory; Linux:
  `PR_SET_DUMPABLE=0`, so no core dump, no `ptrace` or `/proc/<pid>/mem`
  by an unprivileged process. On Windows the windows are excluded from
  screen capture and screen sharing (`SetWindowDisplayAffinity`). The user
  can turn this off in Preferences. **An administrator / root user, a
  kernel driver, a debugger started before the application, or malware
  running with higher privileges is not stopped.** On Linux with X11 the
  application cannot stop screen capture.
- **Keyloggers and screen readers**: malware that records the keyboard
  or reads the screen sees the master password and the data. Out of scope.
- **Clipboard:** a copied password is erased after 30 seconds, but any
  program can read the clipboard in that time. Auto-Type avoids the
  clipboard.
- **Idle lock:** the vault locks after 3 minutes without activity and on
  request (Ctrl+L); locking discards the keys, the decrypted records, the temporary
  copies of attachments, the SSH agent keys and every SSH terminal.
- **Attachments** opened outside the application are temporary decrypted
  copies in a private temporary folder, removed on lock or exit. While
  they exist, other programs of the same user can read them. Programs and
  scripts are never opened.
- **Python memory:** strings are immutable, so secrets cannot be reliably
  wiped from memory; the application drops references on lock but does not
  promise zeroization.
- **Swap / hibernation:** the operating system may write memory to disk.
  Use full-disk encryption.

### E. Unattended computer

Idle lock, manual lock, and master-password-protected unlock. Auto-Type
asks for confirmation. Every deletion asks for confirmation. The SSH agent
asks before **each** signature. The application does not store the master
password, so there is no "stay signed in".

### F. Abuse of the service

HTTPS only; invite code (single use, valid for 48 hours, stored as a
SHA-256) to create a vault, issued by the administrator whose password is
stored only as an Argon2id hash; rate limits per IP address, per token and
for failed logins (20 per 15 minutes by default); maximum size per record
and 500 records per page; credentials of the database and other secrets
kept outside the public folder; optimistic concurrency on `version`.
Request bodies are validated strictly (types, UUIDs, Base64, sizes) and all
database access uses prepared statements.

### G. Malicious files and peers

- **Import:** a file is parsed as data and never evaluated. Files over
  32 MiB are refused. XML that declares entities or an external DOCTYPE is
  refused (no entity expansion) and Python never loads external entities;
  the ZIP archives of XLSX and 1Password `.1pux` are read only as data. A spreadsheet cell that
  would run as a formula (`= + - @`, tab, CR) is prefixed with `'` on
  export and the prefix is removed on import; XLSX is written as text.
- **Export** writes **plain text** (CSV/XLSX). The application warns and
  asks for confirmation; the file is then as sensitive as the vault is
  and the user must protect or delete it.
- **Attachments** are shown only as image or text inside the application,
  or opened with the default program of the system through a temporary
  copy; the application never executes programs or scripts and never opens
  a file path from a credential. `Open URL` opens only `http` and `https`.
- **SSH agent:** serves only *list keys* and *sign*; no `ssh-add`, no
  forwarding, and no other message types. The pipe (Windows) is open only
  to the current user; the Unix socket (Linux) has mode 0600 in a 0700
  folder and checks the peer uid. At most 4 clients and messages up to 256
  KiB. Each signature is confirmed by the user (once, or for N minutes), and
  the question names the program that asks and the key fingerprint.
  A program running as the same user could still ask for a signature and
  trick the user into accepting; check the program name in the question.
  RSA keys sign only with SHA-2.
- **SSH terminal:** the host key must be accepted by the user the first
  time (SHA-256 fingerprint) and is remembered in `known_hosts.json`; a
  changed key warns of a possible attack, and the default answer is *No*.
  Passwords are not sent when a key exists. Nothing typed or shown in the
  terminal is saved to a file or a log. Remote output is rendered by a
  terminal emulator and never run.

### H. Web pages and the browser extension

The Firefox extension is a second door to the vault, so it is built so that
a hostile page, another extension or another program cannot use it.

- **Only the application opens the vault.** The extension asks the
  application through a native messaging host (a small program with no
  dependencies) and a local channel (named pipe on Windows, Unix socket
  mode 0600 in a 0700 folder on Linux). The extension never unlocks the
  vault and keeps no vault data; when the vault is locked the channel is
  closed.
- **Pairing.** Each browser has an Ed25519 key that Firefox does not let
  scripts export, and the application has its own, which the browser pins.
  A new browser is paired only after the user compares a six-digit code
  shown in both and approves it in the application (5 attempts a minute, 8
  browsers at most). The session is an X25519 key exchange signed by both
  sides, with AES-256-GCM and counters; a different application key,
  a replayed or reordered message and a revoked browser are refused.
- **The address comes from the browser.** The site is read from the tab by
  the extension, never from the page; https only (http for localhost). A
  credential matches the registrable domain of the Public Suffix List
  (including private suffixes) or, if the user chose it, the exact host;
  IP addresses and localhost need the exact host. The application matches
  again before it hands over a password, and the extension checks that the
  tab did not move before it fills.
- **Secrets move only when the user chooses.** Looking up accounts returns
  no password. A fill asks the user (it can be switched off in the
  preferences); saving, updating and associating a site always ask. Hidden
  fields are never filled, and forms for new passwords are not filled with
  stored ones. A save is offered only after a real user action (`isTrusted`),
  so a script of the page cannot trigger it.
- **No oracle.** The check that tells whether a typed password is already
  stored never returns a password and is limited to 10 a minute.
- **Residual risks.** A program running as the same user can open the
  channel but cannot pair without the user approving the code. A
  compromised Firefox profile, or a malicious extension that can read the
  pages, sees what is filled into a page, as with any password manager.
  Only the top frame of a page is filled.

## 5. Metadata that is visible

| To whom | What |
|---|---|
| Anyone with the vault file or the database | Number of records, their types, which credential is in which category, which attachments belong to which credential, sizes of the encrypted blobs, update times, the vault id, the Argon2id parameters and salt. |
| The web service operator | The same, plus IP addresses, times and frequency of use, and the token hash. |
| Have I Been Pwned | The IP address and the first 5 characters of SHA-1 hashes the user chose to check, at the time of the check. |
| The project web site | The IP address and the time of a request, when the user chooses *Check for updates…*. Nothing else is sent. |

Names, descriptions, URLs, user names, passwords, icons, structure,
expiry, trash marks, field contents and attachment names are never visible.

## 6. Assumptions

- The operating system, Python, Qt and the libraries are genuine and not
  already compromised; the application is installed from a trusted source.
- The random number generator of the operating system works.
- The user keeps the master password secret and safe, and runs the
  application on a computer they control.
- The web service is run by someone the user trusts **to stay available**,
  not to keep secrets: its confidentiality does not depend on it.
- TLS and certificate authorities work as usual.

## 7. Out of scope

- A computer already compromised by malware with the same or higher
  privileges (keyloggers, screen scrapers, memory readers, debuggers).
- Physical attacks while the vault is unlocked (cold boot, DMA).
- Side channels of the CPU or of the libraries.
- Rubber-hose or legal coercion to reveal the master password.
- Loss of the master password: there is **no recovery**, by design.
- Denial of service of the web service beyond the simple rate limits (the
  hosting provider protects the network layer).
- Protection of exported plain-text files and of old backups.

## 8. Residual risks and recommendations

1. Use a long, unique master password (a passphrase of several words).
2. Keep encrypted backups in more than one place and test a restore.
3. Use full-disk encryption (BitLocker, LUKS).
4. Lock the vault when away; keep the idle lock on.
5. Keep the process protection on unless you must share the screen.
6. Treat exports as secrets and delete them.
7. Prefer a key with a passphrase for SSH, and read the name of the
   program in every agent question.
8. Keep the operating system and the application up to date.

## 9. Review checklist for each release

- Argon2id defaults still meet current guidance; parameters written to the
  header; the application checks the parameters a service presents.
- Dependencies updated and listed in `THIRD-PARTY-NOTICES.txt`; no
  dependency removed from the lock without review.
- No secret in logs, `repr`, exceptions or the configuration file.
- Tests for tampering (swapped blobs, wrong AAD, wrong version) pass.
- Service: HTTPS enforced, secrets outside the public folder, rate limits
  active, invite codes and token hashes only as hashes.
- A new external connection is added to the privacy policy first.

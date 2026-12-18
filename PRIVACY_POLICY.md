# Privacy Policy

[Português (Brasil)](PRIVACY_POLICY.pt-BR.md)

**My Secure Passwords** is a free and open-source password manager
(GPL-3.0). Last update: 18 December 2026 (version 0.1.0).

The short version: **your data stays on your computer, encrypted, and we do
not collect anything about you.** The application has no account, no
advertising, no analytics, no telemetry and no crash reporting. There are
only three optional situations in which the application talks to the Internet,
and all are described below.

## 1. Who is responsible

The project is maintained by Diego Mendes Rodrigues. Contact:
`support@mysecurepasswords.aplicativoia.online`. Web site:
<https://mysecurepasswords.aplicativoia.online/>. Source code:
<https://github.com/DiegoMendesRodrigues/My-Secure-Passwords>.

## 2. What the application stores, and where

| What | Where | Protection |
|---|---|---|
| Your credentials, categories, attachments and saved leak reports | In your vault: a file on your computer (by default `Documents\My Secure Passwords\vault.msp`), or, if you choose, on a web service | Encrypted with AES-256-GCM; the key comes from your master password through Argon2id |
| Your master password | **Nowhere.** It is never written to a file, sent over the network or copied to the clipboard | — |
| Preferences (theme, color, language, the path of the last vault, the address of the web service, shortcuts, the Argon2id cost last seen for a service) | The settings of the application on your computer (Windows registry or a settings file in your profile on Linux) | Not secret; no passwords |
| The access token of the web service | The credential store of your operating system (Windows Credential Manager, Linux Secret Service) | Protected by the operating system |
| SSH host keys you accepted (`known_hosts.json`) | The data folder of the application | Not secret |
| Temporary copies of attachments you open outside the application | A private temporary folder | Deleted when you lock the vault or close the application |
| Text reports of an import (names only, no passwords) | The folder of the imported file | You manage them |

The application does not send these data to us or to anyone else. We have
no servers that receive information from the application.

## 3. The optional connections

### 3.1 The web service (only if you choose it)

By default the vault is a local file and **nothing is sent anywhere**. If
you choose *Use the web service…*, the application sends your vault to the
service whose address **you** typed: a small program that you or someone you
trust runs on a web server (see `docs/INSTALL-SERVER.md`). We, the authors
of the application, do not run a service for you and receive nothing.

What the service receives:

- the **encrypted** vault header and the **encrypted** records. It cannot
  read them: your master password and your keys never leave your computer;
- the type, parent, depth, version and update time of each record, which
  are not encrypted, and the size of each encrypted record;
- the **SHA-256 hash of your access token** (never the token itself in
  storage), and the token in a request header each time you use the vault;
- the **IP address** and the time of each request, which the operator of the
  service may see. The service keeps counters for abuse control (request
  limits) as hashes, not as readable addresses.

Who the operator is, how long they keep logs and what the hosting company
records are matters between you and them. Read the policy of your service.
The application connects only over HTTPS (plain HTTP only to your own
computer).

### 3.2 The leak check (only when you ask for it)

*Tools > Leak check…* compares your passwords with the list of passwords
that appeared in data leaks, kept by **Have I Been Pwned** (HIBP, operated by
Troy Hunt), through its public "Pwned Passwords" range service
(`https://api.pwnedpasswords.com/range/…`). It never runs by itself: the
application tells you what will happen and **asks your approval every
time**.

How it protects your passwords (k-anonymity):

1. For each password the application calculates the SHA-1 hash on your
   computer.
2. It sends **only the first 5 characters** of that hash (for example
   `21BD1`) over HTTPS. A prefix matches hundreds of unrelated passwords, so
   the service cannot tell which one is yours. The request asks for padding
   (`Add-Padding`), so that the answers have a similar size and their length
   does not hint at your prefix.
3. The service answers with every hash suffix of that prefix, and the
   **comparison is made on your computer**. The rest of the hash, the
   password, the user name, the site and the name of the credential are
   never sent.
4. Credentials whose passwords share a prefix are checked with one request.
   The request has a generic `User-Agent` (only the name of the
   application, with no version, user name or system information).

What HIBP and the networks in between can see: **your IP address, the time of
the request and the 5-character prefixes**. Nothing else. Read the policy of
HIBP at <https://haveibeenpwned.com/Privacy>. You can decline the check
and nothing is sent.

The **report** of a check (the names of the credentials found, their user
names, structure and how many times the password appeared; never a password
or a hash) stays **in your vault as an encrypted record**, so you can read
it again. You can open or delete each report in *Tools > Saved leak
reports…*. If the vault is on a web service, the encrypted report is kept
there with the rest of the vault, unreadable to the operator.

### 3.3 The Firefox extension (only on your computer)

If you install the Firefox extension, it talks **only to the application on
the same computer**, through the native messaging of Firefox and a channel
that only your user can open. It makes **no network request** of its own
and sends nothing to us or to anyone else. It asks Firefox for these
permissions: `nativeMessaging` (to reach the application), `storage` (to
remember the application it is paired with) and access to web pages (to find
the login form and fill it). It keeps no copy of your vault: the credentials
go to a page only when you choose them, after the application checked the
address of the page. What you type in a login form is held in memory for
at most two minutes, only to offer to save it, and is then discarded. The
extension keeps a key of its own in the browser and the application keeps
a list of the paired browsers in the credential store of your operating
system; "Disconnect" removes both.

### 3.4 The update check (only when you ask for it)

*Help > Check for updates…* asks our web site which version is the latest:
one `GET` request over HTTPS to
`https://mysecurepasswords.aplicativoia.online/version.php`. It never runs by
itself: it starts only when you choose that menu item.

The request carries **nothing about you**: no vault, credential, user name,
language, installed version or system information, and no cookie. It has a
generic `User-Agent` (only the name of the application). The site answers
with the number of the latest version, and the comparison is made on your
computer. If the number differs from the installed one, the application
offers a button that opens our web site in your default browser; it
downloads and installs nothing by itself.

What the web site and the networks in between can see: **your IP address and
the time of the request**, as with any visit to a web page. The site keeps
the access logs usual in web hosting (see the Privacy Policy of the web
site). You can simply not use the item and nothing is sent.

## 4. What we do not do

- No telemetry, analytics, tracking, crash reports or advertising.
- No account or sign-in with us; no e-mail address is asked for.
- No sale, rental or sharing of data. We do not have your data to share.
- No automatic update check: the application looks for a new version only
  when you choose *Help > Check for updates…* (section 3.4).
- The application does not read your clipboard, browser or other programs.
  When you copy a password it is placed in the clipboard and removed after 30
  seconds. Auto-Type types into the window you pointed at, without the
  clipboard.
- The Firefox extension never sends data over the Internet; it reaches only
  the application on your computer.
- The SSH terminal and the SSH agent connect only to the servers you
  choose. Nothing typed or shown in the terminal is stored.

## 5. Microsoft Store

If you get the application from the Microsoft Store, the Store and Windows
may collect information (such as the installation, the device and crash or
usage data that you allowed in Windows) under the privacy statement of
Microsoft. The application itself does not send these data and does not
read them.

## 6. Security

Everything sensitive is encrypted before it is stored or sent (see
`docs/vault-format.md` and `docs/THREAT_MODEL.md`). No system is perfectly
safe: if you lose your master password **nobody, including us, can recover
your data**. Make backups (*File > Back up the vault…*, encrypted with the
master password of that day).

## 7. Your rights (LGPD, GDPR and similar laws)

We hold no personal data about you, so there is nothing to access, correct
or delete on our side. Your data are in your vault: you can read, export (as
CSV or XLSX, which are **not** encrypted, so the application warns you),
move or delete them at any time, and delete the vault file to erase them.
For a web service, ask its operator to erase the vault (the application can
revoke its token). For questions about your data, write to the contact above.

## 8. Children

The application is not directed at children and collects nothing from
anyone.

## 9. Changes

If the application starts to use a new external connection or to store new
kinds of data, this policy will be updated **before** that version is
released, and the date at the top will change. The history is in the Git
repository of the project.

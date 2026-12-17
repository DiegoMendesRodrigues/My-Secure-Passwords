# Installing the web service (Hostinger shared hosting)

The web service stores encrypted vaults for the remote mode of the app. It is
plain PHP 8.3+ with MySQL, in `src/my_secure_passwords_server`. It never
receives the master password or any key: only encrypted records, the vault
header and the SHA-256 of an access token.

> Status: tested locally with SQLite. The MySQL schema has not been run on a
> real server yet, so check each step the first time.

## What you need

- A Hostinger shared hosting plan with SSH access, a domain or subdomain
  and a free SSL certificate.
- PHP 8.3 or newer with `pdo_mysql` (enabled by default).
- The files of `src/my_secure_passwords_server` from this repository.

## 1. Prepare hPanel

1. **Websites > Advanced > PHP Configuration**: choose PHP 8.3 or newer.
2. **Databases > MySQL Databases**: create a database and a user. Note the
   database name, user and password.
3. Open phpMyAdmin for that database and import `sql/schema.mysql.sql`.
4. Turn on SSL for the domain and force HTTPS.
5. **Advanced > SSH Access**: enable SSH. You need it to create invite codes.

## 2. Upload the files

Upload to `domains/<your-domain>/`, **next to** `public_html` and never inside
it, so that code and secrets are not reachable from the web:

```
domains/<your-domain>/
├── public_html/     <- only index.php and .htaccess (from public/)
├── src/             <- PHP classes
├── bin/             <- invite.php, admin-password.php
└── config.php       <- you create it (next step)
```

`index.php` looks for `src/` and `config.php` in the parent of its folder, so
this layout needs no setting. If you use another layout, set the `MSP_ROOT`
environment variable to the folder that holds `src/` and `config.php`.

Do not upload `sql/`, `config.example.php` or anything from `tests/` to
`public_html`.

## 3. Create `config.php`

Copy `config.example.php` to `domains/<your-domain>/config.php`, fill the `db`
section with the values from step 1 (host `localhost`) and set the file
permissions to 600. Keep `require_https` as `true`.

Adjust only if needed:

- `'trust_forwarded_proto' => true` when HTTPS requests are answered with
  `403 https_required` (TLS ended by a proxy).
- `'client_ip_header' => 'HTTP_X_FORWARDED_FOR'` (or the header your proxy
  sets) when every client appears with the same address; otherwise the rate
  limits apply to all users together.
- `max_attachment_bytes`: size limit of an attachment record (default
  4292608, about 4 MiB, for files of up to 3 MiB). The request limit
  `max_body_bytes` is raised on its own when it is below what that needs, so an
  old `config.php` keeps working; no database change is needed.
- `limits`: attempts and window in seconds for refused tokens and invite
  codes, requests per address and requests per vault.

Never commit `config.php`.

## 4. Check the service

```bash
curl -i -X POST https://<your-domain>/api/v1/vault.header.get
```

Expected: `401` with `{"error":"unauthorized"}`. That shows HTTPS, PHP and the
database work.

| Answer | Likely cause |
|---|---|
| `500 server_error` | `config.php` missing or wrong database data. The detail is in the PHP error log (hPanel). |
| `403 https_required` | See `trust_forwarded_proto` above. |
| `404` | The files are not in `public_html`, or `.htaccess` is missing. |

## 5. Create an invite code

**Page for the administrator (recommended).** Set the administrator password
once over SSH (32 characters with upper case, lower case, digits and special
characters; it is read from the keyboard, not from an argument, and only its
hash is stored in the database):

```bash
cd ~/domains/<your-domain>
php bin/admin-password.php
```

Then open `https://<your-domain>/new.php` (the page is in `public_html`; use
the folder of the service in the address if it is in one, for example
`/secure/new.php`), type the password and the page shows an invite code,
valid for 48 hours and for one use, to copy and send to the user. After a few
wrong passwords the page blocks the address for a while.

**By SSH.** The same kind of code, with a validity you choose:

```bash
cd ~/domains/<your-domain>
php bin/invite.php --days=7
```

The code is printed once, works once and expires after the given days (7 by
default). Only its hash is stored. If the `php` of the SSH session is older
than 8.3, call the 8.3 binary by its full path.

Creating a vault always needs an invite code, so that only people you allow
can use the service. Make a new invite for each vault you want to create, including when moving a
local vault to the service.

## 6. Connect the app

On the first screen, open the folder button > **Use the web service…**, enter
`https://<your-domain>`, tick **Create a new vault on the service** and paste
the invite code. The app creates a random access token, saves it in the
credential store of the system and shows it once: keep a copy, as you need it
(with the master password) to open the vault on another computer.

To connect an existing vault, enter the address and its token instead of an
invite. The token is saved in the credential store of the system, and the app
remembers the service: next time it opens on the same service and the token
is already filled in. After **Continue**, type the master password on the
unlock screen (for a new vault, choose it there; it cannot be recovered).

## Maintenance

- **Update**: upload the new `src/` and `public_html/index.php`; keep
  `config.php`. Apply any change of `sql/` in phpMyAdmin.
- **Backups**: back up the MySQL database (hPanel) and, in the app,
  *File > Back up the vault* for an encrypted `.mspbackup`.
- **Rotate or revoke a token**: done by the app through `token.rotate` and
  `vault.revoke`; a revoked vault keeps its data but refuses every request.
- **Security**: keep PHP updated, keep `config.php` outside `public_html`, and
  do not publish the invite codes.

The HTTP contract is in `docs/IMPLEMENTATION_PLAN.md` (Portuguese).

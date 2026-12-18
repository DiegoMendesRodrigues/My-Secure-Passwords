# Packaging

Three scripts build the packages; `.github/workflows/release.yml` runs them
when a `v*` tag is pushed and keeps the results as workflow artifacts (nothing
is published by itself).

| Step | Command | Result |
|---|---|---|
| Application | `python scripts/build_app.py` | `dist/My Secure Passwords/` (PyInstaller **onedir**) with the application and `msp-native-host` (the host of the Firefox extension, about 2 MB, standard library only) |
| Windows | `python scripts/build_msix.py` | `dist/MySecurePasswords_<version>_x64.msix` (needs the Windows SDK: `makeappx`, and `signtool` to sign) |
| Linux | `python scripts/build_linux.py` | `dist/my-secure-passwords-<version>-linux-x86_64.tar.gz` with `install.sh` and a desktop entry |
| Linux packages | `python scripts/build_linux_packages.py` | `dist/my-secure-passwords_<version>_amd64.deb` (Debian, Ubuntu, Linux Mint, MX Linux, Pop!_OS, Zorin OS) and `dist/my-secure-passwords-<version>-1.x86_64.rpm` (Fedora); needs `dpkg-deb` and `rpmbuild` |

Build on the system you package for (PyInstaller does not cross-compile), in
an environment made with `pip install ".[dev]"`.

The Firefox extension is not part of these packages: it is built with
`npm run build` (see `INSTALL.md`) and distributed by addons.mozilla.org.
The packages carry only its host, `msp-native-host`.

## Choices

* **onedir, never onefile.** Onefile unpacks itself to a temporary folder at
  every start, does not suit MSIX and is a common antivirus false positive.
* **The vault is not in the package.** The default file is
  `Documents\My Secure Passwords\vault.msp`: an MSIX package redirects the
  writes to AppData and removes them when the application is uninstalled.
* **The host is a second small program**, not the whole application:
  Firefox starts it for every connection, so it must start fast and load no
  Qt. `native_host_install.host_program` uses the `msp-native-host` that sits
  next to the application when the build is frozen.
* **Packages that load a compiled library by name** (`argon2`, `zxcvbn`) are
  collected explicitly in `scripts/msp.spec`. Python 3.15 also needs its
  `abi3t-compat` DLL, which the spec adds.

## Signing and the Microsoft Store

* The Store signs the package. Reserve the name in Partner Center and pass
  what it gives you: `--identity`, `--publisher` and `--publisher-name`
  (the defaults are placeholders that only serve to try the package).
* To install a package on your own computer it must be signed with a
  certificate that the computer trusts: `--pfx file.pfx
  --pfx-password-env VARIABLE`. Make a test certificate with
  `New-SelfSignedCertificate -Type Custom -Subject "CN=Diego Mendes Rodrigues"
  -KeyUsage DigitalSignature -CertStoreLocation Cert:\CurrentUser\My
  -TextExtension @("2.5.29.37={text}1.3.6.1.5.5.7.3.3",
  "2.5.29.19={text}")`, export it, and import the public part into
  *Trusted People*. The subject must equal `--publisher`.
* The only capability asked is `runFullTrust`.
* The package carries every tile image at five scales, the taskbar icons
  (`targetsize`, with and without plate) and a `resources.pri` made by
  `makepri` with the description in the six languages.

## Not verified yet

* **The browser integration inside an installed MSIX.** A packaged
  application writes `HKCU` into a private copy that Firefox does not see,
  and Firefox cannot start a program from the protected package folder.
  The plan is a step outside the package that registers the host, or an
  execution alias for `msp-native-host`; it needs a signed package installed
  on a real machine (spike F22.0 only proved the unpackaged path).
  Until then, the integration is supported for the unpackaged build.
* The Linux archive was written but not run here (no Linux system); CI builds
  it and starts the application offscreen.
* No package has been signed, installed or submitted to the Store.

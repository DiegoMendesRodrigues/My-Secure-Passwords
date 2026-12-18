# addons.mozilla.org: listing texts

Texts for the submission form of the Firefox extension. The summary is
limited to 250 characters; the description accepts basic formatting. Fields in
`[brackets]` are for the developer to complete.

## Fixed fields

| Field | Value |
|---|---|
| Name | My Secure Passwords |
| Add-on ID | `msp@mysecurepasswords.aplicativoia.online` |
| Category | Privacy & Security |
| License | GNU General Public License v3.0 only |
| Privacy policy | https://github.com/DiegoMendesRodrigues/My-Secure-Passwords/blob/main/PRIVACY_POLICY.md (section 3.3) |
| Support site | https://mysecurepasswords.aplicativoia.online/ |
| Support e-mail | support@mysecurepasswords.aplicativoia.online |
| Homepage | https://github.com/DiegoMendesRodrigues/My-Secure-Passwords |
| Source code to submit | No: the JavaScript is written by hand, with no build step, bundler or minifier |
| Data collection | None (`data_collection_permissions.required = ["none"]`) |
| Requires payment | No |

## Summary (up to 250 characters)

**English**
Fills your logins, saves new ones and generates passwords using the My Secure Passwords desktop app. Your vault never leaves the app; this extension keeps no copy. Requires the free desktop application.

**Português (Brasil)**
Preenche seus logins, salva os novos e gera senhas usando o aplicativo My Secure Passwords. O cofre nunca sai do aplicativo; a extensão não guarda cópia. Exige o aplicativo de computador, gratuito.

**Português (Portugal)**
Preenche os seus inícios de sessão, guarda os novos e gera palavras-passe com a aplicação My Secure Passwords. O cofre nunca sai da aplicação; a extensão não guarda cópia. Requer a aplicação de secretária, gratuita.

**Español**
Rellena tus inicios de sesión, guarda los nuevos y genera contraseñas con la aplicación My Secure Passwords. El cofre nunca sale de la aplicación; la extensión no guarda copia. Requiere la aplicación de escritorio, gratuita.

**Français**
Remplit vos identifiants, enregistre les nouveaux et génère des mots de passe avec l'application My Secure Passwords. Le coffre ne quitte jamais l'application ; l'extension n'en garde aucune copie. Nécessite l'application de bureau, gratuite.

**Deutsch**
Füllt Ihre Anmeldungen aus, speichert neue und erzeugt Passwörter mit der Anwendung My Secure Passwords. Der Tresor verlässt die Anwendung nie; die Erweiterung behält keine Kopie. Erfordert die kostenlose Desktop-Anwendung.

## Description

### English

**Important: this extension is a companion to the free My Secure Passwords desktop application. It does nothing without it.** Install and open the application, unlock your vault, and then connect Firefox.

My Secure Passwords is a free and open-source (GPL-3.0) password manager for Windows and Linux. Your credentials live in an encrypted vault (AES-256-GCM, Argon2id) on your computer, or on a web service that cannot read them. This extension lets Firefox use that vault without ever holding it.

What it does
- Finds the login form of the page and lists the accounts you have for that site, including several accounts for the same site.
- Fills the user name and the password when you choose an account (button or Ctrl+Shift+L).
- Offers to save a new login or to update a password you changed, after you log in.
- Generates strong passwords and fills the "new password" fields.
- In the application, a credential can be tied to extra sites or to one exact address.

How it protects you
- The vault stays in the desktop application. The extension keeps no copy of your data, no cache and no account; it asks the application every time.
- The connection is local only: Firefox native messaging to the application on the same computer. The extension makes no network request of its own and has no analytics or telemetry.
- A browser is paired once, after you compare a six-digit code shown in both the extension and the application. Pairings can be revoked at any time.
- The application checks the address of the site again before it releases a password, and asks you to confirm each fill (you can change this). Saving and updating always ask.
- The address comes from the browser, never from the page. Hidden fields are never filled. Only what you do (not a script of the page) can trigger an offer to save.
- When you lock the vault, the extension stops working until you unlock it.

Requirements: Firefox 130 or later; the My Secure Passwords desktop application, with Tools > Browser integration turned on.

Source code, manual and privacy policy: https://github.com/DiegoMendesRodrigues/My-Secure-Passwords

### Português (Brasil)

**Importante: esta extensão é a companheira do aplicativo de computador gratuito My Secure Passwords. Sem ele, ela não faz nada.** Instale e abra o aplicativo, desbloqueie seu cofre e depois conecte o Firefox.

O My Secure Passwords é um gerenciador de senhas gratuito e de código aberto (GPL-3.0) para Windows e Linux. Suas credenciais ficam num cofre criptografado (AES-256-GCM, Argon2id) no seu computador, ou num serviço web que não consegue lê-las. A extensão permite que o Firefox use esse cofre sem nunca guardá-lo.

O que ela faz
- Encontra o formulário de login da página e lista as contas que você tem para o site, inclusive várias contas do mesmo site.
- Preenche o usuário e a senha quando você escolhe uma conta (botão ou Ctrl+Shift+L).
- Oferece salvar um login novo ou atualizar uma senha que você trocou, depois de entrar.
- Gera senhas fortes e preenche os campos de senha nova.
- No aplicativo, uma credencial pode ser associada a outros sites ou a um endereço exato.

Como ela protege você
- O cofre fica no aplicativo. A extensão não guarda cópia dos seus dados, cache nem conta; ela pergunta ao aplicativo a cada vez.
- A conexão é só local: mensagem nativa do Firefox para o aplicativo no mesmo computador. A extensão não faz nenhuma requisição de rede e não tem análise de uso nem telemetria.
- Cada navegador é pareado uma vez, depois de você comparar um código de seis dígitos mostrado na extensão e no aplicativo. O pareamento pode ser revogado quando quiser.
- O aplicativo confere o endereço do site de novo antes de liberar uma senha e pede sua confirmação a cada preenchimento (você pode mudar isso). Salvar e atualizar sempre perguntam.
- O endereço vem do navegador, nunca da página. Campos escondidos nunca são preenchidos. Só uma ação sua (não um script da página) pode provocar a oferta de salvar.
- Ao bloquear o cofre, a extensão para de funcionar até você desbloqueá-lo.

Requisitos: Firefox 130 ou mais recente; o aplicativo My Secure Passwords, com Ferramentas > Integração com o navegador ligada.

Código-fonte, manual e política de privacidade: https://github.com/DiegoMendesRodrigues/My-Secure-Passwords

### Português (Portugal)

**Importante: esta extensão é a companheira da aplicação de secretária gratuita My Secure Passwords. Sem ela, não faz nada.** Instale e abra a aplicação, desbloqueie o seu cofre e depois ligue o Firefox.

O My Secure Passwords é um gestor de palavras-passe gratuito e de código aberto (GPL-3.0) para Windows e Linux. As suas credenciais ficam num cofre cifrado (AES-256-GCM, Argon2id) no seu computador, ou num serviço web que não consegue lê-las. A extensão permite que o Firefox use esse cofre sem nunca o guardar.

O que faz
- Encontra o formulário de início de sessão da página e lista as contas que tem para o site, incluindo várias contas do mesmo site.
- Preenche o utilizador e a palavra-passe quando escolhe uma conta (botão ou Ctrl+Shift+L).
- Propõe guardar um início de sessão novo ou atualizar uma palavra-passe que alterou, depois de entrar.
- Gera palavras-passe fortes e preenche os campos de palavra-passe nova.
- Na aplicação, uma credencial pode ser associada a outros sites ou a um endereço exato.

Como a protege
- O cofre fica na aplicação. A extensão não guarda cópia dos seus dados, cache nem conta; pergunta à aplicação de cada vez.
- A ligação é apenas local: mensagens nativas do Firefox para a aplicação no mesmo computador. A extensão não faz nenhum pedido de rede e não tem análise de utilização nem telemetria.
- Cada navegador é emparelhado uma vez, depois de comparar um código de seis dígitos mostrado na extensão e na aplicação. O emparelhamento pode ser revogado em qualquer altura.
- A aplicação verifica de novo o endereço do site antes de libertar uma palavra-passe e pede a sua confirmação em cada preenchimento (pode alterar isto). Guardar e atualizar perguntam sempre.
- O endereço vem do navegador, nunca da página. Os campos escondidos nunca são preenchidos. Só uma ação sua (não um script da página) pode provocar a proposta de guardar.
- Ao bloquear o cofre, a extensão deixa de funcionar até o desbloquear.

Requisitos: Firefox 130 ou posterior; a aplicação My Secure Passwords, com Ferramentas > Integração com o navegador ativada.

Código-fonte, manual e política de privacidade: https://github.com/DiegoMendesRodrigues/My-Secure-Passwords

### Español

**Importante: esta extensión es la compañera de la aplicación de escritorio gratuita My Secure Passwords. Sin ella, no hace nada.** Instala y abre la aplicación, desbloquea tu cofre y luego conecta Firefox.

My Secure Passwords es un gestor de contraseñas gratuito y de código abierto (GPL-3.0) para Windows y Linux. Tus credenciales viven en un cofre cifrado (AES-256-GCM, Argon2id) en tu ordenador, o en un servicio web que no puede leerlas. La extensión permite que Firefox use ese cofre sin guardarlo nunca.

Qué hace
- Encuentra el formulario de inicio de sesión de la página y lista las cuentas que tienes para ese sitio, incluidas varias cuentas del mismo sitio.
- Rellena el usuario y la contraseña cuando eliges una cuenta (botón o Ctrl+Shift+L).
- Ofrece guardar un inicio de sesión nuevo o actualizar una contraseña que cambiaste, después de entrar.
- Genera contraseñas seguras y rellena los campos de contraseña nueva.
- En la aplicación, una credencial se puede asociar a otros sitios o a una dirección exacta.

Cómo te protege
- El cofre se queda en la aplicación. La extensión no guarda copia de tus datos, caché ni cuenta; pregunta a la aplicación cada vez.
- La conexión es solo local: mensajería nativa de Firefox con la aplicación del mismo ordenador. La extensión no hace ninguna petición de red y no tiene analíticas ni telemetría.
- Cada navegador se empareja una vez, después de que compares un código de seis dígitos que muestran la extensión y la aplicación. El emparejamiento se puede revocar en cualquier momento.
- La aplicación vuelve a comprobar la dirección del sitio antes de entregar una contraseña y pide tu confirmación en cada relleno (puedes cambiarlo). Guardar y actualizar siempre preguntan.
- La dirección viene del navegador, nunca de la página. Los campos ocultos nunca se rellenan. Solo una acción tuya (no un script de la página) puede provocar la oferta de guardar.
- Al bloquear el cofre, la extensión deja de funcionar hasta que lo desbloquees.

Requisitos: Firefox 130 o posterior; la aplicación My Secure Passwords, con Herramientas > Integración con el navegador activada.

Código fuente, manual y política de privacidad: https://github.com/DiegoMendesRodrigues/My-Secure-Passwords

### Français

**Important : cette extension est la compagne de l'application de bureau gratuite My Secure Passwords. Sans elle, elle ne fait rien.** Installez et ouvrez l'application, déverrouillez votre coffre, puis connectez Firefox.

My Secure Passwords est un gestionnaire de mots de passe gratuit et libre (GPL-3.0) pour Windows et Linux. Vos identifiants vivent dans un coffre chiffré (AES-256-GCM, Argon2id) sur votre ordinateur, ou sur un service web qui ne peut pas les lire. L'extension permet à Firefox d'utiliser ce coffre sans jamais le conserver.

Ce qu'elle fait
- Trouve le formulaire de connexion de la page et liste les comptes que vous avez pour ce site, y compris plusieurs comptes pour le même site.
- Remplit l'identifiant et le mot de passe quand vous choisissez un compte (bouton ou Ctrl+Maj+L).
- Propose d'enregistrer une nouvelle connexion ou de mettre à jour un mot de passe modifié, après la connexion.
- Génère des mots de passe robustes et remplit les champs de nouveau mot de passe.
- Dans l'application, un identifiant peut être associé à d'autres sites ou à une adresse exacte.

Comment elle vous protège
- Le coffre reste dans l'application. L'extension ne garde ni copie de vos données, ni cache, ni compte ; elle interroge l'application à chaque fois.
- La connexion est uniquement locale : messagerie native de Firefox vers l'application du même ordinateur. L'extension ne fait aucune requête réseau et n'a ni analyse d'usage ni télémétrie.
- Chaque navigateur est appairé une fois, après comparaison d'un code à six chiffres affiché dans l'extension et dans l'application. L'appairage peut être révoqué à tout moment.
- L'application revérifie l'adresse du site avant de livrer un mot de passe et demande votre confirmation à chaque remplissage (modifiable). Enregistrer et mettre à jour demandent toujours.
- L'adresse vient du navigateur, jamais de la page. Les champs cachés ne sont jamais remplis. Seule une action de votre part (pas un script de la page) peut déclencher la proposition d'enregistrer.
- Quand vous verrouillez le coffre, l'extension cesse de fonctionner jusqu'au déverrouillage.

Prérequis : Firefox 130 ou plus récent ; l'application My Secure Passwords, avec Outils > Intégration au navigateur activée.

Code source, manuel et politique de confidentialité : https://github.com/DiegoMendesRodrigues/My-Secure-Passwords

### Deutsch

**Wichtig: Diese Erweiterung ist die Ergänzung zur kostenlosen Desktop-Anwendung My Secure Passwords. Ohne sie tut sie nichts.** Installieren und öffnen Sie die Anwendung, entsperren Sie Ihren Tresor und verbinden Sie dann Firefox.

My Secure Passwords ist ein kostenloser Open-Source-Passwortmanager (GPL-3.0) für Windows und Linux. Ihre Zugangsdaten liegen in einem verschlüsselten Tresor (AES-256-GCM, Argon2id) auf Ihrem Computer oder auf einem Webdienst, der sie nicht lesen kann. Die Erweiterung lässt Firefox diesen Tresor nutzen, ohne ihn je zu besitzen.

Was sie tut
- Findet das Anmeldeformular der Seite und listet Ihre Konten für diese Website auf, auch mehrere Konten derselben Website.
- Füllt Benutzername und Passwort aus, wenn Sie ein Konto wählen (Schaltfläche oder Strg+Umschalt+L).
- Bietet nach der Anmeldung an, eine neue Anmeldung zu speichern oder ein geändertes Passwort zu aktualisieren.
- Erzeugt starke Passwörter und füllt die Felder für neue Passwörter.
- In der Anwendung lässt sich ein Eintrag mit weiteren Websites oder einer genauen Adresse verknüpfen.

Wie sie Sie schützt
- Der Tresor bleibt in der Anwendung. Die Erweiterung behält keine Kopie Ihrer Daten, keinen Cache und kein Konto; sie fragt jedes Mal die Anwendung.
- Die Verbindung ist rein lokal: Native Messaging von Firefox zur Anwendung auf demselben Computer. Die Erweiterung stellt selbst keine Netzwerkanfragen und hat weder Analyse noch Telemetrie.
- Jeder Browser wird einmal gekoppelt, nachdem Sie einen sechsstelligen Code vergleichen, der in der Erweiterung und in der Anwendung angezeigt wird. Die Kopplung lässt sich jederzeit widerrufen.
- Die Anwendung prüft die Adresse der Website erneut, bevor sie ein Passwort freigibt, und fragt bei jedem Ausfüllen nach (änderbar). Speichern und Aktualisieren fragen immer.
- Die Adresse stammt vom Browser, nie von der Seite. Versteckte Felder werden nie ausgefüllt. Nur eine Handlung von Ihnen (kein Skript der Seite) kann das Angebot zum Speichern auslösen.
- Sperren Sie den Tresor, arbeitet die Erweiterung erst nach dem Entsperren wieder.

Voraussetzungen: Firefox 130 oder neuer; die Anwendung My Secure Passwords mit eingeschalteter Option Werkzeuge > Browser-Integration.

Quellcode, Handbuch und Datenschutzerklärung: https://github.com/DiegoMendesRodrigues/My-Secure-Passwords

## Developer comments (public, on the add-on page)

**English**
This add-on is the Firefox companion of the free My Secure Passwords desktop app and needs it to work.
Getting started: install the app, create or open your vault, turn on Tools > Browser integration, then click this add-on's icon and choose "Connect to the application". Compare the six-digit code in both places and allow the connection in the app.
Your vault never leaves the app. The add-on keeps no copy of your data and makes no network requests of its own.
Source code, manual, privacy policy and issue tracker: https://github.com/DiegoMendesRodrigues/My-Secure-Passwords
Support: support@mysecurepasswords.aplicativoia.online

**Português (Brasil)**
Esta extensão é a companheira, para o Firefox, do aplicativo gratuito My Secure Passwords e só funciona com ele.
Como começar: instale o aplicativo, crie ou abra seu cofre, ligue Ferramentas > Integração com o navegador, clique no ícone da extensão e escolha "Conectar ao aplicativo". Compare o código de seis dígitos nos dois lugares e permita a conexão no aplicativo.
O cofre nunca sai do aplicativo. A extensão não guarda cópia dos seus dados e não faz requisições de rede próprias.
Código-fonte, manual, política de privacidade e relato de problemas: https://github.com/DiegoMendesRodrigues/My-Secure-Passwords
Suporte: support@mysecurepasswords.aplicativoia.online

**Português (Portugal)**
Esta extensão é a companheira, para o Firefox, da aplicação gratuita My Secure Passwords e só funciona com ela.
Como começar: instale a aplicação, crie ou abra o seu cofre, ative Ferramentas > Integração com o navegador, clique no ícone da extensão e escolha "Ligar à aplicação". Compare o código de seis dígitos nos dois sítios e permita a ligação na aplicação.
O cofre nunca sai da aplicação. A extensão não guarda cópia dos seus dados e não faz pedidos de rede próprios.
Código-fonte, manual, política de privacidade e registo de problemas: https://github.com/DiegoMendesRodrigues/My-Secure-Passwords
Suporte: support@mysecurepasswords.aplicativoia.online

**Español**
Esta extensión es la compañera para Firefox de la aplicación gratuita My Secure Passwords y solo funciona con ella.
Primeros pasos: instala la aplicación, crea o abre tu cofre, activa Herramientas > Integración con el navegador, haz clic en el icono de la extensión y elige "Conectar con la aplicación". Compara el código de seis dígitos en ambos sitios y permite la conexión en la aplicación.
El cofre nunca sale de la aplicación. La extensión no guarda copia de tus datos y no hace peticiones de red propias.
Código fuente, manual, política de privacidad y seguimiento de incidencias: https://github.com/DiegoMendesRodrigues/My-Secure-Passwords
Soporte: support@mysecurepasswords.aplicativoia.online

**Français**
Cette extension est la compagne pour Firefox de l'application gratuite My Secure Passwords et ne fonctionne qu'avec elle.
Pour commencer : installez l'application, créez ou ouvrez votre coffre, activez Outils > Intégration au navigateur, cliquez sur l'icône de l'extension et choisissez « Se connecter à l'application ». Comparez le code à six chiffres aux deux endroits et autorisez la connexion dans l'application.
Le coffre ne quitte jamais l'application. L'extension ne garde aucune copie de vos données et ne fait aucune requête réseau de son côté.
Code source, manuel, politique de confidentialité et suivi des problèmes : https://github.com/DiegoMendesRodrigues/My-Secure-Passwords
Assistance : support@mysecurepasswords.aplicativoia.online

**Deutsch**
Diese Erweiterung ist die Firefox-Ergänzung zur kostenlosen Anwendung My Secure Passwords und funktioniert nur mit ihr.
So geht's: Installieren Sie die Anwendung, erstellen oder öffnen Sie Ihren Tresor, schalten Sie Werkzeuge > Browser-Integration ein, klicken Sie auf das Symbol der Erweiterung und wählen Sie „Mit der Anwendung verbinden“. Vergleichen Sie den sechsstelligen Code an beiden Stellen und erlauben Sie die Verbindung in der Anwendung.
Der Tresor verlässt die Anwendung nie. Die Erweiterung behält keine Kopie Ihrer Daten und stellt selbst keine Netzwerkanfragen.
Quellcode, Handbuch, Datenschutzerklärung und Fehlerverfolgung: https://github.com/DiegoMendesRodrigues/My-Secure-Passwords
Support: support@mysecurepasswords.aplicativoia.online

## Tags (optional, at most 20; they are not translated)

password manager, passwords, password, autofill, login, credentials, security, privacy, encryption, aes-256, vault, password generator, open source, offline, local, desktop app, native messaging, gpl, sign in, autofill passwords

Category: **Privacy & Security** (add **Productivity** as the second one if the form allows two).

## Notes to the reviewer (English, paste in "Notes to Reviewer"; limit 3000 characters)

```
Companion of the free, open-source (GPL-3.0) desktop password manager "My Secure Passwords". The vault stays in the desktop app. The extension finds login forms, asks the app for the credentials of the current site, fills them, offers to save/update a login and can generate a password. It makes NO network request of its own and has no telemetry (data_collection_permissions: none). It does nothing without the app.

CHANNEL: only Firefox native messaging (connectNative) to a small native host ("my_secure_passwords", registered by the desktop app), which relays to the app on the same computer through a named pipe or Unix socket that only the current user can open. Ed25519 identity keys (WebCrypto, non-extractable, IndexedDB), X25519, HKDF-SHA256, AES-256-GCM. A browser is paired only after the user compares a six-digit code shown in both the extension and the app (lib/session.js, lib/bridge.js).

PERMISSIONS
- nativeMessaging: the only channel to the app.
- storage: keeps only the pinned public key of the paired app. No credentials are ever stored.
- https://*/*, http://localhost/*, http://127.0.0.1/*: content scripts must run on any site to find and fill login forms. They only read form fields and message this extension's background; nothing goes to the page or a server.

SECURITY
- The site comes from the tab URL in the background script, never from the page. The app matches it again before releasing a password, and the background checks the tab did not navigate before filling.
- Hidden fields are never filled. Messages that fill or save are accepted only from the extension's own popup; the content script reports only events with isTrusted true.
- No eval, no remote code, no innerHTML with page data. The JavaScript is hand-written, unminified, no build step: the ZIP is the source.
- A password typed in a submitted form is kept in memory at most 2 minutes, only to offer Save/Update.

HOW TO TEST (needs the app)
1. Install the app (https://github.com/DiegoMendesRodrigues/My-Secure-Passwords, INSTALL.md). [Developer: add a build link and a test vault + password.]
2. Create a vault and a credential whose URL is a test page.
3. Tools > Browser integration > turn on and install the connection files.
4. In Firefox: extension icon > "Connect to the application"; compare the code and allow it in the app.
5. Open the test page: the popup lists the account; choosing it fills the form (the app asks to confirm).
scripts/firefox_e2e.py runs this flow (pair, fill, update, generate, save) in a headless Firefox.

Contact: support@mysecurepasswords.aplicativoia.online
```

## Screenshots (Firefox window with a local test page)

Take them at 1280x800 with the light theme; use a fake vault and the test page only.

1. The popup right after clicking the icon on a login page: the list with two accounts for the same site.
2. The pairing step: the popup showing the six-digit code next to the application's pairing window with the same code.
3. The login form filled, with the application's confirmation window.
4. The "Save the login ... ?" offer in the popup after logging in, with the `!` badge on the icon.
5. The generator: a generated password with its strength, and the new-password fields filled.
6. The application's Tools > Browser integration window (shows that the user controls the paired browsers).

Alt text for each: describe what is shown in one sentence, in English.

## Version notes (first release)

First release: fill logins, save and update credentials, generate passwords, and pair with the My Secure Passwords desktop application.

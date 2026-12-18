# Instalação a partir do código-fonte

[English](INSTALL.md)

É preciso ter o Git e o Python 3.12 a 3.15.

## Windows 11 (PowerShell)

```powershell
git clone https://github.com/DiegoMendesRodrigues/My-Secure-Passwords.git
cd My-Secure-Passwords
python -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[dev]"
.venv\Scripts\python.exe -m my_secure_passwords
```

## Linux

```bash
git clone https://github.com/DiegoMendesRodrigues/My-Secure-Passwords.git
cd My-Secure-Passwords
python3 -m venv .venv
.venv/bin/python -m pip install -e ".[dev]"
.venv/bin/python -m my_secure_passwords
```

O Qt pode precisar de bibliotecas do sistema (no Debian e no Ubuntu,
`libegl1`, `libgl1`, `libxkbcommon-x11-0` e `libxcb-cursor0`). Os testes
automatizados rodam no Ubuntu 22.04; a interface ainda não foi conferida
manualmente no Linux.

O Auto-Type precisa de uma sessão X11 e do pacote `xdotool` (`sudo apt install
xdotool`); no Wayland ele fica desligado.

## Extensão do Firefox

O que ela faz: [docs/BROWSER_EXTENSION.pt-BR.md](docs/BROWSER_EXTENSION.pt-BR.md).
Exige o **Firefox 130 ou mais recente** e o aplicativo de computador (sem ele a
extensão não faz nada).

### 1. Obter a extensão

* **Pelo addons.mozilla.org:** o envio está em andamento; quando for aprovado,
  o link estará no README.
* **A partir deste repositório:** baixe o código (`git clone`, ou *Code >
  Download ZIP*) e compile como no passo 3. O workflow *Release build* do
  GitHub Actions gera os pacotes do aplicativo, não o da extensão.
* **Versões sem assinatura só carregam de forma temporária** no Firefox comum
  (até ele ser fechado); o uso permanente exige a versão assinada do
  addons.mozilla.org, ou o Firefox Developer Edition / Nightly com
  `xpinstall.signatures.required` em `false` no `about:config`.

### 2. Instalar os arquivos de conexão e conectar

1. Instale e abra o aplicativo e desbloqueie o cofre. Em **Ferramentas >
   Integração com o navegador** ligue a integração e aperte **Instalar**
   (Windows: uma chave em `HKCU`; Linux: um arquivo em
   `~/.mozilla/native-messaging-hosts`). O Firefox em Snap ou Flatpak só
   alcança o aplicativo pelo portal da área de trabalho e pode não funcionar.
2. Carregue a extensão: no Firefox abra `about:debugging#/runtime/this-firefox`
   > *Carregar extensão temporária* e escolha
   `src/my_secure_passwords_firefox/manifest.json` (ou o ZIP do passo 3).
3. Clique no ícone da extensão, escolha *Conectar ao aplicativo*, compare o
   código de seis dígitos com o do aplicativo e permita lá.
4. Abra uma página com formulário de login: o ícone lista suas contas do site.

### 3. Compilar a extensão

É preciso o Node.js (testado com a versão 24).

```bash
cd src/my_secure_passwords_firefox
npm install          # só as ferramentas de teste e de empacotamento
npm run build        # gera dist/firefox/my_secure_passwords-<versão>.zip
npm run lint         # web-ext lint: esperados 0 erros e 0 avisos
```

A extensão é JavaScript puro, sem empacotador: o ZIP tem os mesmos arquivos da
pasta. Para testar num perfil limpo do Firefox enquanto edita:

```bash
npx web-ext run --source-dir . --firefox-profile <pasta vazia>
```

### 4. Testar a extensão

```bash
# JavaScript: formulários e protocolo (jsdom), em src/my_secure_passwords_firefox
npm test
# O protocolo em JavaScript contra o servidor Python (raiz do projeto, venv ativo)
python -m pytest tests/test_js_interop.py tests/test_browser_bridge.py tests/test_native_host.py
# Um Firefox real e invisível com a extensão, um cofre descartável e uma
# página local: pareia, lista, preenche, atualiza, gera e salva (feche o app)
python scripts/firefox_e2e.py
```

O `scripts/firefox_e2e.py` precisa do Firefox instalado (defina `FIREFOX` com o
caminho do `firefox.exe` se não estiver na pasta padrão). Ele registra a
conexão para o teste e a remove no final.

## Gerar os pacotes

`python scripts/build_app.py` gera a pasta do aplicativo; depois
`scripts/build_msix.py` (Windows) ou `scripts/build_linux.py` (Linux) a
empacotam. Veja `docs/PACKAGING.md`.

## Desenvolvimento

| Tarefa | Comando (dentro do ambiente virtual) |
|---|---|
| Testes | `python -m pytest` |
| Estilo | `ruff check .` e `ruff format --check .` |
| Recompilar ícones e estilos | `python scripts/build_resources.py` |
| Atualizar traduções | `python scripts/i18n.py` |
| Gerar de novo o ícone do app | `python scripts/make_app_icon.py` |

Faça o commit de `ui/resources_rc.py` depois de recompilar os recursos.

Os testes do serviço web (`src/my_secure_passwords_server`) executam o código
PHP com SQLite; precisam do PHP 8.3 ou superior com a extensão `pdo_sqlite` no
`PATH` e são pulados sem ele. Para instalar o próprio serviço, veja
[docs/INSTALL-SERVER.pt-BR.md](docs/INSTALL-SERVER.pt-BR.md).

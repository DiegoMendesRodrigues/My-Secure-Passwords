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

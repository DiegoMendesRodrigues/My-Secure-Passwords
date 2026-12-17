# My Secure Passwords

[English](README.md)

Gerenciador de senhas para Windows 11 e Linux. As credenciais ficam em um
arquivo de cofre cifrado, que só a sua senha mestra abre.

**Situação: em desenvolvimento.** Ainda não há instaladores; veja o
[INSTALL.pt-BR.md](INSTALL.pt-BR.md) para executar a partir do código-fonte.

## Recursos

- Categorias, com um nível de subcategorias.
- Credenciais com nome, descrição, URL, usuário, senha e um entre 81 ícones.
- Gerador de senhas (8 a 32 caracteres) e nota de força de 0 a 10.
- Botões de copiar com confirmação rápida; a área de transferência é limpa
  após 30 segundos e, no Windows, fica fora do histórico.
- O cofre é bloqueado após 3 minutos sem atividade (`Ctrl+L` bloqueia na
  hora).
- Tema claro e escuro, conforme o sistema operacional.
- Inglês, português do Brasil e espanhol, conforme o idioma do sistema.
- Importação e exportação de credenciais em CSV e XLSX (menu Arquivo). Os
  arquivos exportados têm as senhas em texto claro, por isso o programa pede
  confirmação.
- Backup cifrado do cofre inteiro (`.mspbackup`), restaurado pelo botão de
  pasta da primeira tela em um novo arquivo de cofre.

## Segurança

- Cada registro é cifrado com AES-256-GCM; ficam em claro apenas os
  identificadores, o tipo, o pai, o nível, a versão e a data de alteração.
- A senha mestra é transformada em chave com Argon2id e nunca é gravada.
  **Ela não pode ser recuperada**: se você a esquecer, o cofre estará
  perdido.
- O formato está descrito em [docs/vault-format.md](docs/vault-format.md).

O projeto não passou por auditoria de segurança independente.

## O arquivo do cofre

O padrão é `Documentos/My Secure Passwords/vault.msp`. O botão de pasta da
primeira tela abre outro arquivo ou cria um novo. Use
*Arquivo > Fazer backup do cofre* para um backup cifrado.

## Ainda não disponível

Serviço web e armazenamento remoto, instaladores e o pacote da Microsoft
Store. A ordem do trabalho está em
[docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md).

## Links e licença

Site: <https://mysecurepasswords.aplicativoia.online/>
Contato: <support@mysecurepasswords.aplicativoia.online>

Licenciado sob a [GPL-3.0](LICENSE.md). Os componentes de terceiros estão em
[THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).

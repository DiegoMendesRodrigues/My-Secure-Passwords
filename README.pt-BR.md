<p align="center"><img src="https://img.shields.io/badge/Python-3.12+-3776AB?logo=python&logoColor=white" alt="Python"> <img src="https://img.shields.io/badge/Qt-PySide6-41CD52?logo=qt&logoColor=white" alt="Qt"> <img src="https://img.shields.io/badge/SQLite-SQLAlchemy_2.0-003B57?logo=sqlite&logoColor=white" alt="SQLite"> <img src="https://img.shields.io/badge/AES--256--GCM-cryptography-0A66C2?logo=letsencrypt&logoColor=white" alt="AES--256--GCM"> <img src="https://img.shields.io/badge/Argon2id-argon2--cffi-6E40C9?logo=keepassxc&logoColor=white" alt="Argon2id"> <img src="https://img.shields.io/badge/SSH-paramiko-000000?logo=openssh&logoColor=white" alt="SSH"> <img src="https://img.shields.io/badge/PHP-8.3-777BB4?logo=php&logoColor=white" alt="PHP"> <img src="https://img.shields.io/badge/MySQL-web_service-4479A1?logo=mysql&logoColor=white" alt="MySQL"> <img src="https://img.shields.io/badge/pytest-tests-0A9EDC?logo=pytest&logoColor=white" alt="pytest"> <img src="https://img.shields.io/badge/ruff-lint-D7FF64?logo=ruff&logoColor=black" alt="ruff"> <img src="https://img.shields.io/badge/License-GPL--3.0-blue?logo=gnu&logoColor=white" alt="License"> <img src="https://img.shields.io/badge/Windows_11-|_Linux-0078D6?logo=windows&logoColor=white" alt="Windows_11"></p>

# My Secure Passwords

[English](README.md)

Gerenciador de senhas para Windows 11 e Linux. As credenciais ficam em um
arquivo de cofre cifrado, que só a sua senha mestra abre.

**Situação: em desenvolvimento.** Os pacotes (MSIX e zip do Windows,
arquivo, `.deb` e `.rpm` do Linux) são gerados pelo workflow *Release build*
do GitHub Actions; veja o [INSTALL.pt-BR.md](INSTALL.pt-BR.md) para executar
a partir do código-fonte. A versão do Windows foi enviada à Microsoft Store e
está em certificação.

## Extensão do Firefox

<!-- Destaque: a segunda parte principal do projeto. -->
**Use seu cofre no Firefox, sem que ele saia do aplicativo.** A extensão em
[`src/my_secure_passwords_firefox`](src/my_secure_passwords_firefox):

- encontra os campos de login da página e lista suas contas para o site
  (várias contas por site);
- preenche o usuário e a senha (`Ctrl+Shift+L` ou o ícone);
- salva logins novos e atualiza senhas trocadas, depois de você entrar;
- gera senhas no navegador e preenche os campos de senha nova;
- associa credenciais a outros sites, ou a um endereço exato.

Funciona com um arquivo de cofre local ou com o serviço web, porque só o
aplicativo abre o cofre: a extensão não guarda cópia, não faz requisição de
rede própria, e um navegador só é conectado depois de você comparar um código
de seis dígitos no aplicativo. Todo salvar, atualizar e (por padrão) preencher
pergunta antes. Detalhes: [docs/BROWSER_EXTENSION.pt-BR.md](docs/BROWSER_EXTENSION.pt-BR.md);
baixar, compilar e testar: [INSTALL.pt-BR.md](INSTALL.pt-BR.md#extensão-do-firefox).

## Recursos

- Categorias, com um nível de subcategorias.
- Credenciais com nome, descrição, URL, usuário, senha e um entre 120 ícones.
- Seis tipos de informação (credenciais de acesso, informações financeiras,
  documentos e identificação pessoal, anotações seguras, licenças e
  assinaturas, infraestrutura de TI) com 34 estruturas de credencial, cada
  uma com seus próprios campos (cartões, contas bancárias, passaportes,
  chaves SSH, chaves de API, códigos de recuperação e mais).
- Extensão do Firefox: preenche logins, salva e atualiza credenciais e gera
  senhas, com o cofre ficando no aplicativo (veja acima)
- Terminal SSH integrado: *Conectar com SSH* numa credencial da estrutura
  *Chaves SSH* abre uma janela de terminal e faz o login (chave ou senha),
  conferindo a chave do servidor
- Agente SSH (desligado por padrão): atende o `ssh` e o `git` com as chaves
  das credenciais *Chaves SSH* enquanto o cofre está aberto, perguntando a
  cada uso
- Verificação de vazamentos (menu Ferramentas): compara as senhas com a lista
  do Have I Been Pwned enviando só 5 caracteres de um hash, com a sua
  aprovação, e guarda o relatório no cofre para consulta futura
- Auditoria de segurança (menu Ferramentas): senhas fracas, repetidas, antigas e
  vencidas, com uma nota geral de 0 a 100; nada é gravado.
- Auto-Type do usuário e da senha em outra janela (Windows e Linux X11) e
  proteção contra captura de tela e leitura da memória.
- Até 3 anexos de 3 MB por credencial, cifrados como o resto; ver, abrir e
  remover.
- Data de expiração opcional (credenciais vencidas aparecem em vermelho) e
  lixeira com restaurar, excluir de vez e esvaziar (*Arquivo > Lixeira*); toda exclusão pede confirmação.
- Gerador de senhas (8 a 32 caracteres) e nota de força de 0 a 10.
- Botões de copiar com confirmação rápida; a área de transferência é limpa
  após 30 segundos e, no Windows, fica fora do histórico.
- Atalhos do teclado (*Ajuda > Atalhos do teclado*), `Tab` para alternar entre
  categorias e credenciais, e ao minimizar o aplicativo vai para a bandeja do
  sistema.
- O cofre é bloqueado após 3 minutos sem atividade (`Ctrl+L` bloqueia na
  hora).
- Tema claro e escuro, conforme o sistema operacional.
- Inglês, português do Brasil, português de Portugal, espanhol, francês e
  alemão, conforme o idioma do sistema (ou o que você escolher).
- Manual do usuário nos seis idiomas, com capturas de tela (*Ajuda > Manual
  do usuário*, `F1`), com sumário e busca.
- *Arquivo > Preferências*: tema claro ou escuro, quatro cores (azul, verde,
  vermelho, cinza escuro), idioma e senha mestra; tudo fica gravado.
- Busca, ordenação por qualquer coluna e atalhos do teclado editáveis.
- Importação e exportação de credenciais em CSV e XLSX (menu Arquivo). Os
  arquivos exportados têm as senhas em texto claro, por isso o programa pede
  confirmação. Também importa as exportações de KeePass, KeePassX, 1Password,
  LastPass e outros.
- Backup cifrado do cofre inteiro (`.mspbackup`), restaurado pelo botão de
  pasta da primeira tela em um novo arquivo de cofre.

## Segurança

- Cada registro é cifrado com AES-256-GCM; ficam em claro apenas os
  identificadores, o tipo, o pai, o nível, a versão e a data de alteração.
- A senha mestra é transformada em chave com Argon2id e nunca é gravada.
  **Ela não pode ser recuperada**: se você a esquecer, o cofre estará
  perdido.
- O formato está descrito em [docs/vault-format.md](docs/vault-format.md).

O projeto não passou por auditoria de segurança independente. Veja o
[modelo de ameaças](docs/THREAT_MODEL.md) para saber o que é e o que não é
protegido, e a [política de privacidade](PRIVACY_POLICY.pt-BR.md) para saber
o que sai do seu computador (só o serviço web e a verificação de vazamentos,
ambos opcionais).

## O arquivo do cofre

O padrão é `Documentos/My Secure Passwords/vault.msp`. O botão de pasta da
primeira tela abre outro arquivo ou cria um novo. Use
*Arquivo > Fazer backup do cofre* para um backup cifrado.

## Importar de outros programas

*Arquivo > Importar credenciais* lê CSV e XLSX, e as exportações do KeePass
(XML 1.x e 2.x, CSV 1.x), KeePassX, nPassword, 1Password (`.1pux` e CSV),
1Password Pro, LastPass, Passphrase Keeper (HTML) e CodeWallet (TXT).
Qualquer outro CSV pode ser importado pela janela de mapeamento de colunas.
As exportações deste programa têm mais duas colunas, `Structure` e
`Details` (os campos da estrutura em JSON); arquivos sem elas continuam
sendo lidos, como usuário e senha de sites.

## Serviço web (armazenamento remoto)

O cofre pode ficar em um serviço web em vez de um arquivo local (botão de pasta
da primeira tela > *Usar o serviço web*). O serviço, em
`src/my_secure_passwords_server`, é PHP 8.3 puro com MySQL e guarda somente
dados cifrados: nunca recebe a senha mestra nem chave alguma. O acesso exige um
token de acesso aleatório, que o aplicativo guarda no cofre de credenciais do
sistema e lembra entre as execuções. Um cofre novo exige um código de convite
do administrador, emitido em uma página protegida por senha (`new.php`, válido
por 48 horas, uso único) ou por `php bin/invite.php`; veja
[docs/INSTALL-SERVER.pt-BR.md](docs/INSTALL-SERVER.pt-BR.md).
*Arquivo > Mover o cofre* copia um cofre entre um arquivo local e o serviço,
conferindo a cópia; o arquivo local antigo é renomeado, não apagado. A
interface HTTP está descrita em [docs/API.md](docs/API.md) (em inglês).

## Ainda não disponível

A página na Microsoft Store (o aplicativo está em certificação),
instaladores assinados e a extensão em addons.mozilla.org (envio em
andamento). A ordem do trabalho está em
[docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md).

## Links e licença

Site: <https://mysecurepasswords.aplicativoia.online/>
Contato: <support@mysecurepasswords.aplicativoia.online>

Leia o [Código de Conduta](CODE_OF_CONDUCT.pt-BR.md). Licenciado sob a
[GPL-3.0](LICENSE.md). Os componentes de terceiros estão em
[THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).

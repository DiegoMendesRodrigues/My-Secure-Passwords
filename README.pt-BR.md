# My Secure Passwords

[English](README.md)

Gerenciador de senhas para Windows 11 e Linux. As credenciais ficam em um
arquivo de cofre cifrado, que só a sua senha mestra abre.

**Situação: em desenvolvimento.** Ainda não há instaladores; veja o
[INSTALL.pt-BR.md](INSTALL.pt-BR.md) para executar a partir do código-fonte.

## Recursos

- Categorias, com um nível de subcategorias.
- Credenciais com nome, descrição, URL, usuário, senha e um entre 120 ícones.
- Seis tipos de informação (credenciais de acesso, informações financeiras,
  documentos e identificação pessoal, anotações seguras, licenças e
  assinaturas, infraestrutura de TI) com 34 estruturas de credencial, cada
  uma com seus próprios campos (cartões, contas bancárias, passaportes,
  chaves SSH, chaves de API, códigos de recuperação e mais).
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
- Inglês, português do Brasil e espanhol, conforme o idioma do sistema.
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

O projeto não passou por auditoria de segurança independente.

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
conferindo a cópia; o arquivo local antigo é renomeado, não apagado.

## Ainda não disponível

Instaladores e o pacote da Microsoft Store. A ordem do trabalho está em
[docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md).

## Links e licença

Site: <https://mysecurepasswords.aplicativoia.online/>
Contato: <support@mysecurepasswords.aplicativoia.online>

Licenciado sob a [GPL-3.0](LICENSE.md). Os componentes de terceiros estão em
[THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).

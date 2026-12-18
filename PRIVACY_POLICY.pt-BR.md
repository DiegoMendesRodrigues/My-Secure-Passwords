# Política de Privacidade

[English](PRIVACY_POLICY.md)

**My Secure Passwords** é um gerenciador de senhas gratuito e de código aberto
(GPL-3.0). Última atualização: 18 de dezembro de 2026 (versão 0.1.0).

Em resumo: **seus dados ficam no seu computador, criptografados, e não
coletamos nada sobre você.** O aplicativo não tem conta, publicidade, análise
de uso, telemetria nem relatório de falhas. Há apenas três situações
opcionais em que o aplicativo se comunica com a Internet, e todas são
descritas abaixo.

## 1. Quem é responsável

O projeto é mantido por Diego Mendes Rodrigues. Contato:
`support@mysecurepasswords.aplicativoia.online`. Site:
<https://mysecurepasswords.aplicativoia.online/>. Código-fonte:
<https://github.com/DiegoMendesRodrigues/My-Secure-Passwords>.

## 2. O que o aplicativo armazena, e onde

| O quê | Onde | Proteção |
|---|---|---|
| Suas credenciais, categorias, anexos e relatórios de vazamentos salvos | No seu cofre: um arquivo no seu computador (por padrão, `Documentos\My Secure Passwords\vault.msp`) ou, se você escolher, em um serviço web | Criptografado com AES-256-GCM; a chave vem da sua senha mestra por meio do Argon2id |
| Sua senha mestra | **Em lugar nenhum.** Ela nunca é gravada em arquivo, enviada pela rede ou copiada para a área de transferência | — |
| Preferências (tema, cor, idioma, caminho do último cofre, endereço do serviço web, atalhos e o custo do Argon2id visto por último em um serviço) | Nas configurações do aplicativo no seu computador (registro do Windows ou arquivo de configurações no seu perfil, no Linux) | Não são secretas; não contêm senhas |
| O token de acesso do serviço web | No cofre de credenciais do seu sistema operacional (Gerenciador de Credenciais do Windows, Secret Service do Linux) | Protegido pelo sistema operacional |
| Chaves de servidores SSH que você aceitou (`known_hosts.json`) | Na pasta de dados do aplicativo | Não são secretas |
| Cópias temporárias de anexos que você abre fora do aplicativo | Uma pasta temporária privada | Apagadas quando você bloqueia o cofre ou fecha o aplicativo |
| Relatórios de texto de uma importação (apenas nomes, sem senhas) | Na pasta do arquivo importado | Você gerencia |

O aplicativo não envia esses dados para nós nem para qualquer outra pessoa.
Não mantemos servidores que recebam informações do aplicativo.

## 3. As conexões opcionais

### 3.1 O serviço web (somente se você escolher)

Por padrão, o cofre é um arquivo local e **nada é enviado a lugar algum**. Se
você escolher *Usar o serviço web…*, o aplicativo envia o seu cofre para o
serviço cujo endereço **você** informou: um pequeno programa que você, ou
alguém de sua confiança, executa em um servidor web (veja
`docs/INSTALL-SERVER.md`). Nós, autores do aplicativo, não mantemos serviço
para você e não recebemos nada.

O que o serviço recebe:

- o cabeçalho **criptografado** do cofre e os registros **criptografados**.
  Ele não consegue lê-los: sua senha mestra e suas chaves nunca saem do seu
  computador;
- o tipo, o pai, a profundidade, a versão e a data de atualização de cada
  registro, que não são criptografados, e o tamanho de cada registro
  criptografado;
- o **hash SHA-256 do seu token de acesso** (nunca o próprio token armazenado),
  e o token em um cabeçalho de requisição sempre que você usa o cofre;
- o **endereço IP** e a data e hora de cada requisição, que podem ser vistos
  pelo operador do serviço. O serviço mantém contadores para controle de abuso
  (limites de requisições) em forma de hash, não como endereços legíveis.

Quem é o operador, por quanto tempo ele guarda registros e o que a
hospedagem registra são questões entre você e eles. Leia a política do seu
serviço. O aplicativo se conecta somente por HTTPS (HTTP simples apenas para o
próprio computador).

### 3.2 A verificação de vazamentos (somente quando você pedir)

*Ferramentas > Verificar vazamentos…* compara suas senhas com a lista de
senhas que apareceram em vazamentos de dados, mantida pelo **Have I Been
Pwned** (HIBP, operado por Troy Hunt), por meio do seu serviço público de
intervalos "Pwned Passwords" (`https://api.pwnedpasswords.com/range/…`). Ela
nunca é executada sozinha: o aplicativo informa o que vai acontecer e **pede
a sua aprovação a cada vez**.

Como ela protege as suas senhas (k-anonimato):

1. Para cada senha, o aplicativo calcula o hash SHA-1 no seu computador.
2. Ele envia **somente os 5 primeiros caracteres** desse hash (por exemplo,
   `21BD1`) por HTTPS. Um prefixo corresponde a centenas de senhas sem relação
   com a sua, então o serviço não consegue saber qual é a sua. A requisição
   pede preenchimento (`Add-Padding`), para que as respostas tenham tamanho
   semelhante e o comprimento delas não revele o seu prefixo.
3. O serviço responde com todos os sufixos de hash daquele prefixo, e a
   **comparação é feita no seu computador**. O restante do hash, a senha, o
   nome de usuário, o site e o nome da credencial nunca são enviados.
4. Credenciais cujas senhas compartilham um prefixo são verificadas com uma
   única requisição. A requisição usa um `User-Agent` genérico (somente o nome
   do aplicativo, sem versão, nome de usuário ou informações do sistema).

O que o HIBP e as redes intermediárias podem ver: **o seu endereço IP, a data
e hora da requisição e os prefixos de 5 caracteres**. Nada além disso. Leia a
política do HIBP em <https://haveibeenpwned.com/Privacy>. Você pode recusar a
verificação e, nesse caso, nada é enviado.

O **relatório** de uma verificação (os nomes das credenciais encontradas, os
nomes de usuário, a estrutura e quantas vezes a senha apareceu; nunca uma
senha nem um hash) fica **no seu cofre, como registro criptografado**, para
que você possa consultá-lo novamente. Você pode abrir ou excluir cada
relatório em *Ferramentas > Relatórios de vazamentos salvos…*. Se o cofre
estiver em um serviço web, o relatório criptografado fica guardado lá, junto
com o restante do cofre, ilegível para o operador.

### 3.3 A extensão do Firefox (somente no seu computador)

Se você instalar a extensão do Firefox, ela conversa **somente com o
aplicativo no mesmo computador**, pela mensagem nativa do Firefox e por um
canal que só o seu usuário consegue abrir. Ela **não faz nenhuma requisição
de rede** própria e não envia nada para nós nem para ninguém. Pede ao
Firefox estas permissões: `nativeMessaging` (para falar com o aplicativo),
`storage` (para lembrar com qual aplicativo está pareada) e acesso às páginas
da web (para achar o formulário de login e preenchê-lo). Ela não guarda
cópia do seu cofre: as credenciais vão para a página somente quando você as
escolhe, depois de o aplicativo conferir o endereço da página. O que você
digita num formulário de login fica na memória por no máximo dois minutos,
só para oferecer salvá-lo, e depois é descartado. A extensão guarda uma
chave própria no navegador e o aplicativo guarda a lista dos navegadores
pareados no cofre de credenciais do sistema; "Desconectar" remove as duas.

### 3.4 A verificação de atualizações (somente quando você pedir)

*Ajuda > Verificar por atualizações…* pergunta ao nosso site qual é a versão
mais recente: uma única requisição `GET` por HTTPS a
`https://mysecurepasswords.aplicativoia.online/version.php`. Ela nunca roda
sozinha: só começa quando você escolhe esse item de menu.

A requisição **não leva nada sobre você**: nenhum cofre, credencial, nome de
usuário, idioma, versão instalada ou informação do sistema, e nenhum cookie.
Ela tem um `User-Agent` genérico (apenas o nome do aplicativo). O site
responde com o número da versão mais recente, e a comparação é feita no seu
computador. Se o número for diferente do instalado, o aplicativo oferece um
botão que abre o nosso site no seu navegador padrão; ele não baixa nem
instala nada sozinho.

O que o site e as redes no caminho podem ver: **o seu endereço IP e a hora da
requisição**, como em qualquer visita a uma página da web. O site mantém os
registros de acesso comuns em hospedagem web (veja a Política de
Privacidade do site). Você pode simplesmente não usar o item e nada é
enviado.

## 4. O que não fazemos

- Não há telemetria, análise de uso, rastreamento, relatórios de falhas nem
  publicidade.
- Não há conta nem login conosco; não pedimos endereço de e-mail.
- Não vendemos, alugamos nem compartilhamos dados. Não temos os seus dados
  para compartilhar.
- Não há verificação automática de atualizações: o aplicativo procura uma
  nova versão somente quando você escolhe *Ajuda > Verificar por
  atualizações…* (seção 3.4).
- O aplicativo não lê a sua área de transferência, o seu navegador nem outros
  programas. Quando você copia uma senha, ela vai para a área de transferência
  e é removida após 30 segundos. O Auto-Type digita na janela que você
  escolheu, sem usar a área de transferência.
- A extensão do Firefox nunca envia dados pela Internet; ela só alcança o
  aplicativo no seu computador.
- O terminal SSH e o agente SSH se conectam somente aos servidores que você
  escolher. Nada do que é digitado ou exibido no terminal é armazenado.

## 5. Microsoft Store

Se você obtiver o aplicativo pela Microsoft Store, a Store e o Windows podem
coletar informações (como a instalação, o dispositivo e dados de falhas ou de
uso que você tenha permitido no Windows), de acordo com a declaração de
privacidade da Microsoft. O próprio aplicativo não envia esses dados nem os
lê.

## 6. Segurança

Tudo o que é sensível é criptografado antes de ser armazenado ou enviado (veja
`docs/vault-format.md` e `docs/THREAT_MODEL.md`). Nenhum sistema é
perfeitamente seguro: se você perder a sua senha mestra, **ninguém, nem
nós, consegue recuperar os seus dados**. Faça backups (*Arquivo > Fazer backup
do cofre…*, criptografado com a senha mestra vigente na data do backup).

## 7. Seus direitos (LGPD, GDPR e leis semelhantes)

Não mantemos dados pessoais sobre você, portanto não há o que acessar, corrigir
ou excluir do nosso lado. Os seus dados estão no seu cofre: você pode
consultá-los, exportá-los (em CSV ou XLSX, que **não** são criptografados, por
isso o aplicativo avisa você), movê-los ou excluí-los a qualquer momento, e
excluir o arquivo do cofre para apagá-los. Para um serviço web, peça ao
operador que apague o cofre (o aplicativo pode revogar o seu token). Para
dúvidas sobre os seus dados, escreva para o contato indicado acima.

## 8. Crianças

O aplicativo não é destinado a crianças e não coleta nada de ninguém.

## 9. Alterações

Se o aplicativo passar a usar uma nova conexão externa ou a armazenar novos
tipos de dados, esta política será atualizada **antes** que essa versão seja
lançada, e a data no topo será alterada. O histórico está no repositório Git
do projeto.

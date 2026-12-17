# Instalação do serviço web (hospedagem compartilhada da Hostinger)

O serviço web guarda cofres cifrados para o modo remoto do aplicativo. É PHP
8.3 ou superior puro, com MySQL, em `src/my_secure_passwords_server`. Ele nunca
recebe a senha mestra nem chave alguma: apenas os registros cifrados, o
cabeçalho do cofre e o SHA-256 de um token de acesso.

> Situação: testado localmente com SQLite. O esquema MySQL ainda não foi
> executado em um servidor real, então confira cada passo na primeira vez.

## O que você precisa

- Um plano de hospedagem compartilhada da Hostinger com acesso SSH, um domínio
  ou subdomínio e certificado SSL gratuito.
- PHP 8.3 ou superior com `pdo_mysql` (habilitado por padrão).
- Os arquivos de `src/my_secure_passwords_server` deste repositório.

## 1. Prepare o hPanel

1. **Sites > Avançado > Configuração do PHP**: escolha PHP 8.3 ou superior.
2. **Bancos de dados > Bancos de dados MySQL**: crie um banco e um usuário.
   Anote o nome do banco, o usuário e a senha.
3. Abra o phpMyAdmin desse banco e importe `sql/schema.mysql.sql`.
4. Ative o SSL do domínio e force o HTTPS.
5. **Avançado > Acesso SSH**: ative o SSH. Você precisa dele para gerar
   códigos de convite.

## 2. Envie os arquivos

Envie para `domains/<seu-dominio>/`, **ao lado** de `public_html` e nunca
dentro dela, para que código e segredos não fiquem acessíveis pela web:

```
domains/<seu-dominio>/
├── public_html/     <- só index.php e .htaccess (de public/)
├── src/             <- classes PHP
├── bin/             <- invite.php, admin-password.php
└── config.php       <- você cria (próximo passo)
```

O `index.php` procura `src/` e `config.php` na pasta pai da sua pasta, então
esse layout não exige configuração. Se usar outro layout, defina a variável de
ambiente `MSP_ROOT` com a pasta que contém `src/` e `config.php`.

Não envie `sql/`, `config.example.php` nem nada de `tests/` para
`public_html`.

## 3. Crie o `config.php`

Copie `config.example.php` para `domains/<seu-dominio>/config.php`, preencha a
seção `db` com os dados do passo 1 (host `localhost`) e ajuste as permissões do
arquivo para 600. Mantenha `require_https` como `true`.

Ajuste apenas se necessário:

- `'trust_forwarded_proto' => true` quando as requisições HTTPS receberem
  `403 https_required` (TLS terminado por um proxy).
- `'client_ip_header' => 'HTTP_X_FORWARDED_FOR'` (ou o cabeçalho que o seu
  proxy define) quando todos os clientes aparecerem com o mesmo endereço; do
  contrário, os limites de taxa valem para todos juntos.
- `limits`: tentativas e janela em segundos para tokens e convites recusados,
  requisições por endereço e requisições por cofre.

Nunca faça commit do `config.php`.

## 4. Verifique o serviço

```bash
curl -i -X POST https://<seu-dominio>/api/v1/vault.header.get
```

Esperado: `401` com `{"error":"unauthorized"}`. Isso mostra que HTTPS, PHP e
banco funcionam.

| Resposta | Causa provável |
|---|---|
| `500 server_error` | `config.php` ausente ou dados do banco errados. O detalhe está no log de erros do PHP (hPanel). |
| `403 https_required` | Veja `trust_forwarded_proto` acima. |
| `404` | Os arquivos não estão em `public_html`, ou falta o `.htaccess`. |

## 5. Crie um código de convite

Criar um cofre exige um código de convite, para que só as pessoas que você
autorizar usem o serviço.

**Página do administrador (recomendado).** Defina a senha do administrador uma
vez, por SSH (32 caracteres com maiúsculas, minúsculas, números e caracteres
especiais; ela é lida do teclado, não de um argumento, e só o hash dela é
guardado no banco):

```bash
cd ~/domains/<seu-dominio>
php bin/admin-password.php
```

Depois abra `https://<seu-dominio>/new.php` (use a pasta do serviço no
endereço se ele estiver em uma, por exemplo `/secure/new.php`), digite a senha
e a página mostra um código de convite, válido por 48 horas e para um único
uso, para copiar e enviar ao usuário. Após algumas senhas erradas a página
bloqueia o endereço por um tempo.

**Por SSH.** O mesmo tipo de código, com a validade que você escolher:

```bash
cd ~/domains/<seu-dominio>
php bin/invite.php --days=7
```

O código aparece uma única vez, vale uma única vez e expira após os dias
informados (7 por padrão). Só o hash dele é guardado. Se o `php` da sessão SSH
for anterior ao 8.3, chame o binário 8.3 pelo caminho completo.

Criar um cofre sempre exige um código de convite, para que só as pessoas que
você autorizar usem o serviço. Gere um convite novo para cada cofre que quiser criar, inclusive ao mover um
cofre local para o serviço.

## 6. Conecte o aplicativo

Na primeira tela, abra o botão de pasta > **Usar o serviço web…**, informe
`https://<seu-dominio>`, marque **Criar um novo cofre no serviço** e cole o
código de convite. O aplicativo cria um token de acesso aleatório, guarda no
cofre de credenciais do sistema e o mostra uma única vez: guarde uma cópia,
pois você precisa dele (junto com a senha mestra) para abrir o cofre em outro
computador.

Para conectar um cofre que já existe, informe o endereço e o token dele no
lugar de um convite. O token fica guardado no cofre de credenciais do sistema
e o aplicativo lembra do serviço: na próxima vez ele abre no mesmo serviço e o
token já vem preenchido. Depois de **Continuar**, digite a senha mestra na
tela de desbloqueio (em um cofre novo, escolha-a ali; ela não pode ser
recuperada).

## Manutenção

- **Atualizar**: envie o novo `src/` e `public_html/index.php`; mantenha o
  `config.php`. Aplique no phpMyAdmin qualquer mudança em `sql/`.
- **Backups**: faça backup do banco MySQL (hPanel) e, no aplicativo, use
  *Arquivo > Fazer backup do cofre* para um `.mspbackup` cifrado.
- **Trocar ou revogar um token**: o aplicativo faz isso por `token.rotate` e
  `vault.revoke`; um cofre revogado mantém os dados, mas recusa toda
  requisição.
- **Segurança**: mantenha o PHP atualizado, o `config.php` fora de
  `public_html` e não divulgue os códigos de convite.

O contrato HTTP está em `docs/IMPLEMENTATION_PLAN.md`.

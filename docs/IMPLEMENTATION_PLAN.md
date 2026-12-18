# Plano de implementação: My Secure Passwords

Base: `CLAUDE.md`.

## Situação em 16/12/2026

| Fases | Situação |
|---|---|
| F0 a F6 | Concluídas, no repositório, com CI em Windows e Ubuntu 22.04 |
| F7 | Concluída e no repositório |
| F8 e F9 | Implementadas; serviço PHP testado na Hostinger com MySQL (funcionando); falta o commit |
| F10 a F12 | Pendentes |
| F13 | Implementada (preferências, 4 cores, idioma, atalhos editáveis, busca, ordenação, seleção única, Enter edita); falta o commit |
| F14 | Implementada (120 ícones, expiração com linha vermelha, lixeira); falta o commit |
| F15 | Implementada (anexos: registro tipo 3, servidor, tela, cópia temporária); falta o commit |
| F16 | Concluída e commitada localmente (Auto-Type e proteção do processo) |
| F17 | Concluída e commitada (tipo de informação e estrutura de credencial com campos próprios, formulário em 2 colunas) |
| F18 | Concluída e commitada (auditoria de segurança, menu Ferramentas) |
| F19 | Implementada (verificação de vazamentos com relatório guardado no cofre, registro tipo 4; o serviço na Hostinger já foi atualizado em 17/12/2026); falta o commit |
| F20 | Retirada do plano, não será executada |
| F21 | Implementada (agente SSH: pipe no Windows, socket no Linux, confirmação a cada assinatura; terminal SSH integrado numa janela própria, com paramiko e pyte); commitada e conferida pelo desenvolvedor com servidor real, ssh e git |
| Manual | Implementado (Ajuda > Manual do usuário, F1, em en, pt_BR e es, com capturas de tela de cada idioma); aguarda conferência do desenvolvedor |
| Idiomas | Implementados pt_PT, fr e de (interface e manual), 6 idiomas no total |
| F11 | Implementada: PRIVACY_POLICY.md e CODE_OF_CONDUCT.md (en e pt-BR), docs/THREAT_MODEL.md, docs/API.md; READMEs com selos |
| F16 (detalhe) | Pedida em 17/12/2026; decisões: anexos em registros próprios, lixeira manual, Auto-Type em Windows e Linux X11 |

Decisões tomadas durante a F5 e a F6, que valem sobre o texto original das fases:

- Uma única paleta de azuis, em claro e escuro, sem seletor de cores.
- 120 ícones Lucide para categorias e credenciais, mais os ícones dos botões.
- Tela de autenticação com cabeçalho, botão de pasta (outro arquivo, novo cofre e serviço web, este desabilitado até a F9) e botão Cancelar.
- Botões com cor própria sob o mouse, pulso ao clicar e balão "Copiado" de 1 segundo à esquerda do ponteiro.
- Campos Nome, Usuário e Senha obrigatórios na tela de edição; o serviço de domínio não os exige. A importação (F7) precisa decidir o que fazer com linhas sem usuário ou senha.
- Senhas geradas sem espaços e sem `' " ` + "`" + ` ´ ^ ~ ¨ , .`; o que o usuário digita não é restringido.
- Somente endereços `http` e `https` são abertos.
- Idioma conforme o sistema por padrão; a F13 acrescentou o seletor em Preferências (e, no lugar da paleta única de azuis, 4 cores).

Importação de outros gerenciadores (pedido após a F9): `core/import_formats.py` converte cada formato na tabela padrão, de modo que a janela de mapeamento e as regras da importação valem para todos. Os formatos foram descritos a partir do código aberto do KeePass 2.x (importadores), sem amostras reais dos programas; os de CodeWallet (rótulos) e Passphrase Keeper são de melhor esforço. O PassKeeper 1.2 não grava arquivo (o KeePass o lê controlando a janela do programa) e o Any Password não tem formato documentado; para este vale o CSV com a janela de mapeamento. XML é lido sem entidades (`<!ENTITY` é recusado) e o 1PUX tem limite de tamanho. Só um CSV gerado por este aplicativo tem o prefixo de fórmula removido.

Decisões da F8 e da F9:

- O serviço identifica o cofre pelo token (cabeçalho `X-MSP-Token`, só o SHA-256 fica no servidor). `vault.create` recebe apenas o convite e o SHA-256 do token e devolve um `vault_id` interno do servidor; o cabeçalho do cofre vai depois, com `vault.header.put` (versão esperada 0). Isso faz o cofre remoto satisfazer a mesma suíte de contrato do SQLite.
- Foi acrescentada a ação `records.get`, pois o protocolo `VaultRepository` tem `get(id)`.
- `invalid_invite` (401) é o erro de convite; `token_in_use` (409) quando o hash já existe; `https_required` (403) quando `require_https` está ligado e a requisição não é HTTPS.
- O serviço aplica no servidor as mesmas regras de hierarquia, versão e tamanho (64 KiB) do arquivo local, na mesma transação. `vault.revoke` bloqueia o token e preserva os dados.
- Limites de taxa em tabela do banco: tentativas recusadas por IP, requisições por IP e por token (configuráveis em `config.php`).
- Testes do PHP: pytest contra `php -S` com SQLite (`tests/php_service.py`); a suíte de contrato roda no SQLite local e no serviço. Falta uma rodada no MySQL de homologação (F12). O CI instala PHP 8.3 com `pdo_sqlite`.
- Cliente: `httpx`, sem seguir redirecionamentos (o token não pode ir para outro endereço); HTTPS obrigatório, exceto para o próprio computador. O token fica no cofre de credenciais do sistema (`keyring`); sem um cofre utilizável, erro claro e nada em arquivo.
- A URL e o modo (local ou remoto) ficam nas configurações do usuário; os parâmetros do Argon2id da última abertura de cada serviço também, para avisar quando aumentarem.
- Migração (`core/migration.py`): copia cabeçalho e blobs sem recifrar, lê a cópia de volta e compara quantidade e hash de cada registro. O arquivo local é renomeado depois da troca, nunca apagado; a cópia remota também não é apagada ao voltar para o arquivo.
- O cofre remoto não tem cache local; cada operação consulta o serviço.

Decisões da F7:

- Importar, exportar e fazer backup ficam no menu Arquivo da janela principal; restaurar fica no botão de pasta da tela de autenticação, pois serve para quem perdeu ou danificou o cofre.
- A restauração sempre cria um arquivo de cofre novo e nunca sobrescreve um existente.
- Importação: uma janela de mapeamento associa as colunas do arquivo aos campos do aplicativo (sugestão automática pelos títulos) e deixa escolher a categoria das linhas sem categoria; um relatório em texto, sem senhas, é gravado ao lado do arquivo importado. Cada linha precisa de nome, usuário e senha (URL opcional); as demais são ignoradas e listadas. Uma credencial idêntica (categoria, nome, URL, usuário e senha) a uma que já existe é ignorada, então importar o mesmo arquivo de novo não duplica. Linhas sem categoria (com ou sem subcategoria) vão para a categoria escolhida na janela, por padrão 'Importadas'; categorias ausentes são criadas com ícone de pasta e as credenciais recebem o ícone de chave.
- O arquivo exportado em CSV leva BOM UTF-8 (para o Excel) e, onde o sistema permite, só o dono o lê.
- Limites de importação: 32 MiB e 100 mil linhas; o XLSX lê só a primeira planilha.
- O CSV não exporta os ícones nem categorias vazias.

## Ambiente

- Máquina de desenvolvimento: Python 3.15.2, PHP 8.4.28, Git 2.56, gh 2.106, sem Composer.
- Segundo a consulta ao PyPI, PySide6, argon2-cffi, cryptography, SQLAlchemy, PyInstaller, zxcvbn, openpyxl e keyring suportam o Python 3.15.
- CI testa Python 3.12 (mínimo da especificação) e 3.15. Os pacotes finais são gerados com 3.15.
- Antes de publicar, confirmar no painel da Hostinger que o site usa PHP 8.3 ou 8.4.

## Formato criptográfico (fechar na Fase 1)

**Identificadores:** UUID v4 gerado pelo cliente (16 bytes), para registros e para o cofre (`vault_id`). O AAD precisa do id antes da gravação.

**Cabeçalho do cofre** (binário, ordem fixa):

- `magic` = `MSPV`, `format_version` (u16) = 1, `vault_id`.
- `kdf_id` = 1 (Argon2id), `m_kib` (u32), `t` (u32), `p` (u8), `salt` (16 bytes).
- `wrapped_dek` = nonce (12) ‖ AES-256-GCM(KEK, DEK) ‖ tag (16). AAD = `"MSP-DEK\x01"` ‖ `vault_id` ‖ parâmetros do KDF.
- Senha mestra errada é detectada pela falha da tag ao abrir a DEK.

**Argon2id:** m = 256 MiB, t = 10, p = 4 (cerca de 0,5 s na máquina de desenvolvimento), aceitando m de 64 a 512 MiB e t de 3 a 20. O formato definitivo, com os ajustes da revisão da Fase 1, está em `docs/vault-format.md`, que prevalece sobre o resumo abaixo.

**Registro:** nonce (12, novo a cada gravação) ‖ AES-256-GCM(DEK, JSON UTF-8) ‖ tag.

- Categoria: `{v, name, icon}`. Credencial: `{v, name, description, url, username, password, icon}`.
- AAD de tamanho fixo: `"MSP-REC\x01"` ‖ `vault_id` ‖ tipo (1 = categoria, 2 = credencial) ‖ `id` ‖ indicador de pai ‖ `parent_id` (zeros se nulo).
- O `vault_id` no AAD impede copiar um registro de outro cofre.
- `depth` e `version` ficam fora do AAD. O cliente confere `depth` contra a hierarquia decifrada.

**Backup cifrado** (`.mspbackup`): `magic` `MSPB`, versão, cabeçalho do cofre, data e os registros ainda cifrados, compactados e cifrados de novo com uma chave derivada da DEK (HKDF-SHA256). O cabeçalho do backup inteiro é o AAD. A restauração pede a senha mestra da época do backup.

Vetores de teste em `tests/vectors/`, formato documentado em `docs/vault-format.md`.

## Interface de repositório

`core/repository.py` define o protocolo `VaultRepository`, implementado por `SqliteRepository` (SQLAlchemy) e `RemoteRepository` (HTTPS):

- `get_header()`, `put_header(header, expected_version)`
- `list_records()`, `get(id)`, `upsert(record, expected_version)`, `delete(id, expected_version)`, `close()`
- Erros: `ConflictError`, `NotFoundError`, `AuthError`, `RateLimitedError`, `IntegrityError`.

As regras de negócio (2 níveis, exclusão só de categoria vazia, duplicação) ficam em `core/vault_service.py`. A mesma suíte de testes roda contra as duas implementações.

## Contrato HTTP

`POST https://<host>/api/v1/<ação>`, JSON na ida e na volta, token no cabeçalho `X-MSP-Token`.

| Ação | Entrada | Saída |
|---|---|---|
| `vault.create` | código de convite, SHA-256 do token | `vault_id` |
| `vault.header.get` | | cabeçalho, versão |
| `vault.header.put` | cabeçalho, versão esperada | nova versão |
| `records.list` | cursor, limite (até 500) | itens, próximo cursor |
| `records.get` | id | registro |
| `records.put` | registro, versão esperada (0 = criar) | registro gravado (com versão e data) |
| `records.delete` | id, versão esperada | ok |
| `token.rotate` | SHA-256 do novo token | ok |
| `vault.revoke` | | ok |

- Respostas: 400 (validação), 401 (token), 404, 409 (conflito, com a versão atual), 413 (registro acima de 64 KiB), 429 (com `Retry-After`).
- O serviço também valida a hierarquia e a exclusão, pois esses campos estão em claro.
- Limite de tentativas por IP e por token em tabela MySQL.
- Convites de uso único com validade, gerados por `bin/invite.php` via SSH ou pela página `public/new.php` (senha do administrador de 32 caracteres, guardada como hash na tabela `admin` e definida por `bin/admin-password.php`; convite válido por 48 horas, exibido uma vez; CSRF, limite de tentativas e HTTPS).
- Em `public_html` ficam só `index.php` e `.htaccess` (HTTPS e HSTS). Código e `config.php` ficam fora.

## Fases

| Fase | Entregas | Pronto quando | Modelo |
|---|---|---|---|
| F0 Base | Git, estrutura de pastas, `pyproject.toml`, `requirements.txt`, `.gitignore`, `LICENSE.md`, `main.py` mínimo, CI (Windows e Ubuntu 22.04), repositório no GitHub | CI verde e o app abre uma janela vazia | Haiku |
| F1 Criptografia | `core/crypto.py`, `core/vault_format.py`, documento do formato | Vetores passam; alterar tipo, id, pai ou cofre faz a abertura falhar; piso do Argon2id aplicado | Sonnet, revisão do Opus |
| F2 Domínio e SQLite | `models/`, `core/repository.py`, `models/sqlite_repository.py`, `core/vault_service.py` (CRUD, mover, duplicar, trocar senha mestra) | Suíte de contrato e regras de hierarquia passam | Sonnet; Haiku nos modelos e fixtures |
| F3 Gerador e força | `core/password_generator.py`, `core/strength.py` (nota 0 a 10 a partir de `guesses_log10` do zxcvbn) | Testes de limites (8 e 32), classes de caracteres e faixas de nota | Haiku; Sonnet define a fórmula |
| F4 Sessão | `core/session.py` (bloqueio após 3 min), `utils/clipboard.py` (limpa em 30 s se o conteúdo ainda for o copiado, e fica fora do histórico da área de transferência do Windows) | Testes com relógio simulado | Sonnet |
| F5 Interface | Desbloqueio e criação do cofre (com aviso de que não há recuperação de senha), janela principal, diálogos, menus, duplo clique, barra de força, 81 ícones Lucide, temas claro e escuro | Testes pytest-qt cobrem os fluxos e a troca de tema | Sonnet na janela e viewmodels; Haiku em QSS, `.qrc` e diálogos simples |
| F6 Idiomas | `tr()`, arquivos `.ts`/`.qm` em en, pt_BR e es, `scripts/i18n.py` | Teste falha se houver texto sem tradução | Haiku |
| F7 Importar, exportar, backup | `core/io_csv_xlsx.py`, `core/backup.py`, aviso de texto claro com confirmação | Ida e volta preserva as senhas exatamente; fórmulas neutralizadas; backup adulterado é recusado | Sonnet; Haiku no mapeamento de colunas |
| F8 Serviço PHP | `public/index.php`, `src/`, `sql/schema.mysql.sql`, `bin/invite.php`, `bin/admin-password.php`, `public/new.php`, `config.example.php` (PSR-12 sugerido) | Testes de contrato passam | Sonnet em autenticação, versão e limite; Haiku no resto |
| F9 Modo remoto | `models/remote_repository.py`, `core/credential_store.py`, conexão a um cofre existente por URL e token, migração local ⇄ remoto, aviso se o servidor apresentar parâmetros do Argon2id maiores que os da última abertura | Contrato passa no remoto; migração testada nos dois sentidos | Sonnet |
| F10 Pacotes | PyInstaller onedir, MSIX (`AppxManifest.xml`, `makeappx`), pacote Linux | CI gera os artefatos em tags e o app empacotado abre | Sonnet no MSIX; Haiku nos scripts |
| F11 Documentos | READMEs, INSTALLs (com o deploy na Hostinger), política de privacidade, código de conduta, avisos de terceiros, modelo de ameaças, API | Documentos revisados | Haiku |
| F12 Release | Revisão de segurança, teste da API em ambiente de homologação, publicação na Store | Achados resolvidos | Opus e Sonnet |
| F13 Preferências e interface | Menu Arquivo > Preferências (tema claro/escuro, 4 cores: azul, verde, vermelho, cinza escuro, idioma, alterar senha mestra; tudo gravado e aplicado), botão de senha mestra sai da barra, Sobre ajustado, primeira categoria selecionada, Tab, Alt+A e Alt+H, atalhos editáveis, busca, ordenação por coluna e categorias e credenciais sempre em ordem crescente | Testes de interface; preferências voltam ao reabrir | Sonnet; Haiku nos testes |
| F14 Credencial e lixeira | Data e hora de expiração (credencial expirada em vermelho), lixeira de categorias e credenciais (restaurar ou excluir de vez, sem limpeza automática), mais 39 ícones Lucide (total 120), baixados do repositório do Lucide (ISC) | Testes de domínio e de interface; formato compatível com cofres antigos | Sonnet; Haiku nos testes |
| F15 Anexos | Até 3 anexos de até 3 MB por credencial, cada um um registro cifrado à parte (AAD liga à credencial); ver, abrir e excluir; formato do cofre com versão nova, limite do serviço web só para esse tipo de registro (cerca de 4 MB), backup, importação e migração | Ida e volta, adulteração detectada, cofres antigos abrem | Sonnet em formato e serviço; Haiku nos testes |
| F16 Auto-Type e proteção | Auto-Type (Windows com SendInput; Linux em X11; Wayland desabilitado com aviso), proteção contra captura de tela e de memória do processo (Windows: exclusão da captura e endurecimento do processo; Linux: sem despejo de memória) | Testes com simulação; limites documentados | Sonnet |
| F17 Tipos e estruturas | 6 tipos de informação e 34 estruturas de credencial (core/structures.py), cada uma com seus campos; só `kind` e `fields` entram no registro cifrado (formato 1, chaves opcionais); URL, usuário e senha seguem nos seus campos; lista com a coluna Estrutura; importação/exportação com as colunas Structure e Details; formulário em 2 colunas, linhas 2 px mais baixas, anexos mais compactos |

**CSV e fórmulas:** células iniciadas por `=`, `+`, `-`, `@`, tabulação ou retorno são prefixadas com `'` na exportação em CSV. Na importação de um arquivo gerado pelo app, o prefixo é removido, porque uma senha pode começar com esses caracteres. No XLSX, gravar como texto, sem prefixo e nunca como fórmula.

**Migração local ⇄ remoto:** copia o cabeçalho e os registros sem recifrar, confere quantidade e hash de cada um e só então troca o modo. O arquivo local é renomeado, não apagado.

## Plano das fases 18 a 21 (pedido em 17/12/2026; nada implementado)

Ordem sugerida: F18, F19, F21. A F20 (gerador de frases-senha) foi retirada do plano em 17/12/2026 e não será executada; a F21 mantém o seu número. Cada fase segue o fluxo de sempre (código, traduções, documentos, testes pelo Haiku, suíte, conferência do desenvolvedor, só então commit).

### F18 Auditoria de segurança

- **Escopo:** credenciais fora da lixeira cuja estrutura tem o campo `password` (`structures.field_keys`). Anotações, documentos e cartões não entram.
- **Achados (tudo em memória, nada é gravado):**
  - *Fraca:* nota do zxcvbn (`strength.password_score`, 0 a 10) abaixo de 5 (limites fixos na primeira versão: fraca abaixo de 5, antiga após 365 dias, a vencer em 30 dias; ajustáveis só pelo código), usando nome, usuário e URL como dicas.
  - *Repetida:* a mesma senha em mais de uma credencial; agrupar por HMAC-SHA-256 da senha com uma chave aleatória do processo, para não manter senhas em claro em estruturas extras. Na nota, conta 0,8 por credencial além da primeira de cada grupo (ajuste feito na implementação).
  - *Antiga:* senha sem troca há mais de N dias (padrão 365). Hoje só existe `updated_at` (muda a cada edição, mesmo sem trocar a senha); por isso criar a chave opcional `password_changed_at` no registro cifrado (formato 1, chave opcional como `expires_at`), gravada quando a senha muda; sem ela, usar `updated_at`.
  - *Vencida ou a vencer:* usa `expires_at` (já existe); a vencer = nos próximos 30 dias.
- **Nota geral 0 a 100:** começa em 100 e desconta por achado, proporcional ao total de credenciais com senha (fraca pesa mais que antiga; repetida conta uma vez por grupo, não por credencial); faixas em texto (Excelente, Boa, Regular, Ruim). Fórmula e pesos em `core/audit.py`, documentados e testados.
- **Código:** `core/audit.py` (lógica pura, sem GUI, recebe as credenciais do `VaultService`); `ui/views/audit_dialog.py` (nota com barra, lista por achado, duplo clique abre a credencial); item em Arquivo > Auditoria de segurança.
- **Testes:** casos de cada achado, nota nas bordas, cofre vazio, lixeira ignorada, nenhuma senha no relatório nem em log.

### F19 Monitoramento de vazamentos (BreachWatch)

- **Como consulta:** API de intervalos (k-anonymity) do Have I Been Pwned, `GET https://api.pwnedpasswords.com/range/<5 primeiros caracteres do SHA-1>` com o cabeçalho `Add-Padding: true`. Só os 5 caracteres vão pela rede; a comparação do resto do hash é local. A senha, o hash completo, o nome e a URL da credencial nunca saem do computador.
- **Aprovação a cada execução:** uma janela antes de cada verificação diz o que será feito (quantas consultas, que só 5 caracteres de um hash de cada senha são enviados, o endereço consultado) e pede confirmação; sem "lembrar a escolha" e sem verificação automática ou agendada. Cancelar não faz nenhuma requisição.
- **Relatório guardado (decisão de 17/12/2026):** cada verificação é gravada no cofre como um registro cifrado próprio (tipo 4, sem pai), para o usuário consultar depois em Ferramentas > Relatórios de vazamentos salvos…, onde ele abre ou exclui cada relatório (com confirmação). O relatório tem só nomes, usuários, estrutura e a quantidade de vezes (nunca senha nem hash) e não faz parte do cadastro das credenciais. O serviço web aceita o tipo 4 (tamanho como o dos anexos) e continua sem ver o conteúdo.
- **Cuidados:** HTTPS com verificação de certificado, tempo limite, cabeçalho `User-Agent` genérico (sem nome do usuário nem versão que o identifique), no máximo uma consulta por prefixo distinto, em ordem aleatória e com pequeno intervalo; cliente `httpx` já usado pelo modo remoto. Funciona nos dois modos de armazenamento, sempre direto do aplicativo ao HIBP (nunca pelo serviço web do projeto). Erro de rede mostra mensagem clara e não marca nada como "seguro".
- **Código:** `core/breach.py` (hash, prefixo, leitura da resposta, comparação; busca injetável para os testes), `ui/views/breach_dialogs.py` (relatório e lista dos salvos); `VaultService.save_report/reports/delete_report`; itens "Verificar vazamentos…" e "Relatórios de vazamentos salvos…" no menu Ferramentas.
- **Documentos:** política de privacidade (a fase 11 já a prevê) descreve a consulta externa e o que é enviado.

### F21 Agente SSH integrado

- **Para que serve:** o aplicativo atende o protocolo do ssh-agent com as chaves das credenciais da estrutura "Chaves SSH" do cofre aberto. O cliente `ssh`, o Git e outros programas pedem a assinatura ao aplicativo; a chave privada nunca sai do processo nem vai para um arquivo.
- **Protocolo:** o mínimo do ssh-agent (draft-miller-ssh-agent): `REQUEST_IDENTITIES` (11) e `SIGN_REQUEST` (13), com Ed25519, RSA (rsa-sha2-256 e rsa-sha2-512) e ECDSA, usando `cryptography` (já é dependência) para ler a chave privada (formato OpenSSH, PEM) e assinar; a senha da chave é o campo "Frase secreta" da credencial. Sem inclusão de chaves por `ssh-add`, sem encaminhamento (forwarding), sem comandos de remoção; o resto responde `FAILURE`.
- **Canal:** no Windows, um pipe nomeado próprio (`\\.\pipe\msp-ssh-agent`), pois o `openssh-ssh-agent` do Windows já ocupa o nome padrão; o usuário aponta o cliente para ele com `IdentityAgent` no `~/.ssh/config`. No Linux, um socket Unix em `$XDG_RUNTIME_DIR` (modo 0600, pasta 0700), e o aplicativo mostra o `SSH_AUTH_SOCK` a usar. Só o mesmo usuário se conecta (ACL do pipe e permissões do socket; no Linux, conferir o uid do outro lado com `SO_PEERCRED`).
- **Segurança:** desligado por padrão; ligado em Preferências ou no menu, e só com o cofre aberto. Cada assinatura pede confirmação ao usuário (nome da credencial e do programa que pede, quando o sistema informa) com a opção "permitir por 5 minutos" (limite escolhido pelo usuário). Bloquear o cofre, fechar o aplicativo ou o limite de inatividade descarta as chaves da memória e fecha o canal. Chaves só em memória, sem log de chave nem de dados assinados; tamanho máximo de mensagem; só um cliente por vez ou poucos, com tempo limite.
- **Código:** `core/ssh_agent.py` (protocolo e chaves, sem GUI nem rede), `utils/agent_channel.py` (pipe no Windows e socket no Linux), controle e confirmação em `ui/` (ícone ou indicador na barra de status e item em Preferências). Validar chaves ao carregar: ignorar com aviso as credenciais cuja chave não puder ser lida ou exigir frase errada.
- **Testes:** protocolo com mensagens fixas e chaves de teste geradas na hora (assinatura conferida com a chave pública), recusa de mensagens inválidas, confirmação negada, bloqueio descarta chaves, canal com cliente falso. Uma conferência manual com `ssh -T` e `git` num servidor de teste, feita pelo desenvolvedor.

### Decisões a fechar antes de começar

| Assunto | Pergunta | Sugestão |
|---|---|---|
| F18 limites | Fraca abaixo de 5? Antiga após 365 dias? | Sim, ajustáveis na tela |
| F18 data da senha | Criar `password_changed_at` no registro? | Sim (chave opcional, formato 1) |
| F19 envio | Aceitar só o prefixo de 5 caracteres e o cabeçalho `Add-Padding`? | Sim, sem outra opção |
| F21 canal no Windows | Pipe próprio e `IdentityAgent`, em vez de substituir o agente do Windows? | Sim |
| F21 Pageant (PuTTY) | Atender também o protocolo do Pageant? | Fora do escopo desta fase |

## Plano da fase 22: extensão para o Mozilla Firefox (pedido em 18/12/2026; nada implementado)

### Objetivo e princípio

Uma extensão do Firefox que reconhece os formulários de login, pergunta ao aplicativo desktop quais credenciais combinam com o site e preenche usuário e senha. Também salva credenciais novas, atualiza senhas e gera senhas no navegador. **O cofre continua só no aplicativo**: a extensão nunca abre o arquivo, nunca fala com o serviço web, nunca vê a senha mestra e não guarda cópia de nada (só o par de chaves do pareamento e preferências). Os modos local e remoto funcionam sem diferença para a extensão, porque quem acessa o cofre (SQLite ou serviço web) é o aplicativo, que já faz isso.

### Arquitetura

```
Firefox
 ├─ página ── content script (acha campos, preenche; não guarda segredos)
 └─ background (script de eventos da extensão; é o único que fala com o host)
        │  Native Messaging (stdin/stdout, JSON com tamanho; connectNative)
        ▼
  msp-native-host (programa minúsculo; só repassa bytes, não decifra nada)
        │  canal local do usuário (pipe nomeado no Windows, socket Unix no Linux)
        ▼
  Aplicativo desktop (cofre aberto: SQLite ou serviço web)
```

- **Por que Native Messaging:** é o mecanismo oficial do Firefox para falar com um programa local. O manifesto do host lista `allowed_extensions` com o ID da nossa extensão, e só ela consegue iniciá-lo. Não há porta TCP aberta em `localhost`, que qualquer página poderia tentar alcançar.
- **Host:** executável pequeno (`msp-native-host`, só biblioteca padrão) incluído no pacote. O Firefox não passa argumentos ao host além do caminho do manifesto e do ID, então o executável é separado do aplicativo. Ele lê o quadro do Firefox, repassa ao canal do aplicativo e devolve a resposta. Se o aplicativo não estiver aberto, responde `app_not_running`.
- **Canal do aplicativo:** reaproveita `utils/agent_channel.py` (mesmo quadro de 4 bytes de tamanho, limite de clientes, tempo ocioso, ACL do pipe só do usuário atual, `SO_PEERCRED` no Linux), generalizado para aceitar nome do canal e tamanho máximo (hoje usa o do agente SSH). Nomes novos: `\\.\pipe\msp-browser` e `msp-browser.sock`.
- **Lado do aplicativo:** `core/browser_bridge.py` (protocolo, pareamento, correspondência e tratamento das mensagens; sem GUI nem rede) e `ui/browser_bridge_controller.py` (mesmo desenho do `ssh_agent_controller.py`: o canal roda em outra thread, a interface pergunta ao usuário por sinal Qt e a thread espera a resposta com tempo limite). Só atende com o cofre aberto.
- **Código da extensão:** `src/my_secure_passwords_firefox/` (nova pasta ao lado do serviço web), JavaScript puro em módulos ES, sem framework e sem empacotador, para manter pouca dependência externa; `web-ext` só para lint, execução e empacotamento. WebExtension Manifest V3 (no Firefox o background é um script de eventos, não service worker), `browser_specific_settings.gecko.id` fixo e `strict_min_version` conforme o suporte a X25519 no WebCrypto (conferir na fase 22.0).

### Segurança (o ponto central)

1. **Pareamento com autorização explícita.** Na primeira conexão a extensão gera um par X25519 (chave privada não extraível, guardada no IndexedDB da extensão) e pede o pareamento. O aplicativo mostra uma janela: "O Firefox quer se conectar", com um código de 6 dígitos que a extensão exibe e que o usuário confere ou digita no aplicativo (anti-sequestro do primeiro contato). Aprovado, o aplicativo guarda a chave pública, o nome e a data do dispositivo no cofre de credenciais do sistema (mesmo lugar do token do serviço web), nunca no arquivo de configuração. Em Preferências o usuário lista e revoga pareamentos.
2. **Autenticação e cifra de ponta a ponta entre extensão e aplicativo.** Toda sessão faz um aperto de mão: desafio aleatório do aplicativo, resposta assinada pela chave do pareamento e chave de sessão efêmera (ECDH + HKDF), com AES-256-GCM, contador crescente (anti-repetição) e tipo da mensagem no AAD. O host e qualquer processo que apenas alcance o canal veem só dados cifrados e não conseguem pedir nada sem a chave do pareamento.
3. **Quem decide o site é o navegador, não a página.** O endereço usado na busca vem do background (`sender.tab.url` e `sender.frameId`), nunca de texto enviado pelo content script. Exige `https` (`http` só para `localhost`), compara pelo host em forma Punycode e nunca preenche em iframe de outra origem do que a página de topo, a menos que o usuário peça e o iframe seja do mesmo domínio.
4. **Correspondência de domínio.** Por padrão o domínio registrável (eTLD+1, pela Public Suffix List) do endereço da credencial deve ser igual ao da página; a credencial pode exigir "só este host". Um domínio extra só vale se o usuário o associar (item 5). Sem correspondência não se oferece nada. Biblioteca da lista: avaliar `publicsuffix2` ou `publicsuffixlist` (conferir licença contra a GPL-3.0 e o `THIRD-PARTY-NOTICES.txt`).
5. **Associação de sites com autorização.** Credencial que o usuário quer usar em outro domínio recebe a lista opcional `sites` (chave nova e opcional no registro cifrado, formato 1; cofres antigos abrem, o serviço web não vê). A associação só nasce numa confirmação no aplicativo ("Associar accounts.exemplo.com à credencial X?") ou na tela de edição da credencial (campo "Sites associados"). A extensão nunca grava uma associação sozinha.
6. **Lista sem segredos, senha só sob pedido.** Buscar por domínio devolve só id, nome, usuário e ícone. A senha vai em outra mensagem, para uma credencial escolhida pelo usuário na extensão, e a resposta cifrada é entregue ao content script apenas no momento do preenchimento e descartada logo depois. Configuração no aplicativo: confirmar no aplicativo cada preenchimento (padrão ligado na primeira versão) ou uma vez por site e por sessão.
7. **Sem interface injetada na página na v1.** A escolha da conta fica no popup da barra de ferramentas, no menu de contexto e num atalho (`Ctrl+Shift+L`, alterável pelo Firefox). Menus desenhados dentro da página podem ser espiados ou clicados por scripts do site (clickjacking). Preencher só por gesto do usuário; preenchimento automático ao carregar fica fora (e, se vier depois, desligado por padrão). O content script dispara `input` e `change` para os frameworks, mas não expõe a senha em atributo do DOM nem em variável global.
8. **Cofre bloqueado.** A extensão não desbloqueia nada e a senha mestra nunca passa por ela. Com o cofre bloqueado ou o aplicativo fechado, o popup diz isso e oferece abrir o aplicativo; sem estado em cache que revele que existem credenciais.
9. **Bloqueio por inatividade.** Um preenchimento aprovado pelo usuário conta como atividade (reinicia os 3 minutos); listar credenciais não conta. Bloquear o cofre derruba o canal e as sessões, e a extensão volta ao estado "bloqueado".
10. **Limites de abuso.** Máximo de pedidos por minuto por sessão, tamanho máximo de mensagem, tempo limite de resposta do usuário, e nenhum registro em log de endereços, nomes, usuários ou senhas.
11. **Conteúdo do host e do manifesto.** Os arquivos são gravados na pasta de dados do aplicativo ou em Documentos (ver o risco do MSIX abaixo); o host é verificado pelo caminho absoluto, e o instalador apaga os dois quando a integração é desligada.
12. **Limite honesto (vai para o modelo de ameaças).** Malware rodando como o mesmo usuário pode ler o perfil do Firefox, a memória do navegador e o canal local. O pareamento e a cifra protegem contra processos que só alcançam o canal e contra páginas, não contra um sistema já comprometido. É o mesmo limite do agente SSH e da área de transferência.

### Protocolo (JSON, versão 1; cifrado depois do aperto de mão)

| Mensagem | Quem envia | Efeito |
|---|---|---|
| `hello`, `pair`, `pair_confirm` | extensão | Aperto de mão e pareamento (janela de aprovação no aplicativo) |
| `status` | extensão | `locked`, `unlocked`, `app_not_running`, versão do protocolo |
| `find {origin}` | extensão | Lista `{id, name, username, icon}` das credenciais que combinam; nada de senha |
| `get_secret {id, origin}` | extensão | Devolve usuário e senha da credencial escolhida (pode pedir confirmação no aplicativo); confere de novo a correspondência com `origin` |
| `save {origin, username, password, title?}` | extensão | O aplicativo pergunta ao usuário e grava com `VaultService.add_credential` (categoria escolhida; padrão uma categoria "Navegador") |
| `update_password {id, origin, password}` | extensão | O aplicativo pergunta, grava com `save_credential` e o serviço carimba `password_changed_at` |
| `generate {options}` | extensão | Gera pela `core/password_generator.py` (mesmas regras e nota 0 a 10 do aplicativo) e devolve senha e nota; só é gravada se o usuário aceitar salvar |
| `associate {id, origin}` | extensão | Pede a associação do site; só vale com a confirmação do usuário no aplicativo |
| `lock_notice` | aplicativo | Avisa que o cofre foi bloqueado |

Modo remoto: `save` e `update_password` usam o controle de versão otimista já existente; em conflito, o aplicativo recarrega e repete uma vez, depois avisa.

### Detecção de formulários (content script)

Campo de senha `input[type=password]` visível, mais o campo de usuário anterior mais próximo no mesmo `form` (ou no mesmo contêiner quando não há `form`): `autocomplete=username|email`, `type=email`, nomes e rótulos comuns em en, pt e es. Suporta formulário em duas etapas (usuário e depois senha) guardando o usuário só na memória da aba, e páginas de troca de senha (`autocomplete=new-password`, dois campos de senha). `MutationObserver` para formulários que aparecem depois (SPA). Detecta o envio por `submit` e por clique em botão sem `form`, para oferecer salvar ou atualizar, e ignora campos `autocomplete=off` só quando for um campo de senha única do próprio site de pagamento (decisão: ignorar `off`, como os outros gerenciadores).

### Fases de entrega (cada uma segue o fluxo de sempre: código, traduções, documentos, testes, suíte, conferência do desenvolvedor, só então commit)

| Fase | Entregas | Pronto quando | Modelo |
|---|---|---|---|
| F22.0 Spike | Native Messaging ponta a ponta no Windows e no Linux com um host de teste; X25519 e AES-GCM no WebCrypto do Firefox; Firefox em snap/Flatpak; MSIX e o registro de hosts (ver riscos) | Relatório de 1 página em `docs/` com o que funciona e a decisão sobre cada risco | Sonnet; Opus decide |
| F22.1 Protocolo e domínio | `core/browser_bridge.py` (mensagens, aperto de mão, pareamento, limites), `core/site_match.py` (host, eTLD+1, Punycode, `sites`), chave opcional `sites` em `Credential` e no registro cifrado; docs em `vault-format.md` | Testes: correspondência (subdomínio, homógrafo, esquema, porta, IDN), repetição e adulteração recusadas, pareamento revogado deixa de funcionar | Sonnet; revisão do Opus |
| F22.2 Canal e host | `utils/agent_channel.py` generalizado; `native_host/` (host, instalador do manifesto e do registro no Windows `HKCU\Software\Mozilla\NativeMessagingHosts` e no Linux `~/.mozilla/native-messaging-hosts`); empacotamento | Teste com um "Firefox falso" (quadros por stdin/stdout) conversando com o aplicativo de teste | Sonnet; Haiku nos scripts |
| F22.3 Interface no aplicativo | `ui/browser_bridge_controller.py`, janelas de pareamento e de aprovação (preencher, salvar, atualizar, associar), seção em Preferências (ligar, pareamentos, revogar, instalar ou remover a integração, confirmar cada preenchimento), item em Ferramentas, indicador na bandeja; campo "Sites associados" na edição da credencial | Testes pytest-qt dos fluxos, incluindo negar e tempo esgotado | Sonnet |
| F22.4 Extensão: ler e preencher | `manifest.json`, background, content script, popup (estado, contas do site, escolher), menu de contexto e atalho, página de opções (pareamento e idioma) | Preenche em páginas de teste locais (uma e duas etapas, iframe, SPA); recusa `http` e domínio diferente | Sonnet; Haiku nas páginas de teste |
| F22.5 Extensão: salvar, atualizar e gerar | Detecção de envio, oferta de salvar e atualizar, geração no popup e no campo de senha nova, nota de força | Ida e volta no cofre local e no remoto; conflito de versão tratado | Sonnet |
| F22.6 Textos, documentos e publicação | `_locales` nos 6 idiomas da extensão (en, pt_BR, pt_PT, es, fr, de), textos do aplicativo (`scripts/i18n.py`), página no manual do usuário, `THREAT_MODEL.md`, `PRIVACY_POLICY` (a extensão não faz requisição de rede; as permissões estão listadas), `README`/`INSTALL`, `THIRD-PARTY-NOTICES`, `web-ext lint`, envio e assinatura no AMO (addons.mozilla.org) | Lint limpo; versão assinada instalável em um Firefox comum | Haiku; Opus revisa a segurança |

**Estado em 18/12/2026:** F22.1 e F22.2 implementadas (`core/site_match.py`, `core/browser_bridge.py`, `native_host.py`, `utils/browser_channel.py`, `utils/native_host_install.py`, `utils/agent_channel.py` generalizado). O host é um módulo só com a biblioteca padrão; o `.exe` do PyInstaller fica para a F10/F22.6, e o instalador usa um lançador `.cmd`/`.sh` em desenvolvimento. Um pipe do Windows descarta dados não lidos ao desconectar, por isso o canal espera o cliente ler a última resposta antes de fechar. A F22.3 também: `ui/browser_bridge_controller.py` (as chamadas do navegador vão para a thread da interface; pareamento e identidade ficam no cofre de credenciais do sistema, até 8 navegadores), `ui/views/browser_dialog.py` (Ferramentas > Integração com o navegador…, também acessível por Preferências), campo "Sites do navegador" na edição da credencial e as traduções nos 6 idiomas. A integração só roda com o cofre aberto: bloquear o cofre fecha o canal, e para a extensão isso aparece como "aplicativo fechado ou bloqueado". A F22.4 também (`src/my_secure_passwords_firefox/`: manifesto MV3, background, `lib/session.js`, `lib/bridge.js`, formulários, popup en e pt_BR; sem página de opções, o pareamento fica no popup): testada com jsdom, com o servidor Python (`tests/test_js_interop.py`) e num Firefox real e invisível (`scripts/firefox_e2e.py`: pareia, lista e preenche uma página local). Os outros 4 idiomas da extensão ficam para a F22.6. A F22.5 também: pedido `lookup` no servidor (diz se o login é novo, igual ou com senha trocada, sem devolver senha; 10 por minuto), detecção do envio do formulário só por ação real do usuário (`isTrusted`), oferta de salvar ou atualizar no popup (selo `!` no ícone, dados só em memória por até 2 minutos), geração de senha no popup e preenchimento dos campos de senha nova; `scripts/firefox_e2e.py` cobre atualizar, gerar e salvar num Firefox real. A F22.6 também: `_locales` nos 6 idiomas, capítulo 17 do manual nos 6 idiomas (a dúvida e problemas passou a 18), `THREAT_MODEL` (adversário H), `PRIVACY_POLICY` (3.3), READMEs, INSTALL e avisos de terceiros. Pendentes, por dependerem do desenvolvedor ou da F10: envio e assinatura no AMO e o registro do host no pacote MSIX. A F10 foi feita em 18/12/2026 (`scripts/msp.spec`, `build_app.py`, `build_msix.py`, `build_linux.py`, `.github/workflows/release.yml`, `docs/PACKAGING.md`): a pasta onedir e o `msp-native-host.exe` (2 MB) foram construídos e testados aqui, o app abriu e o host respondeu `app_not_running`, o `.msix` não assinado foi gerado pelo `makeappx`; o pacote Linux e a instalação do MSIX ainda não foram testados.

Testes: pytest para o protocolo, o canal e o host (sem navegador); testes de unidade em JS com `node --test` para a detecção de formulários e a correspondência de campos (jsdom só como dependência de desenvolvimento); roteiro manual com o Firefox para o resto (o desenvolvedor confere, como nas fases 18 a 21). Teste automatizado de ponta a ponta com Firefox e `geckodriver` só se o spike mostrar que carregar a extensão assinada ou temporária é viável no CI.

### Mudanças em arquivos existentes

`models/entities.py` e `core/vault_service.py` (campo `sites`, e o salvar do navegador reaproveita `add_credential`/`save_credential`); `core/vault_format` e `docs/vault-format.md` (chave opcional); `ui/views/credential_dialog.py` e `preferences_dialog.py`; `main_window.py` (menu Ferramentas); `utils/agent_channel.py`; `config.py` (nomes do canal e do host); `pyproject.toml`; `CLAUDE.md` (descrição da integração e a nova pasta no desenho de diretórios); `docs/THREAT_MODEL.md`; `PRIVACY_POLICY` (en e pt-BR); manual (6 idiomas) e capturas (`scripts/make_manual_shots.py`).

### Riscos e perguntas em aberto

| Tema | Risco | Proposta |
|---|---|---|
| MSIX (F10) | O registro `HKCU` gravado por um app empacotado é virtualizado e o Firefox não o vê; o executável do host fica numa pasta protegida do pacote | O spike F22.0 decide: manifesto e host numa pasta fora do pacote (Documentos\My Secure Passwords\browser) e registro gravado por um passo fora do pacote, ou a extensão "Mozilla" declarada no manifesto do pacote se a Store aceitar. Sem solução limpa, o Firefox fica de fora do pacote da Store e vai no instalador normal |
| Firefox em snap (Ubuntu) ou Flatpak | O isolamento pode impedir o Native Messaging para programas fora do sandbox | Verificar no spike; documentar as distribuições em que funciona (Debian, MX, Mint, Pop!_OS, Zorin com o pacote da Mozilla ou `.deb`) e o que fazer no Ubuntu |
| Segredos no DOM | Scripts da página leem o valor depois do preenchimento (inevitável em qualquer gerenciador) | Preencher só sob gesto do usuário, só no domínio correto, só `https` |
| Primeiro uso | Fricção do pareamento e do aplicativo precisar estar aberto | Assistente curto no aplicativo e na página de opções, mensagens claras para cofre bloqueado |
| Stack | JavaScript e uma pasta nova fogem da stack do CLAUDE.md; a decisão arquitetural diz que mudanças de tecnologia dependem do desenvolvedor | Pedir o aceite explícito antes da F22.4 (a extensão não tem alternativa em Python) |
| Extensão do Chrome e outros | Fora do escopo; o protocolo e o host servem de base (Chromium usa `allowed_origins`) | Registrar como evolução futura |

### Decisões a fechar antes de começar

| Assunto | Pergunta | Sugestão |
|---|---|---|
| Canal | Native Messaging com host separado, em vez de porta em `localhost` | Sim |
| Confirmação | Confirmar no aplicativo cada preenchimento na v1? | Sim, com opção de "uma vez por site e por sessão" |
| Preenchimento automático ao carregar | Entra na v1? | Não |
| Menu dentro da página | Entra na v1? | Não, só popup, menu de contexto e atalho |
| Categoria de salvar | Qual categoria recebe as credenciais salvas? | Perguntar no diálogo, padrão "Navegador" |
| Gerar senha | Gerar no aplicativo (Python) ou em JS? | No aplicativo, para manter uma única regra e a nota igual |
| Domínio | eTLD+1 por padrão ou host exato? | eTLD+1, com "só este host" por credencial |
| Publicação | AMO listada ou só assinatura não listada? | Listada, depois de a F22.6 passar na revisão |

## Decisões pendentes

| Tema | Recomendação |
|---|---|
| Pacote Linux (não definido) | AppImage primeiro; `.deb` e `.rpm` se houver demanda |
| Testes do PHP sem Composer | pytest contra `php -S`, com SQLite no teste, e uma rodada no MySQL de homologação |
| Cliente HTTP do app | `httpx` (dependência nova); alternativa: `urllib` |
| "Caracteres latinos" no gerador | Opção desmarcada por padrão, pois muitos sites rejeitam acentos |
| Perda do token remoto | Mostrar o token uma vez na criação para o usuário guardar |
| Linux sem Secret Service | Mostrar erro claro; não gravar o token em texto claro |

## Limitações e riscos

- O AAD não detecta um servidor que devolva uma versão antiga de um registro ou omita registros. Documentar no modelo de ameaças; um índice cifrado de todos os registros resolveria no futuro.
- A revisão da Store e falsos positivos de antivírus podem atrasar a publicação.

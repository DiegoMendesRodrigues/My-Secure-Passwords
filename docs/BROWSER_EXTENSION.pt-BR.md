# Extensão do Firefox

[English](BROWSER_EXTENSION.md)

A extensão do Firefox do My Secure Passwords preenche seus logins nas páginas
da web, salva os novos e gera senhas. **O cofre nunca sai do aplicativo de
computador**: a extensão não guarda cópia dos seus dados, e o aplicativo
precisa estar aberto com o cofre desbloqueado. Código:
`src/my_secure_passwords_firefox`. Como instalar, compilar e testar:
[INSTALL.pt-BR.md](../INSTALL.pt-BR.md).

## O que ela faz

| Função | Como funciona |
|---|---|
| Detectar campos de login | Encontra o formulário de login da página (e também a etapa do usuário de um login em duas etapas). Campos escondidos nunca são usados; formulários de cadastro e de troca de senha não são tratados como login. |
| Buscar credenciais pelo site | O popup lista as credenciais que combinam com o site da aba, inclusive várias contas do mesmo site. Uma credencial vale para o domínio registrável (Public Suffix List, com sufixos privados); IPs e `localhost` exigem o endereço exato. |
| Preencher usuário e senha | Clique no ícone e escolha a conta, ou pressione `Ctrl+Shift+L` (preenche direto quando só uma conta combina). O aplicativo pede confirmação a cada preenchimento, a menos que você desligue isso em *Ferramentas > Integração com o navegador*. No login em duas etapas, o usuário vai primeiro. |
| Salvar credenciais novas | Depois de entrar com uma conta que o cofre não tem, o ícone mostra um `!`. Clique nele e em *Salvar*. O aplicativo sempre pergunta antes e cria a credencial na categoria *Browser*. |
| Atualizar senhas existentes | Depois de entrar com a senha trocada, o popup oferece *Atualizar*. O aplicativo sempre pergunta antes. |
| Gerar senhas | *Gerar uma senha* no popup (20 caracteres, com a força de 0 a 10) e *Preencher os campos de senha nova* (os campos marcados `new-password`, ou os de nova senha e repetição de um formulário de troca; a senha atual é deixada em paz). |
| Associar sites às credenciais | No aplicativo, o campo *Sites do navegador* da credencial acrescenta outros endereços e *endereço exato* a limita a um só. A extensão segue essa regra. |
| Banco local ou serviço web | Só o aplicativo abre o cofre, então a extensão funciona igual com arquivo local ou com o serviço web. |

## Segurança

* **Autorização explícita.** Um navegador é pareado uma vez: a extensão e o
  aplicativo mostram um código de seis dígitos, e você permite a conexão no
  aplicativo depois de compará-los. Até 8 navegadores; cada um pode ser
  revogado em *Ferramentas > Integração com o navegador*.
* **Nada fica guardado no navegador**, a não ser a chave dele e a chave
  pública do aplicativo com o qual foi pareado. O que você digita num
  formulário de login fica na memória por no máximo dois minutos, só para
  oferecer salvá-lo.
* **O endereço vem do navegador**, nunca da página, e o aplicativo o confere
  de novo antes de liberar uma senha. Só https (`http` para `localhost`).
* **Só ações reais do usuário** (não scripts da página) iniciam uma oferta de
  salvar, e só o popup da própria extensão pede para preencher ou salvar.
* **Bloquear o cofre** para a extensão até você desbloquear.
* **Sem rede própria.** A extensão só fala com o aplicativo no mesmo
  computador; veja a [política de privacidade](../PRIVACY_POLICY.pt-BR.md)
  (3.3) e o [modelo de ameaças](THREAT_MODEL.md) (H, em inglês).

## Como é feita

`Firefox` → mensagem nativa → `msp-native-host` (um programa pequeno, sem
dependências) → um canal local (pipe nomeado no Windows, socket Unix no Linux,
só para o usuário atual) → o aplicativo. A conversa é uma troca X25519
autenticada com Ed25519 e cifrada com AES-256-GCM; o protocolo está em
`core/browser_bridge.py` (Python) e `lib/session.js` (JavaScript), testados um
contra o outro. O projeto e as fases estão em
[IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md) ("Plano da fase 22"); os
textos da página do complemento estão em [AMO_LISTING.md](AMO_LISTING.md).

## Limites

* Firefox 130 ou mais recente. Só o quadro principal da página é preenchido.
* O Firefox em Snap ou Flatpak alcança o aplicativo pelo portal da área de
  trabalho e pode não funcionar.
* No pacote da Microsoft Store (MSIX) a conexão com o navegador ainda não foi
  verificada; veja [PACKAGING.md](PACKAGING.md).

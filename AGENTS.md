# My Private Chat — app

App mobile de chat 1:1 com criptografia ponta a ponta (E2E). O servidor **nunca** pode ler mensagens. Metadados devem ser minimizados.

Repositório: `my-private-chat-app` (Ionic + Angular + Capacitor). API irmã: [`my-private-chat-api`](https://github.com/gmonteiromenezes/my-private-chat-api) (NestJS + PostgreSQL + WebSocket). Ambos são públicos (portfólio).

Público inicial: uso pessoal e de amigos. v1: **apenas chat 1:1** (sem grupos).

## Arquitetura (alto nível)

```
[aparelho]  --HTTPS + WebSocket-->  [API]
   |                                   |
   | cifra / decifra                   | armazena ciphertext
   | chaves do banco e dos pickles     | metadados mínimos
   | Keychain / Keystore               | nunca lê plaintext
   | pickles + estado: SQLCipher       |
```

- Cifragem e decifragem acontecem **somente no aparelho**.
- Chaves privadas **nunca** saem do aparelho. A chave do banco SQLCipher e a chave dos pickles (`AccountPickle.encrypt` / `SessionPickle.encrypt`) ficam só no Keychain (iOS) / Keystore (Android), nunca em `localStorage`, Preferences ou arquivo em claro.
- **Exceção (ADR 0001):** pickles cifrados e o estado do protocolo ficam num banco SQLCipher acessado só pelo código nativo, excluído de backups (`noBackupFilesDir` no Android; Application Support com `isExcludedFromBackup` e proteção de arquivo no iOS). Nenhuma outra cópia dessas chaves é persistida.
- O servidor transporta e persiste ciphertext; não recebe material de chave privada.

## Decisões já tomadas

- E2E: o servidor não lê mensagens; metadados minimizados.
- v1 só 1:1; sem grupos.
- Stack do app: Ionic, Angular, Capacitor.
- Stack da API: NestJS, PostgreSQL, WebSocket.
- Transporte app ↔ API: HTTPS + WebSocket.
- Dois repos públicos separados (app e API).
- Apenas Gustavo Menezes aprova e faz merge.

## Decisões pendentes

Ainda sem ADR. Lista **única**, idêntica à da API. Cada item entra em PR próprio, com o MPC Security — **não escolher** nestes docs:

- **Protocolo/biblioteca de criptografia** — só biblioteca estabelecida e auditada; cripto caseira vedada.
- **Modelo de pré-chaves e vínculo de dispositivos**
- **Política de retenção** — incluindo o que conta como "entregue" com vários dispositivos e o prazo de backups
- **Autenticação e sessões**
- **Verificação de contatos**
- **Rotação de chaves**
- **Backup de chaves**
- **LGPD**

## Quem é dono de quê

| Papel | Responsabilidade |
| --- | --- |
| **MPC Team Lead** | Planeja e atribui. Não escreve código de feature. |
| **MPC Frontend Developer** | Dono deste repo (UI, Capacitor, cliente HTTPS/WS, E2E no aparelho). |
| **MPC Backend Developer** | Dono de `my-private-chat-api`. |
| **MPC DBA** | Schema e dados da API (PostgreSQL). |
| **MPC Designer** | UX/UI do app. |
| **MPC Security** | Criptografia, chaves, autenticação, metadados. Participa de qualquer design nessas áreas. |
| **MPC DevOps** | CI, build, release, ambientes. |
| **MPC Reviewer** | Revisa cada PR **uma vez**, quando estiver pronto. |
| **Gustavo Menezes** | Único a aprovar e fazer merge. |

## Agentes (Grok e Cursor)

Papéis, rules do Cursor e como alternar entre Grok Bot e Cursor: [`docs/agents/README.md`](docs/agents/README.md). Os dois leem as mesmas instruções; o estado do trabalho fica em PRs, branches, issues e ADRs.

## Convenções

- **PRs pequenos e focados.** Um assunto por PR.
- PRs de código **incluem testes**.
- **Decisões grandes** em PRs próprios, como ADRs em `docs/decisions/NNNN-titulo-em-kebab.md`.
- Código que depende de uma decisão pendente **espera** o ADR correspondente; código que **não** depende segue normalmente.
- **Conventional Commits** (`feat:`, `fix:`, `docs:`, `chore:`, `test:`, …).
- Branches a partir de `master`.
- **Ninguém faz merge além do Gustavo.**
- O MPC Reviewer revisa cada PR uma vez quando o autor marcar como pronto.
- O MPC Security participa de qualquer design que toque criptografia, chaves, autenticação ou metadados.
- Repo público: **nunca** commitar segredos, chaves, tokens ou `.env`. Usar `.env.example`.
- Conteúdo, plaintext, chaves privadas e metadados desnecessários **nunca** vão para logs, analytics, telemetria, crash reports, payloads de push, backups não cifrados ou armazenamento inseguro (`localStorage`, cache do WebView).
- Push: só identificador opaco ou sem payload; nunca conteúdo, remetente ou id de conversa.

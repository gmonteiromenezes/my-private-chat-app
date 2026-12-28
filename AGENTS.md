# My Private Chat — app

App mobile de chat 1:1 com criptografia ponta a ponta (E2E). O servidor **nunca** pode ler mensagens. Metadados devem ser minimizados.

Repositório: `my-private-chat-app` (Ionic + Angular + Capacitor). API irmã: [`my-private-chat-api`](https://github.com/gmonteiromenezes/my-private-chat-api) (NestJS + PostgreSQL + WebSocket). Ambos são públicos (portfólio).

Público inicial: uso pessoal e de amigos. v1: **apenas chat 1:1** (sem grupos).

## Arquitetura (alto nível)

```
[aparelho]  --HTTPS + WebSocket-->  [API]
   |                                   |
   | cifra / decifra                   | armazena ciphertext
   | chaves privadas                   | metadados mínimos
   | nunca saem daqui                  | nunca lê plaintext
```

- Cifragem e decifragem acontecem **somente no aparelho**.
- Chaves privadas **nunca** saem do aparelho.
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

- **Protocolo/biblioteca de criptografia:** ainda não definido. Será escolhido em um PR de decisão separado, com o MPC Security. Não escolher aqui.

Outras decisões grandes (auth, modelo de identidade, retenção de metadados, etc.) também entram como ADRs — ver abaixo.

## Quem é dono de quê

| Papel | Responsabilidade |
| --- | --- |
| **MPC Team Lead** | Planeja e atribui. Não escreve código. |
| **MPC Frontend Developer** | Dono deste repo (UI, Capacitor, cliente HTTPS/WS, E2E no aparelho). |
| **MPC Backend Developer** | Dono de `my-private-chat-api`. |
| **MPC DBA** | Schema e dados da API (PostgreSQL). |
| **MPC Designer** | UX/UI do app. |
| **MPC Security** | Criptografia, chaves, autenticação, metadados. Participa de qualquer design nessas áreas. |
| **MPC DevOps** | CI, build, release, ambientes. |
| **MPC Reviewer** | Revisa cada PR **uma vez**, quando estiver pronto. |
| **Gustavo Menezes** | Único a aprovar e fazer merge. |

## Convenções

- **PRs pequenos e focados.** Um assunto por PR.
- **Decisões grandes** em PRs próprios, como ADRs em `docs/decisions/NNNN-titulo.md`. Docs de decisão não bloqueiam PRs de código.
- **Conventional Commits** (`feat:`, `fix:`, `docs:`, `chore:`, …).
- Branches a partir de `master`.
- **Ninguém faz merge além do Gustavo.**
- O MPC Reviewer revisa cada PR uma vez quando o autor marcar como pronto.
- O MPC Security participa de qualquer design que toque criptografia, chaves, autenticação ou metadados.
- Repo público: **nunca** commitar segredos, chaves, tokens ou `.env`. Usar `.env.example`.
- **Nunca** logar conteúdo de mensagens nem material de chave.

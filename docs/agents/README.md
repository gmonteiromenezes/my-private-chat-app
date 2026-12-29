# Agentes — Grok Bot e Cursor

Mesmas instruções de cada papel no Grok Bot e no Cursor. Qualquer um dos dois deve conseguir continuar o trabalho do outro.

Fonte de verdade do projeto: [`AGENTS.md`](../../AGENTS.md) (arquitetura, decisões, donos, convenções). ADRs: [`docs/decisions/README.md`](../decisions/README.md). Rules do Cursor: [`.cursor/rules/`](../../.cursor/rules/).

## Papéis

| Papel | Agente no Grok Bot | Rule no Cursor | Doc |
| --- | --- | --- | --- |
| Team Lead | MPC Team Lead | `.cursor/rules/team-lead.mdc` | [team-lead.md](./team-lead.md) |
| Frontend | MPC Frontend Developer | `.cursor/rules/frontend.mdc` | [frontend.md](./frontend.md) |
| Backend | MPC Backend Developer | `.cursor/rules/backend.mdc` | [backend.md](./backend.md) |
| DBA | MPC DBA | `.cursor/rules/dba.mdc` | [dba.md](./dba.md) |
| Designer | MPC Designer | `.cursor/rules/designer.mdc` | [designer.md](./designer.md) |
| Security | MPC Security | `.cursor/rules/security.mdc` | [security.md](./security.md) |
| DevOps | MPC DevOps | `.cursor/rules/devops.mdc` | [devops.md](./devops.md) |
| Reviewer | MPC Reviewer | `.cursor/rules/reviewer.mdc` | [reviewer.md](./reviewer.md) |

O Gustavo Menezes é o único a aprovar e fazer merge. Não é um agente.

## Como alternar entre Grok e Cursor

A fonte da verdade é o **repo**: `AGENTS.md`, ADRs, `.cursor/rules/` e estes docs. O chat não é fonte de verdade.

O estado do trabalho fica em **PRs, branches, issues e ADRs**, nunca só no chat.

Ao trocar de ferramenta (Grok Bot ↔ Cursor), deixe uma **nota de passagem** na descrição do PR ou numa issue:

- o que foi feito;
- o que falta;
- decisões pendentes.

A nota de passagem **nunca** pode ter segredos, chaves, plaintext de mensagens nem dados pessoais: o repo é público.

Assim o outro lado continua sem reler a conversa.

### Acionar um papel no Cursor

- Com **@rule**: mencione a rule do papel (por exemplo `@frontend` / `.cursor/rules/frontend.mdc`). A rule aponta para o doc completo em `docs/agents/`.
- Com o **prompt** do doc: copie o bloco “Prompt para o Cursor” em `docs/agents/<papel>.md` e cole no chat.

No Grok Bot, use o nome do agente da tabela (por exemplo `MPC Frontend Developer`). Ele deve seguir o mesmo doc.

## Fluxo de trabalho

1. **MPC Team Lead** planeja e atribui a tarefa (Designer só em marcos de UI; Security em qualquer design de cripto, chaves, auth ou metadados).
2. O **dono** abre um PR pequeno e focado, a partir de `master`, e marca como pronto **uma vez**.
3. **MPC Reviewer** revisa **uma vez**, quando o PR está pronto.
4. **MPC Security** faz passada própria se o PR toca criptografia, chaves, autenticação ou dados.
5. **Gustavo Menezes** aprova e faz merge. Ninguém além dele faz merge.

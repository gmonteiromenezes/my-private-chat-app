# Decisões de arquitetura (ADRs)

Decisões grandes entram em **PRs próprios e pequenos**, um arquivo neste diretório. O formato é o **mesmo** nos dois repos (`my-private-chat-app` e `my-private-chat-api`).

Ainda não há ADRs. Pendentes (ver `AGENTS.md`): protocolo/biblioteca de cripto; modelo de pré-chaves e dispositivos; política de retenção.

## Nome do arquivo

`NNNN-titulo-em-kebab.md` — número sequencial com 4 dígitos e slug em kebab-case.

Exemplo: `0001-protocolo-e2e.md`

## Seções obrigatórias

```markdown
# Título

## Status

Proposto | Aceito | Substituído por NNNN

## Data

AAAA-MM-DD

## Contexto

O problema e as restrições.

## Decisão

O que foi escolhido (e o que foi recusado, se útil).

## Consequências

O que passa a valer no código e nos PRs seguintes.

## Envolvidos

Papéis que participaram. MPC Security é obrigatório se a decisão tocar criptografia, chaves, autenticação ou metadados.
```

`Status`: `Proposto`, `Aceito` ou `Substituído por NNNN` (número do ADR que substitui).

## Regras

- Cada ADR em PR próprio e pequeno. Sem implementação no mesmo PR.
- Um ADR pendente **não** bloqueia código que não depende dele.
- Código que depende da decisão espera o ADR correspondente.

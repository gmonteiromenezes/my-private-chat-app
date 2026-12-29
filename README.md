# my-private-chat-app

App mobile de chat 1:1 com criptografia ponta a ponta, feito com Ionic, Angular e Capacitor. As mensagens são cifradas no aparelho e o servidor nunca consegue lê-las.

Este repositório está no scaffold inicial: uma tela placeholder. Criptografia, chat, contatos e onboarding ficam para PRs seguintes (e, quando couber, ADRs).

## Stack

- Ionic 8
- Angular 20 (componentes standalone)
- Capacitor 8

## Pré-requisitos

- Node.js 22+
- npm 10+
- Para iOS: macOS com Xcode
- Para Android: Android Studio

## Instalar

```bash
npm ci
```

## Rodar no navegador

```bash
npm start
```

O app abre em `http://localhost:4200/`.

## Lint

```bash
npm run lint
```

## Testes

Testes unitários em modo headless (sem navegador interativo):

```bash
npm test
```

## iOS e Android (Capacitor)

As pastas nativas `ios/` e `android/` **não** entram no repositório. Gere-as na máquina local depois do build web:

```bash
npm run build
npx cap add ios       # só na primeira vez, no macOS
npx cap add android   # só na primeira vez
npx cap sync
npx cap open ios
npx cap open android
```

`npx cap sync` copia o build web para os projetos nativos. `npx cap open` abre o Xcode ou o Android Studio.

API irmã: [my-private-chat-api](https://github.com/gmonteiromenezes/my-private-chat-api).

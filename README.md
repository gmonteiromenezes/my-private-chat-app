# my-private-chat-app

App mobile de chat 1:1 com criptografia ponta a ponta, feito com Ionic, Angular e Capacitor. As mensagens são cifradas no aparelho e o servidor nunca consegue lê-las.

Este repositório está no scaffold inicial: uma tela placeholder. Criptografia, chat, contatos e onboarding ficam para PRs seguintes (e, quando couber, ADRs).

## Stack

- Ionic 9
- Angular 22 (componentes standalone)
- Capacitor 9

## Pré-requisitos

- Node.js 24.15+ (ou 26+)
- npm 11+
- Para iOS: macOS com Xcode
- Para Android: Android Studio

O campo `engines.node` em `package.json` reflete o mínimo real da stack: Angular 22 e `@capacitor/core` 9 aceitam `^22.22.3 || ^24.15.0 || >=26.0.0`, mas o `@capacitor/cli` 9 exige `>=24.0.0`. A interseção é **Node.js 24.15+** (ou 26+).

## Instalar

```bash
npm ci
```

## Rodar no navegador

```bash
npm start
```

O app abre em `http://localhost:4200/`.

O `src/index.html` define um Content-Security-Policy compatível com o WebView do Capacitor (`capacitor:`, `ionic:`, `https://localhost`) e com o live reload do `ng serve` (Vite HMR: `'unsafe-eval'`, `blob:`, `ws:`/`wss:`, `localhost`). Em um aparelho físico, acrescente o IP da máquina em `connect-src`.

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

Os projetos nativos `ios/` e `android/` entram no repositório (permissões, backup, privacidade). Artefatos de build (`Pods`, `.gradle`, `local.properties`, assets copiados pelo `cap sync`) ficam de fora, conforme os `.gitignore` de cada plataforma.

`ios/` foi gerado neste Linux com o template SPM do Capacitor 9 (`npx cap add ios`); não usa CocoaPods. Compilar e abrir no Xcode continua exigindo macOS.

```bash
npm run build
npx cap sync
npx cap open ios       # macOS + Xcode
npx cap open android   # Android Studio
```

`npx cap sync` copia o build web para os projetos nativos. `npx cap open` abre o Xcode ou o Android Studio.

API irmã: [my-private-chat-api](https://github.com/gmonteiromenezes/my-private-chat-api).

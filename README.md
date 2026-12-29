# my-private-chat-app

Mobile 1:1 chat app with end-to-end encryption, built with Ionic, Angular and Capacitor. Messages are encrypted on the device and the server can never read them.

App mobile de chat 1:1 com criptografia ponta a ponta, feito com Ionic, Angular e Capacitor. As mensagens são cifradas no aparelho e o servidor nunca consegue lê-las.

Há um **protótipo Olm** (vodozemac via UniFFI, persistência SQLCipher) para validar o ADR 0001 da API. A tela `/debug/crypto` dispara um roundtrip Alice/Bob no código nativo e mostra só ok/falha, contagens e tempo. Detalhes e o passo a passo no Mac: [`native/mpc-olm/README.md`](native/mpc-olm/README.md) e o PR correspondente. Licenças de terceiros: [`docs/licenses/NOTICE.md`](docs/licenses/NOTICE.md).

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

Há duas CSPs:

- **Produção** (`src/index.html`, `ng build`): `script-src` sem `'unsafe-inline'`, `'unsafe-eval'` nem `blob:`. O CSS crítico inline do Angular está desligado (`optimization.styles.inlineCritical: false`). `connect-src` é `'self'` + origens do WebView Capacitor + o placeholder `https://api.my-private-chat.invalid` (TLD `.invalid`, RFC 2606). Quando a API existir, substitua **só esse host** pela origem HTTPS real — sem tokens. `'unsafe-inline'` em `style-src` fica (Ionic).
- **Desenvolvimento** (`src/index.dev.html`, `ng serve`): permite Vite HMR (`'unsafe-eval'`, `blob:`, `ws:`/`wss:`). Não entra no artefato de produção.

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

Os projetos nativos `ios/` e `android/` entram no repositório (permissões, backup, privacidade). No Android, `allowBackup` é `false` e as regras de extração/backup excluem todos os dados locais (dba.mdc: fora do backup em nuvem). Artefatos de build (`Pods`, `.gradle`, `local.properties`, assets copiados pelo `cap sync`) ficam de fora, conforme os `.gitignore` de cada plataforma.

`ios/` foi gerado neste Linux com o template SPM do Capacitor 9 (`npx cap add ios`); não usa CocoaPods. Compilar e abrir no Xcode continua exigindo macOS.

```bash
npm run build
npx cap sync
npx cap open ios       # macOS + Xcode
npx cap open android   # Android Studio
```

`npx cap sync` copia o build web para os projetos nativos. `npx cap open` abre o Xcode ou o Android Studio.

O plugin `mpc-olm` precisa das libs nativas **antes** de compilar no Xcode/Android Studio:

```bash
./scripts/build-crypto-ios.sh       # só macOS
./scripts/build-crypto-android.sh   # cargo-ndk + NDK
```

Os binários (xcframework e `.so`) não entram no git.

API irmã: [my-private-chat-api](https://github.com/gmonteiromenezes/my-private-chat-api).

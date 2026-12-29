# mpc-olm

Crate Rust que encapsula **vodozemac 0.12.0** (Olm v1, `SessionConfig::version_1()`, só a feature `precomputed-tables`) e gera bindings **Swift/Kotlin** com **UniFFI 0.33.0**. Persistência em **SQLCipher** via `rusqlite` 0.42 (`bundled-sqlcipher-vendored-openssl`).

Este é o protótipo de viabilidade do [ADR 0001](https://github.com/gmonteiromenezes/my-private-chat-api/blob/master/docs/decisions/0001-protocolo-e2e.md) no app. Não é o cliente completo.

## O que este crate faz

- Cria duas contas Olm (Alice e Bob) com chaves de identidade, one-time keys e fallback.
- Publica OTK e fallback assinadas (JSON canónico, Ed25519 da conta) e verifica antes de abrir sessão, com identidade Curve25519+Ed25519 fixada e vínculo remetente/destinatário no plaintext.
- Estabelece sessão (mensagem `PreKey` Alice→Bob, depois Bob→Alice). PreKeys seguintes da mesma sessão e do mesmo remetente reutilizam a sessão existente.
- Repete o handshake com a chave de fallback e rejeita replay do `session_id` mesmo depois de a sessão ser removida e o banco reaberto.
- Cifra o estado com `AccountPickle.encrypt` / `SessionPickle.encrypt` (chave de 32 bytes).
- Grava conta, consumo de OTK, sessão, anti-replay e recibo da mensagem **na mesma transação SQLCipher**. A chave do banco e a chave dos pickles ficam só no Keychain/Keystore.
- Limite de **4 sessões por contacto** (mínimo do Matrix até o ADR de pré-chaves); os ids anti-replay não são apagados com a sessão.
- Restaura, volta a trocar mensagens, apaga as entradas de prova.

Nada disto atravessa a ponte JS: o plugin Capacitor devolve só `ok`, contagens e tempo.

## Versões

| Peça | Versão |
| --- | --- |
| vodozemac | **=0.12.0** (`default-features = false`, `precomputed-tables`) |
| uniffi | 0.33.0 |
| rusqlite | **0.42** (`bundled-sqlcipher-vendored-openssl`; ADR pedia 0.41) |
| SQLCipher | **4.20.0** (`sqlcipher-src` 420.0.0; corrige RUSTSEC-2026-0502) |
| OpenSSL vendored | **4.1.1** (`openssl-src` 400.1.1+4.1.1; Apache-2.0) |
| rustc | 1.101.0 (MSRV do vodozemac: 1.96) |

O ADR 0001 pedia rusqlite 0.41 e OpenSSL 3. Este crate usa rusqlite 0.42 (SQLCipher 4.20 / SQLite 3.54.1, RUSTSEC-2026-0502) e OpenSSL 4.1.1, ambos Apache-2.0 onde aplicável. Ver [`docs/licenses/NOTICE.md`](../../docs/licenses/NOTICE.md).

## Comandos

```bash
cargo test --locked --manifest-path native/mpc-olm/Cargo.toml
cargo fmt --manifest-path native/mpc-olm/Cargo.toml --all -- --check
cargo clippy --locked --manifest-path native/mpc-olm/Cargo.toml --all-targets -- -D warnings
cargo deny --manifest-path native/mpc-olm/Cargo.toml --locked check licenses advisories
cargo audit --file native/mpc-olm/Cargo.lock
```

O build do OpenSSL vendored precisa de **perl** e **make** (Xcode CLT no Mac; no Linux, os pacotes `perl` e `make`).

Libs nativas (não versionadas):

```bash
./scripts/generate-uniffi.sh          # fontes Swift/Kotlin/C (já commitadas)
./scripts/build-crypto-ios.sh         # macOS + Xcode → xcframework
./scripts/build-crypto-android.sh     # cargo-ndk + NDK → jniLibs
```

Os scripts exigem **perl** e **make** (OpenSSL vendored). No Mac, instale as Command Line Tools do Xcode.

## No Mac (M3) — aparelho real

O `npm run build` gera produção (sem `/debug/crypto`). No aparelho use `npm run build:dev` **antes** do `npx cap sync`. Xcode e Android Studio em **Debug**.

```bash
# iPhone
./scripts/build-crypto-ios.sh
npm run build:dev
npx cap sync ios
npx cap open ios

# Android
export ANDROID_HOME="$HOME/Library/Android/sdk"
./scripts/build-crypto-android.sh
npm run build:dev
npx cap sync android
npx cap open android
```

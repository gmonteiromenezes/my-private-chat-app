# mpc-olm

Crate Rust que encapsula **vodozemac 0.12.0** (Olm v1, `SessionConfig::version_1()`, só a feature `precomputed-tables`) e gera bindings **Swift/Kotlin** com **UniFFI 0.33.0**. Persistência em **SQLCipher** via `rusqlite` 0.44 (`bundled-sqlcipher-vendored-openssl`).

Este é o protótipo de viabilidade do [ADR 0001](https://github.com/gmonteiromenezes/my-private-chat-api/blob/master/docs/decisions/0001-protocolo-e2e.md) no app. Não é o cliente completo.

## O que este crate faz

- Cria duas contas Olm (Alice e Bob) com chaves de identidade, one-time keys e fallback.
- Publica OTK e fallback assinadas (JSON canónico, Ed25519 da conta) e verifica antes de abrir sessão, com identidade Curve25519+Ed25519 fixada e vínculo remetente/destinatário no plaintext. `valid_until`: OTK **24 h** (protótipo até o ADR de pré-chaves); fallback **7 dias** (retenção da chave anterior no ADR 0001).
- Estabelece sessão (mensagem `PreKey` Alice→Bob, depois Bob→Alice). PreKeys seguintes da mesma sessão e do mesmo remetente reutilizam a sessão existente. Leitura, decifragem, gravação e commit correm num único `BEGIN IMMEDIATE`.
- Repete o handshake com a chave de fallback, persiste a resposta dos dois lados e rejeita replay do `session_id` mesmo depois de a sessão ser removida e o banco reaberto.
- Cifra o estado com `AccountPickle.encrypt` / `SessionPickle.encrypt` (chave de 32 bytes).
- Grava conta, consumo de OTK, sessão, pin de identidade, anti-replay e recibo da mensagem **na mesma transação SQLCipher**. A chave do banco e a chave dos pickles ficam só no Keychain/Keystore. Pins sobrevivem a reabrir o banco.
- Limite de **4 sessões por contacto** (mínimo do Matrix até o ADR de pré-chaves), evicção LRU (`last_used`). Ids anti-replay ficam **7 dias** (prazo da fallback no ADR); se a tabela ou o registo desaparecer com a conta já existente, falha fechado.
- Restaura, volta a trocar mensagens, apaga as entradas de prova.

Nada disto atravessa a ponte JS: o plugin Capacitor devolve só `ok`, contagens e tempo.

## Versões

| Peça | Versão |
| --- | --- |
| vodozemac | **=0.12.0** (`default-features = false`, `precomputed-tables`) |
| uniffi | 0.33.0 |
| rusqlite | **0.44** (`bundled-sqlcipher-vendored-openssl`; ADR pedia 0.41) |
| SQLCipher | **4.21.0** (`sqlcipher-src` 421.0.0; rusqlite ainda não pina 4.22 / SQLite 3.55) |
| OpenSSL vendored | **4.1.1** (`openssl-src` 400.1.1+4.1.1; `openssl-sys` exige ^400, não a 3.5 LTS) |
| rustc | 1.101.0 (MSRV do vodozemac: 1.96) |

O ADR 0001 pedia rusqlite 0.41 e OpenSSL 3. Este crate usa rusqlite 0.44 (SQLCipher 4.21 / SQLite 3.54.1) e OpenSSL 4.1.1 porque o `openssl-sys` vendored passou a exigir a linha 400. OpenSSL 3.5 LTS (até 2030-04-08) não pinna com essa dependência. Ver [`docs/licenses/NOTICE.md`](../../docs/licenses/NOTICE.md).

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

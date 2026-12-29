# mpc-olm

Crate Rust que encapsula **vodozemac 0.12.0** (Olm v1, `SessionConfig::version_1()`, só a feature `precomputed-tables`) e gera bindings **Swift/Kotlin** com **UniFFI 0.33.0**.

Este é o protótipo de viabilidade do [ADR 0001](https://github.com/gmonteiromenezes/my-private-chat-api/blob/master/docs/decisions/0001-protocolo-e2e.md) no app. Não é o cliente completo.

## O que este crate faz

- Cria duas contas Olm (Alice e Bob) com chaves de identidade, one-time keys e fallback.
- Estabelece sessão (mensagem `PreKey` Alice→Bob, depois Bob→Alice).
- Repete o handshake com a chave de fallback.
- Cifra o estado com `AccountPickle.encrypt` / `SessionPickle.encrypt` (chave de 32 bytes).
- Grava a chave e os pickles **só** através de `SecureStore` (Keychain no iOS, Keystore+ficheiro no Android).
- Restaura, volta a trocar mensagens, apaga as entradas de prova.

Nada disto atravessa a ponte JS: o plugin Capacitor devolve só `ok`, contagens e tempo.

## Versões

| Peça | Versão |
| --- | --- |
| vodozemac | 0.12.0 (`default-features = false`, `precomputed-tables`) |
| uniffi | 0.33.0 |
| rustc | 1.101.0 (MSRV do vodozemac: 1.96) |

`rusqlite` / SQLCipher **não** entram neste PR (ver o corpo do PR: o armazenamento do protótipo é Keychain/Keystore, alinhado com `AGENTS.md` atual).

## Comandos

```bash
cargo test --manifest-path native/mpc-olm/Cargo.toml
cargo fmt --manifest-path native/mpc-olm/Cargo.toml --all -- --check
cargo clippy --manifest-path native/mpc-olm/Cargo.toml --all-targets -- -D warnings
cargo deny --manifest-path native/mpc-olm/Cargo.toml check licenses advisories
```

Libs nativas (não versionadas):

```bash
./scripts/generate-uniffi.sh          # fontes Swift/Kotlin/C (já commitadas)
./scripts/build-crypto-ios.sh         # macOS + Xcode → xcframework
./scripts/build-crypto-android.sh     # cargo-ndk + NDK → jniLibs
```

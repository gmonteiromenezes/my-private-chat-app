# Avisos de licença de terceiros

O código próprio deste app é MIT (`LICENSE`). Dependências nativas do protótipo Olm (crate `mpc-olm`) incluem as licenças abaixo. Não modificar os arquivos dessas dependências.

## vodozemac

Apache-2.0. Implementação Olm usada no código nativo.

## UniFFI

MPL-2.0 (copyleft por arquivo). Ponte Swift/Kotlin. Aceite registado no ADR 0001.

## SQLCipher (edição comunitária) via `sqlcipher-src`

O crate `sqlcipher-src` declara **MIT AND BSD-3-Clause AND blessing AND WTFPL**.
Amalgamação SQLCipher 4.20.0 (SQLite 3.54.1) e libtomcrypt 1.18.2, usada pelo `rusqlite` 0.42 com `bundled-sqlcipher`. O ADR 0001 nomeava rusqlite 0.41 / SQLCipher 4.19; 0.42 corrige RUSTSEC-2026-0502 (CVE-2026-119375).

- SQLCipher: [licença BSD](https://github.com/sqlcipher/sqlcipher/blob/master/LICENSE.md)
- SQLite: blessing (domínio público)
- libtomcrypt: WTFPL / public domain, conforme o crate

## OpenSSL (vendored)

O feature `bundled-sqlcipher-vendored-openssl` do `rusqlite` 0.42 puxa `openssl-src` **400.1.1+4.1.1** (OpenSSL **4.1.1**, Apache-2.0).

O ADR 0001 pedia OpenSSL 3 nessa feature. A linha 300 do `openssl-src` parou em 3.6.3 (fora de suporte desde 2026-11-01). O `openssl-sys` usado pelo rusqlite 0.42 resolve OpenSSL 4.1.1, também Apache-2.0. Esta é a versão vendored neste protótipo.

This product includes software developed by the OpenSSL Project
for use in the OpenSSL Toolkit (https://www.openssl.org/).

# Avisos de licença de terceiros

O código próprio deste app é MIT (`LICENSE`). Dependências nativas do protótipo Olm (crate `mpc-olm`) incluem as licenças abaixo. Não modificar os arquivos dessas dependências.

## vodozemac

Apache-2.0. Implementação Olm usada no código nativo.

## UniFFI

MPL-2.0 (copyleft por arquivo). Ponte Swift/Kotlin. Aceite registado no ADR 0001.

## SQLCipher (edição comunitária) via `sqlcipher-src`

O crate `sqlcipher-src` declara **MIT AND BSD-3-Clause AND blessing AND WTFPL**.
Amalgamação SQLCipher **4.21.0** (SQLite 3.54.1) e libtomcrypt 1.18.2, usada pelo `rusqlite` **0.44** com `bundled-sqlcipher`. O ADR 0001 nomeava rusqlite 0.41 / SQLCipher 4.19; 0.42 fechou RUSTSEC-2026-0502; 0.44 sobe para SQLCipher 4.21 (`libsqlite3-sys` 0.41 pina `sqlcipher-src =421.0.0`).

SQLCipher **4.22.0** (SQLite 3.55.0) já existe como `sqlcipher-src` 422, mas o rusqlite 0.44 ainda não o usa. Plano: acompanhar o próximo `libsqlite3-sys` que pinne `=422.0.0` e atualizar então.

- SQLCipher: [licença BSD](https://github.com/sqlcipher/sqlcipher/blob/master/LICENSE.md)
- SQLite: blessing (domínio público)
- libtomcrypt: WTFPL / public domain, conforme o crate

## OpenSSL (vendored)

O feature `bundled-sqlcipher-vendored-openssl` puxa `openssl-sys` **0.9.119**, que exige `openssl-src` **^400.0.1**. O lock resolve **400.1.1+4.1.1** (OpenSSL **4.1.1**, Apache-2.0).

O ADR 0001 pedia OpenSSL 3 nessa feature. OpenSSL **3.5** é LTS até **2030-04-08**; **4.1** tem suporte até **2027-11-23**. A linha 300 do `openssl-src` inclui 3.5.5 (`300.5.5+3.5.5`) e parou em 3.6.3 (`300.6.1`, fora de suporte desde 2026-11-01). **Não é viável** pinnear 3.5 LTS com rusqlite 0.44: `openssl-sys` 0.9.119 recusa `openssl-src ^300`. O 4.x neste protótipo é o que o `openssl-sys` vendored passou a exigir, não uma escolha de ciclo de vida.

This product includes software developed by the OpenSSL Project
for use in the OpenSSL Toolkit (https://www.openssl.org/).

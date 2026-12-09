# Yii2 Encrypted Attribute extension

[![Project Status: Active](https://www.repostatus.org/badges/latest/active.svg)](https://www.repostatus.org/#active)
[![Tests](https://github.com/TuzelKO/yii2-encrypted-attribute/actions/workflows/tests.yml/badge.svg)](https://github.com/TuzelKO/yii2-encrypted-attribute/actions/workflows/tests.yml)
[![Latest Version](https://img.shields.io/packagist/v/tuzelko/yii2-encrypted-attribute)](https://packagist.org/packages/tuzelko/yii2-encrypted-attribute)
[![PHP Version](https://img.shields.io/packagist/dependency-v/tuzelko/yii2-encrypted-attribute/php)](https://packagist.org/packages/tuzelko/yii2-encrypted-attribute)
[![Total Downloads](https://img.shields.io/packagist/dt/tuzelko/yii2-encrypted-attribute)](https://packagist.org/packages/tuzelko/yii2-encrypted-attribute)
[![License](https://img.shields.io/github/license/TuzelKO/yii2-encrypted-attribute)](https://github.com/TuzelKO/yii2-encrypted-attribute/blob/main/LICENSE)

Transparent at-rest encryption for [Yii2](https://www.yiiframework.com/) `ActiveRecord` attributes with pluggable ciphers (XSalsa20-Poly1305 secretbox, XChaCha20-Poly1305, or AES-256-GCM via openssl; the choice is always explicit).

Encrypted attributes hold ciphertext in the database; plain values are accessed through a virtual `{attribute}_decrypted` sibling. Versioned stored values are self-describing, so keys, ciphers, and associated data can be rotated without a big-bang re-encryption. The model can be serialized to cache, logged, or dumped without exposing plaintext — and the encryption key is never stored on the model or the behavior. Unversioned ciphertext is not self-describing, and rows stored as plaintext during migration carry plaintext until migrated (see the [cache caveat](#cache-safety-during-plaintext-migration)).

## Features

- **Versioned, self-describing envelope** — `v1:<profile_id>:<ciphertext>`; reads select the crypto profile from the value itself
- **Profile-based rotation** — key, cipher, and associated-data changes are expressed as additional profiles; rows from different profiles coexist in one column
- **Authenticated envelope header** — the outer profile ID is bound to the ciphertext, so tampering with it fails even when profiles share a key
- **Virtual accessors** — `$model->secret_decrypted = 'raw'` encrypts; reading it decrypts; every write through the accessor stores ciphertext
- **Authenticated encryption only** — tampered ciphertext fails loudly, never decrypts to garbage
- **Pluggable ciphers** — XSalsa20-Poly1305 secretbox, XChaCha20-Poly1305, or AES-256-GCM, always an explicit choice; custom algorithms via one interface
- **Random nonce per write** — equal plaintexts produce different ciphertexts
- **Cache-safe for encrypted rows** — a serialized model carries neither plaintext nor key material (see the [plaintext migration caveat](#cache-safety-during-plaintext-migration))
- **Key management included** — keys are resolved by name from [tuzelko/yii2-key-storage](https://github.com/TuzelKO/yii2-key-storage) via the DI container
- **Batch migration** — idempotent, cursorless, compare-and-swap re-encryption for plaintext and unversioned columns
- **Console command** — auto-registered `tuzelko-encrypted-attribute/reencrypt` migrates only unmigrated rows in batches without cursor or offset
- **Multiple attributes, configurable suffix** — one behavior covers any number of columns

## Requirements

- PHP >= 8.0
- ext-sodium (`SodiumSecretboxCipher`, `XChaCha20Poly1305Cipher`) **or** ext-openssl (`AesGcmCipher`) — checked lazily, only the extension of the cipher you actually use is needed
- yiisoft/yii2 ~2.0
- tuzelko/yii2-key-storage ^1.1 (installed automatically)

## Installation

```bash
composer require tuzelko/yii2-encrypted-attribute
```

## Quick start

### 1. Register a key provider in the DI container

```php
// config/main.php
use tuzelko\yii\keystorage\KeyProviderInterface;
use tuzelko\yii\keystorage\KeyStorage;
use tuzelko\yii\keystorage\types\SymmetricKey256;

'container' => [
    'singletons' => [
        KeyProviderInterface::class => static fn () => new KeyStorage([
            'keys' => [
                'appCrypto' => [
                    'base64' => getenv('APP_CRYPTO_KEY'), // 32 bytes, base64-encoded
                    'type'   => SymmetricKey256::class,
                ],
            ],
        ]),
    ],
],
```

Generate a key:

```bash
php -r "echo base64_encode(random_bytes(32)), PHP_EOL;"
```

### 2. Attach the behavior

The encrypted column must be a `TEXT`/`VARCHAR` (the stored value is text).

```php
use tuzelko\yii\encryptedattribute\ciphers\SodiumSecretboxCipher;
use tuzelko\yii\encryptedattribute\EncryptedAttributeBehavior;
use yii\db\ActiveRecord;

class Integration extends ActiveRecord
{
    public function behaviors(): array
    {
        return [
            [
                'class'        => EncryptedAttributeBehavior::class,
                'attributes'   => ['api_token', 'api_secret'],
                'profiles'     => [
                    'app-2026' => [
                        'keyName' => 'appCrypto',
                        'cipher'  => SodiumSecretboxCipher::class,
                    ],
                ],
                'writeProfile' => 'app-2026',
            ],
        ];
    }
}
```

### 3. Use the virtual accessors

```php
$integration = new Integration();
$integration->api_token_decrypted = $rawToken;   // encrypted on assignment
$integration->save();

echo $integration->api_token_decrypted;          // decrypted on read
echo $integration->api_token;                    // v1:app-2026:<base64 ciphertext> — safe to log

$integration->api_token_decrypted = null;        // clears the column
```

## Stored format and envelope

Writes use a versioned envelope:

```text
v1:<profile_id>:<ciphertext>
```

`profile_id` is a stable crypto-profile identifier matching `[A-Za-z0-9._-]+`; it is not a key name. The trailing part is the cipher's own storable base64 value (see [Ciphers](#ciphers)).

Before encryption, the behavior prepends a length-prefixed header to the plaintext:

```text
pack('N', strlen('v1:<profile_id>')) . 'v1:<profile_id>' . plaintext
```

The header is inside the authenticated ciphertext, while the outer profile ID selects the key/cipher/options. After decryption the header must match the outer profile exactly, so changing `v1:profile-a:` to `v1:profile-b:` fails even when both profiles use the same key, cipher, and options.

Reads are selected by the envelope; `writeProfile` is used only for writes. Envelope payloads must be canonical standard base64. Unknown profile IDs, unsupported envelope versions, malformed envelopes, non-canonical payloads, wrong keys/ciphers/options, and tampered headers always throw — they never fall back to plaintext or unversioned input. The exception is `unversioned` in `plaintext` mode, where non-envelope values are unauthenticated by definition (see below).

## Configuration

### Common properties

| Property     | Type     | Default        | Description                                      |
|--------------|----------|----------------|--------------------------------------------------|
| `attributes` | `array`  | `[]`           | Physical column names to virtualize              |
| `suffix`     | `string` | `'_decrypted'` | Suffix of the virtual accessor                   |

### Profile configuration

| Property       | Type     | Default                   | Description                                                                                          |
|----------------|----------|---------------------------|------------------------------------------------------------------------------------------------------|
| `profiles`     | `array`  | `[]`                      | Profile ID => `keyName`, `cipher`, optional `cipherOptions`, optional `cipherOptionMethods`; required  |
| `writeProfile` | `string` | —                         | Profile ID used for writes; required and must name a defined profile                             |
| `unversioned`  | `?array` | `['mode' => 'plaintext']` | How values without a valid envelope are interpreted (see [Non-envelope values](#non-envelope-values)) |

Each profile accepts:

| Key                   | Type                            | Description                                                          |
|-----------------------|---------------------------------|----------------------------------------------------------------------|
| `keyName`             | `string`                        | Key name resolved through `KeyProviderInterface::getRaw()`           |
| `cipher`              | `CipherInterface\|class-string` | Encryption algorithm for this profile                                |
| `cipherOptions`       | `array`                         | Static per-call cipher options, keyed by the cipher's `OPTION_*`     |
| `cipherOptionMethods` | `array`                         | Dynamic options: option key => owner method name                     |

Several profiles may point to the same `keyName`; that is how a cipher or associated-data rotation reuses the same raw key. A profile ID is an immutable description: never change its key/cipher/options after data was written with it — add a new profile ID and rotate instead.

### Non-envelope values

`unversioned` decides how a value without a valid envelope is interpreted:

```php
'unversioned' => ['mode' => 'plaintext'],                       // existing plaintext; the default
'unversioned' => ['mode' => 'profile', 'profile' => 'legacy'],  // unversioned ciphertext, decrypt with "legacy"
'unversioned' => null,                                          // reject every unversioned value
```

- **`mode=plaintext`** (default) — the value is existing plaintext, returned as-is; writes are versioned. This is the mode for installing the package on a plaintext column. Only the `mode` key is allowed.
- **`mode=profile`** — the value is unversioned ciphertext, decrypted with the named profile. `profile` is required, must be a valid profile ID defined in `profiles`, and must reproduce the `keyName`, `cipher`, and options used for those values. Only the `mode` and `profile` keys are allowed.
- **`null`** — any non-envelope value throws. This is the fail-closed mode for a column that must contain only versioned values.

Plaintext and unversioned ciphertext cannot be distinguished safely in the same column, so pick one mode per column. A value that starts with `v<digits>:` is always treated as an envelope and throws if malformed or unsupported, including in plaintext mode. Invalid `unversioned` configuration — missing mode, unknown mode, unknown key, a `profile` key on plaintext mode, or a missing/invalid/undefined profile on profile mode — throws `InvalidConfigException` on behavior init.

**Stripped-envelope caveat:** if an attacker removes the outer `v1:<profile_id>:` prefix, the remaining value is still valid ciphertext for the same key. Plaintext and profile modes cannot distinguish it from legitimate unversioned data, because the unversioned format has no marker. After migration set `unversioned => null`; then every unversioned value is rejected and the downgrade path is closed.

## Ciphers

There is intentionally **no default cipher** — the algorithm a model uses must be visible in its configuration.

| Cipher                    | Algorithm                 | Requires    | Key      | Stored payload                                   |
|---------------------------|---------------------------|-------------|----------|--------------------------------------------------|
| `SodiumSecretboxCipher`   | XSalsa20-Poly1305         | ext-sodium  | 32 bytes | `base64(nonce[24] \|\| ciphertext)`              |
| `XChaCha20Poly1305Cipher` | XChaCha20-Poly1305 (IETF) | ext-sodium  | 32 bytes | `base64(nonce[24] \|\| ciphertext)`              |
| `AesGcmCipher`            | AES-256-GCM               | ext-openssl | 32 bytes | `base64(nonce[12] \|\| tag[16] \|\| ciphertext)` |

All three are authenticated and use a fresh random nonce per write; nonce sizes are collision-safe for random generation. The two AEAD ciphers (`XChaCha20Poly1305Cipher`, `AesGcmCipher`) additionally support associated data; `SodiumSecretboxCipher` is authenticated encryption without an AD interface. Algorithms with short nonces unsafe for random use (ChaCha20-Poly1305 IETF) or without built-in authentication (AES-CBC) are intentionally not shipped.

The extension check happens lazily, when the cipher is first used — environments without ext-sodium can install the package and use `AesGcmCipher` freely.

A custom algorithm is a class implementing `CipherInterface` (`encrypt`/`decrypt`, authenticated encryption with a fresh random nonce per call). In the envelope format, `encrypt()` must return canonical standard base64 with padding — no whitespace and no URL-safe alphabet; `Envelope` rejects other forms instead of normalizing them. Extend `AbstractCipher` to get strict option validation for free.

## Associated data and cipher options

Each cipher declares the per-call options it understands as its own `OPTION_*` class constants; unknown options are rejected with an exception, never silently ignored. The AEAD ciphers (`XChaCha20Poly1305Cipher`, `AesGcmCipher`) support **associated data** — authenticated but unencrypted context the ciphertext is cryptographically bound to. `SodiumSecretboxCipher` does not support associated data or per-call options.

Options are configured per profile, so different profiles can bind different context even with the same key:

```php
use tuzelko\yii\encryptedattribute\ciphers\XChaCha20Poly1305Cipher;

'profiles' => [
    'app-2026' => [
        'keyName' => 'appCrypto',
        'cipher'  => XChaCha20Poly1305Cipher::class,
        'cipherOptionMethods' => [
            XChaCha20Poly1305Cipher::OPTION_AD => 'encryptionContext',
        ],
    ],
],
'writeProfile' => 'app-2026',
```

```php
// on the owner model:
public function encryptionContext(string $attribute): string
{
    return self::tableName() . '.' . $attribute;
}
```

The context must be immutable and identical on encrypt and decrypt; the same owner method is used by every operation on that profile.

Options come in two flavors: static literals in `cipherOptions`, and dynamic values in `cipherOptionMethods` — owner method names (validator-style), called on every operation with the physical attribute name. The same options must reproduce on decrypt, so derive them only from **immutable** context:

- Encryption happens at assignment time: a generated primary key does not exist yet on a new record. Include the PK in the AD only if your application sets it before assigning the encrypted value (e.g. client-generated UUIDs).
- AD cannot be retrofitted into a stable profile: values encrypted without AD decrypt only without AD (and vice versa). To change AD, register a new profile with the new options and re-encrypt the rows into it.

**Closures are deliberately not supported** (rejected at init, including inside nested option arrays): behaviors are serialized together with their owner, so a Closure in the configuration would make the model uncacheable. Method names are plain strings and keep the owner fully serializable.

## Rotation

Adding a profile and switching `writeProfile` changes writes only; rows written with other profiles remain readable because the envelope selects their profile:

```php
'profiles' => [
    'app-2025' => [
        'keyName' => 'appCryptoOld',
        'cipher'  => SodiumSecretboxCipher::class,
    ],
    'app-2026' => [
        'keyName' => 'appCrypto',
        'cipher'  => XChaCha20Poly1305Cipher::class,
    ],
],
'writeProfile' => 'app-2026',
```

After running the [batch migration](#migrating-existing-data):

- A migrated **unversioned ciphertext column** must set `unversioned => null`. Leaving profile mode configured keeps the stripped-envelope downgrade path open.
- A migrated **plaintext column** must set `unversioned => null` as well.
- Only after the migration is complete and verified may you remove profiles and keys that no stored value references.

The same procedure rotates a key (`keyName` changes), a cipher, or associated data. Multiple profiles may share one `keyName` when only the cipher/AD changes.

## Deployment and cutover

Every node that reads or writes the column must use profile configuration before versioned values are written. Nodes that do not understand the envelope cannot read versioned values.

For a column that already contains unversioned ciphertext, configure `unversioned` profile mode with a profile that matches the key, cipher, and options used for those values. For a plaintext column, use plaintext mode.

Use a maintenance write freeze or a blue-green cutover:

1. Deploy the package to every node with `profiles` + `writeProfile` for the column. For unversioned ciphertext, also configure `unversioned => ['mode' => 'profile', 'profile' => 'legacy']`; for plaintext, keep the default `unversioned => ['mode' => 'plaintext']`. Verify the deployment before allowing writes.
2. Stop writes or switch all traffic to an environment where every node uses this profile configuration. Do not serve readers that cannot understand the envelope.
3. Resume writes. Writes produce versioned envelopes; unversioned or plaintext values are read through the configured `unversioned` mode. Run the batch migration once every writer uses profile configuration.
4. After the migration is complete and verified, set `unversioned => null` for the column. Then remove profiles and keys that no stored value references.

### Cache safety during plaintext migration

While a column contains plaintext rows and `unversioned` is in `plaintext` mode, loading such a row puts plaintext into the model's physical attribute. Serializing or caching that model carries the plaintext, and the usual tamper/authentication guarantees do not apply to those non-envelope values. Migrate plaintext rows or avoid caching them, then set `unversioned => null` to restore fail-closed behavior. Plaintext mode also cannot detect a stripped versioned envelope because it does not decrypt; `unversioned => null` removes that gap. The same caveat applies while `unversioned` uses profile mode: a stripped outer envelope is indistinguishable from valid unversioned ciphertext, so close the window with `unversioned => null` after migration.

## Migrating existing data

The package auto-registers the `tuzelko-encrypted-attribute/reencrypt` console command through Composer bootstrap. No `controllerMap` entry is required.

The command selects only rows where at least one target attribute is not already stored with the behavior's `writeProfile`. Every query uses `LIMIT batch` without `OFFSET` or a cursor. Migrated rows disappear from the selection, so UUID and composite primary keys work without a resume token.

```bash
# One batch
./yii tuzelko-encrypted-attribute/reencrypt Integration api_token,api_secret --batch=500

# All unmigrated rows
./yii tuzelko-encrypted-attribute/reencrypt Integration api_token,api_secret --batch=500 --all
```

| Argument / option | Default | Description |
|-------------------|---------|-------------|
| `model`           | —       | Active Record class name; it must be autoloadable and pass migration validation |
| `attributes`      | —       | Comma-separated physical encrypted column names; surrounding whitespace is trimmed |
| `--batch=N`       | `1000`  | Rows selected per query; must be at least 1 |
| `--all`           | `false` | Keep processing batches until no unmigrated rows remain |
| `--retries=N`     | `3`     | Maximum consecutive batches without encryption progress under `--all` before exiting with code 3 |

Each batch prints one line:

```text
scanned=500 encrypted=498 skipped=2 conflicts=0
```

- `scanned` — rows selected by the unmigrated filter;
- `encrypted` — rows with at least one rewritten column;
- `skipped` — selected rows that became current before the update;
- `conflicts` — rows whose compare-and-swap update matched nothing.

Without `--all`, the command processes exactly one batch. With `--all`, it keeps selecting the remaining unmigrated rows until a query returns `scanned=0`. If batches make no encryption progress, it stops after `--retries` consecutive attempts.

Exit codes:

- `0` — success; in one-batch mode this means only that the batch was clean;
- `3` — conflicts or repeated lack of progress remain;
- `1` — invalid options, model/attribute misconfiguration, or decryption failure.

Run the command after every writer uses the same profile configuration. A plaintext column keeps the default `unversioned => ['mode' => 'plaintext']` until migration completes; an unversioned ciphertext column uses `unversioned => ['mode' => 'profile', 'profile' => 'legacy']`. After a clean run set `unversioned => null`.

The selection filter compares the envelope prefix byte-exactly, so it is independent of column collation and does not use `LIKE` wildcards. Current-profile rows are excluded by SQL and are not re-authenticated by this command; normal model reads authenticate them. Every selected row is authenticated through the virtual accessor before any update.

CAS remains byte-exact and uses database-produced tokens from the same loading query. It compares the full primary key, including composite keys, plus the old value of every column being rewritten. Custom `find()` scopes control visibility; `indexBy` and `offset` are reset because the command owns batching.

This is typically a one-off deploy step. Cron is optional: because each invocation selects only unmigrated rows, one-batch mode can simply be run repeatedly without storing a cursor.

## How it works

- **Stored format**: `v1:<profile_id>:<cipher payload>`; the cipher payload must be canonical standard base64 of nonce and ciphertext (exact layout per cipher, see [Ciphers](#ciphers)); the nonce is generated fresh for every assignment.
- **Key resolution is lazy**: the key is fetched from the container-registered `KeyProviderInterface` at encrypt/decrypt time, never kept on the behavior or the owner. A model serialized into Redis/Valkey (or any cache) contains only ciphertext, except for rows stored as plaintext in plaintext mode.
- **Authentication**: versioned values authenticate the envelope header and payload. Unversioned values authenticate only the ciphertext; an attacker who strips the outer envelope leaves a value indistinguishable from valid unversioned ciphertext. Set `unversioned => null` after migration to reject every unversioned value. Plaintext-mode values are not decrypted and therefore cannot be authenticated; the same fail-closed setting closes that gap.

## Why the key cannot be passed directly

The behavior deliberately accepts only a key **name** — there is no `key` property and never will be. This is not an inconvenience, it is the security model:

In Yii2, behaviors are serialized together with their owner. If the raw key (or anything that memoizes it) lived on the behavior, then every `serialize($model)` — caching an AR model in Redis/Valkey, storing it in a session, queueing it in a job payload — would write the encryption key right next to the ciphertext it protects. One `KEYS *` away from a full decrypt.

With the key-storage indirection the serialized model carries only the key *name* (a meaningless string), while the actual bytes live in the [tuzelko/yii2-key-storage](https://github.com/TuzelKO/yii2-key-storage) component inside the DI container and are resolved at encrypt/decrypt time. The test suite asserts this invariant: a serialized model contains neither plaintext nor key material.

## Searching and indexing

Ciphertexts are randomized, so encrypted columns **cannot be searched, compared, or indexed** by plaintext. Keep values that must be queryable out of `attributes`, or store a separate deterministic digest (e.g. HMAC) alongside for lookups.

## Error handling

| Condition                                                       | Result                                              |
|-----------------------------------------------------------------|-----------------------------------------------------|
| Invalid profile or unversioned configuration (`profiles`, `writeProfile`, `unversioned`, profile entries) | `yii\base\InvalidConfigException` on behavior init  |
| Key unknown / malformed / wrong length                          | `tuzelko\yii\keystorage\InvalidKeyException`        |
| Unknown profile ID in a stored envelope                         | `RuntimeException`                                  |
| Malformed or unsupported envelope version                       | `RuntimeException`                                  |
| Non-canonical standard base64 envelope payload on read           | `RuntimeException`                                  |
| Non-canonical base64 returned by a custom cipher on write        | `InvalidArgumentException`                          |
| Tampered payload or outer profile ID                            | `RuntimeException` (tag mismatch or header mismatch)|
| Unversioned value while `unversioned=null`                     | `RuntimeException`                                  |
| Wrong key, cipher, or associated data                           | `RuntimeException` (authentication tag mismatch)    |
| Malformed unversioned ciphertext                                 | `RuntimeException`                                  |
| Unknown / unsupported / invalid cipher option                   | `InvalidArgumentException`                          |
| Selected migration row cannot be decrypted or authenticated    | `RuntimeException`                                  |
| Migration on missing/non-physical attribute or unsupported driver         | `InvalidConfigException`                         |

## Running tests

```bash
make test
```

Tests run inside Docker (PHP 8.3 + SQLite) with no local setup required.

## License

MIT — see [LICENSE](LICENSE).

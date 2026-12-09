<?php

namespace tuzelko\yii\encryptedattribute\ciphers;

use RuntimeException;

/**
 * XSalsa20-Poly1305 authenticated encryption via sodium_crypto_secretbox.
 *
 * Supports no per-call options: secretbox predates the AEAD interface and
 * cannot bind associated data — pick XChaCha20Poly1305Cipher or AesGcmCipher
 * when context binding is needed.
 *
 * Stored format: base64(nonce || ciphertext), SODIUM_BASE64_VARIANT_ORIGINAL.
 * Key: 32 raw bytes (SymmetricKey256 in tuzelko/yii2-key-storage).
 *
 * Requires ext-sodium.
 */
class SodiumSecretboxCipher extends AbstractCipher
{
    public function __construct()
    {
        if (!extension_loaded('sodium')) {
            throw new RuntimeException(self::class . ' requires ext-sodium.');
        }
    }

    /**
     * @throws \SodiumException when libsodium rejects the key or primitive input.
     */
    public function encrypt(string $plaintext, string $key, array $options = []): string
    {
        $this->validateOptions($options);

        $nonce      = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $ciphertext = sodium_crypto_secretbox($plaintext, $nonce, $key);

        return sodium_bin2base64($nonce . $ciphertext, SODIUM_BASE64_VARIANT_ORIGINAL);
    }

    /**
     * @throws \SodiumException when libsodium rejects the key or another primitive operation.
     * @throws RuntimeException when the value is malformed (including invalid base64),
     *                          tampered with, or encrypted with a different key.
     */
    public function decrypt(string $encoded, string $key, array $options = []): string
    {
        $this->validateOptions($options);

        try {
            $blob = sodium_base642bin($encoded, SODIUM_BASE64_VARIANT_ORIGINAL);
        } catch (\SodiumException $e) {
            throw new RuntimeException('Failed to decrypt attribute: value is malformed.', 0, $e);
        }

        if (strlen($blob) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES) {
            throw new RuntimeException('Failed to decrypt attribute: value is malformed.');
        }

        $nonce      = substr($blob, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $ciphertext = substr($blob, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);

        $plaintext = sodium_crypto_secretbox_open($ciphertext, $nonce, $key);

        if ($plaintext === false) {
            throw new RuntimeException('Failed to decrypt attribute: authentication tag mismatch.');
        }

        return $plaintext;
    }
}
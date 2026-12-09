<?php

namespace tuzelko\yii\encryptedattribute;

use InvalidArgumentException;
use RuntimeException;

/**
 * Strict builder and parser for the self-describing stored format:
 *
 *   v1:<profile_id>:<base64 ciphertext>
 *
 * A value that starts with `v<digits>:` is always treated as an envelope:
 * malformed and unsupported versions fail closed instead of falling back to
 * plaintext or a legacy format.
 *
 * The authenticated header is prepended to the plaintext before encryption as
 * `pack('N', strlen($header)) . $header`; decryption verifies it before the
 * plaintext is returned. This binds the outer profile identifier to the
 * ciphertext even when several profiles share the same key, cipher, and
 * options.
 */
final class Envelope
{
    public const VERSION = 1;

    public function __construct(
        public int $version,
        public string $profileId,
        public string $payload,
    ) {
    }

    public static function encode(string $profileId, string $payload): string
    {
        if (!self::isValidProfileId($profileId)) {
            throw new InvalidArgumentException(self::invalidProfileIdMessage($profileId));
        }

        if (!self::isValidPayload($payload)) {
            throw new InvalidArgumentException(
                'Encryption envelope payload must be non-empty canonical standard base64.'
            );
        }

        return 'v' . self::VERSION . ':' . $profileId . ':' . $payload;
    }

    /**
     * Returns null when the value is not envelope-like, throws for every value
     * that is envelope-like but malformed or of an unsupported version.
     */
    public static function decode(string $value): ?self
    {
        if (preg_match('/^v([0-9]+):/', $value, $matches) !== 1) {
            return null;
        }

        if ($matches[1] !== (string) self::VERSION) {
            throw new RuntimeException(sprintf(
                'Unsupported encryption envelope version "v%s"; only v%d is supported.',
                $matches[1],
                self::VERSION,
            ));
        }

        $parts = explode(':', $value, 3);

        if (count($parts) !== 3) {
            throw new RuntimeException('Malformed encryption envelope: expected "v1:<profile_id>:<base64 ciphertext>".');
        }

        [, $profileId, $payload] = $parts;

        if (!self::isValidProfileId($profileId)) {
            throw new RuntimeException(self::invalidProfileIdMessage($profileId));
        }

        if (!self::isValidPayload($payload)) {
            throw new RuntimeException('Malformed encryption envelope: ciphertext is not canonical standard base64.');
        }

        return new self(self::VERSION, $profileId, $payload);
    }

    public static function isValidProfileId(string $profileId): bool
    {
        return $profileId !== '' && preg_match('/^[A-Za-z0-9._-]+\z/', $profileId) === 1;
    }

    public static function header(string $profileId): string
    {
        if (!self::isValidProfileId($profileId)) {
            throw new InvalidArgumentException(self::invalidProfileIdMessage($profileId));
        }

        return 'v' . self::VERSION . ':' . $profileId;
    }

    public static function protectHeader(string $header, string $plaintext): string
    {
        return pack('N', strlen($header)) . $header . $plaintext;
    }

    public static function unprotectHeader(string $protected, string $expectedHeader): string
    {
        if (strlen($protected) < 4) {
            throw new RuntimeException('Failed to decrypt attribute: encrypted value has no envelope header.');
        }

        $length = unpack('Nlength', substr($protected, 0, 4))['length'];

        if ($length !== strlen($expectedHeader) || substr($protected, 4, $length) !== $expectedHeader) {
            throw new RuntimeException(
                'Failed to decrypt attribute: envelope header mismatch; the value was encrypted for a different profile.'
            );
        }

        return substr($protected, 4 + $length);
    }

    private static function isValidPayload(string $payload): bool
    {
        $decoded = base64_decode($payload, true);

        return $decoded !== false
            && $decoded !== ''
            && base64_encode($decoded) === $payload;
    }

    private static function invalidProfileIdMessage(string $profileId): string
    {
        return sprintf(
            'Invalid encryption profile ID "%s": expected a non-empty string of letters, digits, ".", "_" or "-".',
            $profileId,
        );
    }
}

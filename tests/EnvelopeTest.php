<?php

namespace tuzelko\yii\encryptedattribute\tests;

use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use tuzelko\yii\encryptedattribute\ciphers\CipherInterface;
use tuzelko\yii\encryptedattribute\Envelope;

class EnvelopeTest extends TestCase
{
    public function testEncodeDecodeRoundtrip(): void
    {
        $payload = base64_encode(random_bytes(48));
        $encoded = Envelope::encode('profile-1', $payload);

        $this->assertSame('v1:profile-1:' . $payload, $encoded);

        $decoded = Envelope::decode($encoded);

        $this->assertNotNull($decoded);
        $this->assertSame(1, $decoded->version);
        $this->assertSame('profile-1', $decoded->profileId);
        $this->assertSame($payload, $decoded->payload);
    }

    public function nonEnvelopeProvider(): array
    {
        return [
            'plain text'      => ['top secret'],
            'empty string'    => [''],
            'version only'    => ['v1'],
            'not a version'   => ['version1:profile:AAAA'],
            'uppercase'       => ['V1:profile:AAAA'],
            'embedded marker' => ['prefix v1:profile:AAAA'],
        ];
    }

    /**
     * @dataProvider nonEnvelopeProvider
     */
    public function testDecodeReturnsNullForNonEnvelope(string $value): void
    {
        $this->assertNull(Envelope::decode($value));
    }

    public function malformedEnvelopeProvider(): array
    {
        return [
            'no profile or payload' => ['v1:'],
            'no payload'            => ['v1:profile'],
            'empty profile'         => ['v1::AAAA'],
            'profile with space'    => ['v1:bad profile:AAAA'],
            'empty payload'         => ['v1:profile:'],
            'invalid base64'        => ['v1:profile:not base64!'],
            'whitespace payload'    => ['v1:profile:AAAA '],
            'missing padding'       => ['v1:profile:AAA'],
            'non-zero padding bits' => ['v1:profile:AR=='],
            'too many separators'   => ['v1:profile:AAAA:BBBB'],
        ];
    }

    /**
     * @dataProvider malformedEnvelopeProvider
     */
    public function testDecodeRejectsMalformedEnvelope(string $value): void
    {
        $this->expectException(RuntimeException::class);
        Envelope::decode($value);
    }

    public function unsupportedVersionProvider(): array
    {
        return [
            'v0'  => ['v0:profile:AAAA'],
            'v2'  => ['v2:profile:AAAA'],
            'v01' => ['v01:profile:AAAA'],
            'v10' => ['v10:profile:AAAA'],
        ];
    }

    /**
     * @dataProvider unsupportedVersionProvider
     */
    public function testDecodeRejectsUnsupportedVersion(string $value): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Unsupported encryption envelope version');
        Envelope::decode($value);
    }

    public function testProfileIdValidation(): void
    {
        foreach (['a', '0', 'A.B_c-d', 'profile.2026'] as $valid) {
            $this->assertTrue(Envelope::isValidProfileId($valid), $valid);
        }

        foreach (['', 'has space', 'has:colon', 'has/slash', 'юникод', "newline\n"] as $invalid) {
            $this->assertFalse(Envelope::isValidProfileId($invalid), $invalid);
        }
    }

    public function testEncodeRejectsInvalidProfileId(): void
    {
        $this->expectException(InvalidArgumentException::class);
        Envelope::encode('bad profile', base64_encode('x'));
    }

    public function testEncodeRejectsEmptyPayload(): void
    {
        $this->expectException(InvalidArgumentException::class);
        Envelope::encode('profile', '');
    }

    public function testEncodeRejectsNonBase64Payload(): void
    {
        $this->expectException(InvalidArgumentException::class);
        Envelope::encode('profile', 'not base64!');
    }

    public function nonCanonicalPayloadProvider(): array
    {
        return [
            'whitespace'          => [base64_encode('payload') . "\n"],
            'missing padding'     => [rtrim(base64_encode('payload'), '=')],
            'non-zero pad bits'   => ['AR=='],
        ];
    }

    /**
     * @dataProvider nonCanonicalPayloadProvider
     */
    public function testEncodeRejectsNonCanonicalPayload(string $payload): void
    {
        $this->expectException(InvalidArgumentException::class);
        Envelope::encode('profile', $payload);
    }

    public function testUnpaddedBase64FromCustomCipherIsRejectedByEnvelope(): void
    {
        $cipher = new class implements CipherInterface {
            public function encrypt(string $plaintext, string $key, array $options = []): string
            {
                return rtrim(base64_encode($plaintext), '=');
            }

            public function decrypt(string $encoded, string $key, array $options = []): string
            {
                throw new RuntimeException('not used');
            }
        };

        $payload = $cipher->encrypt('payload', 'key');

        $this->assertNotSame('=', substr($payload, -1));

        $this->expectException(InvalidArgumentException::class);
        Envelope::encode('profile', $payload);
    }

    /**
     * @dataProvider nonCanonicalPayloadProvider
     */
    public function testDecodeRejectsNonCanonicalPayload(string $payload): void
    {
        $this->expectException(RuntimeException::class);
        Envelope::decode('v1:profile:' . $payload);
    }

    public function testHeaderProtectionRoundtrip(): void
    {
        $header   = Envelope::header('profile-1');
        $payload  = 'binary' . "\0" . 'plaintext';
        $protected = Envelope::protectHeader($header, $payload);

        $this->assertSame($header, substr($protected, 4, strlen($header)));
        $this->assertSame(strlen($header), unpack('Nlength', substr($protected, 0, 4))['length']);
        $this->assertSame($payload, Envelope::unprotectHeader($protected, $header));
    }

    public function testUnprotectRejectsDifferentHeader(): void
    {
        $protected = Envelope::protectHeader(Envelope::header('profile-a'), 'secret');

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('header mismatch');
        Envelope::unprotectHeader($protected, Envelope::header('profile-b'));
    }

    public function testUnprotectRejectsTruncatedHeader(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('no envelope header');
        Envelope::unprotectHeader('abc', Envelope::header('profile'));
    }

    public function testUnprotectRejectsForgedLength(): void
    {
        $protected = pack('N', 1000) . Envelope::header('profile') . 'secret';

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('header mismatch');
        Envelope::unprotectHeader($protected, Envelope::header('profile'));
    }
}

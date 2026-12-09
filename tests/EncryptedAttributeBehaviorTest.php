<?php

namespace tuzelko\yii\encryptedattribute\tests;

use PHPUnit\Framework\TestCase;
use RuntimeException;
use tuzelko\yii\encryptedattribute\ciphers\AesGcmCipher;
use tuzelko\yii\encryptedattribute\ciphers\SodiumSecretboxCipher;
use tuzelko\yii\encryptedattribute\ciphers\XChaCha20Poly1305Cipher;
use tuzelko\yii\encryptedattribute\EncryptedAttributeBehavior;
use tuzelko\yii\encryptedattribute\tests\fixtures\Vault;
use tuzelko\yii\keystorage\InvalidKeyException;
use tuzelko\yii\keystorage\KeyProviderInterface;
use tuzelko\yii\keystorage\KeyStorage;
use tuzelko\yii\keystorage\types\SymmetricKey256;
use yii\base\InvalidConfigException;

class EncryptedAttributeBehaviorTest extends TestCase
{
    private const RAW_KEY = '0123456789abcdef0123456789abcdef';

    protected function setUp(): void
    {
        parent::setUp();

        \Yii::$container->setSingleton(KeyProviderInterface::class, static fn () => new KeyStorage([
            'keys' => [
                'main' => ['base64' => base64_encode(self::RAW_KEY), 'type' => SymmetricKey256::class],
            ],
        ]));

        \Yii::$app->db->createCommand('DELETE FROM vault')->execute();
    }

    protected function tearDown(): void
    {
        \Yii::$container->clear(KeyProviderInterface::class);
        parent::tearDown();
    }

    private function attachProfile(Vault $model, array $profile, array $overrides = []): void
    {
        $model->detachBehavior('encryption');
        $model->attachBehavior('encryption', $overrides + [
            'class'        => EncryptedAttributeBehavior::class,
            'attributes'   => ['secret', 'token'],
            'profiles'     => ['main' => $profile],
            'writeProfile' => 'main',
        ]);
    }

    // -------------------------------------------------------------------------
    // Virtual accessors
    // -------------------------------------------------------------------------

    public function testSetStoresEncryptedValueInPhysicalAttribute(): void
    {
        $model = new Vault();
        $model->secret_decrypted = 'top secret';

        $this->assertNotNull($model->secret);
        $this->assertNotSame('top secret', $model->secret);
        $this->assertStringNotContainsString('top secret', $model->secret);
        $this->assertMatchesRegularExpression('/^v1:main:/', $model->secret);

        // Stored payload: base64(nonce || ciphertext), nonce is 24 bytes.
        $payload = substr($model->secret, strlen('v1:main:'));
        $blob    = sodium_base642bin($payload, SODIUM_BASE64_VARIANT_ORIGINAL);
        $this->assertGreaterThan(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES, strlen($blob));
    }

    public function testGetDecryptsBackToOriginalValue(): void
    {
        $model = new Vault();
        $model->secret_decrypted = 'top secret';

        $this->assertSame('top secret', $model->secret_decrypted);
    }

    public function testNullRoundtrip(): void
    {
        $model = new Vault();
        $model->secret_decrypted = null;

        $this->assertNull($model->secret);
        $this->assertNull($model->secret_decrypted);
        $this->assertFalse(isset($model->secret_decrypted));
    }

    public function testIssetReflectsPhysicalAttribute(): void
    {
        $model = new Vault();
        $this->assertFalse(isset($model->secret_decrypted));

        $model->secret_decrypted = 'x';
        $this->assertTrue(isset($model->secret_decrypted));
    }

    public function testAttributesAreEncryptedIndependently(): void
    {
        $model = new Vault();
        $model->secret_decrypted = 'one';
        $model->token_decrypted  = 'two';

        $this->assertSame('one', $model->secret_decrypted);
        $this->assertSame('two', $model->token_decrypted);
        $this->assertNotSame($model->secret, $model->token);
    }

    public function testNonConfiguredAttributeIsNotVirtualized(): void
    {
        $model = new Vault();

        $this->expectException(\yii\base\UnknownPropertyException::class);
        $model->note_decrypted = 'plain';
    }

    public function testEncryptionIsRandomized(): void
    {
        // Fresh random nonce per encryption: same plaintext must not produce equal ciphertexts.
        $a = new Vault();
        $b = new Vault();
        $a->secret_decrypted = 'same value';
        $b->secret_decrypted = 'same value';

        $this->assertNotSame($a->secret, $b->secret);
    }

    // -------------------------------------------------------------------------
    // Persistence
    // -------------------------------------------------------------------------

    public function testValueSurvivesSaveAndReload(): void
    {
        $model = new Vault();
        $model->secret_decrypted = 'persisted secret';
        $this->assertTrue($model->save());

        $reloaded = Vault::findOne($model->id);
        $this->assertSame('persisted secret', $reloaded->secret_decrypted);
    }

    public function testDatabaseRowHoldsCiphertextOnly(): void
    {
        $model = new Vault();
        $model->secret_decrypted = 'persisted secret';
        $model->save();

        $rawColumn = \Yii::$app->db
            ->createCommand('SELECT secret FROM vault WHERE id = :id', [':id' => $model->id])
            ->queryScalar();

        $this->assertStringNotContainsString('persisted secret', $rawColumn);
    }

    public function testSerializedModelCarriesNeitherPlaintextNorKey(): void
    {
        $model = new Vault();
        $model->secret_decrypted = 'cache me if you can';

        $serialized = serialize($model);

        $this->assertStringNotContainsString('cache me if you can', $serialized);
        $this->assertStringNotContainsString(self::RAW_KEY, $serialized);
    }

    // -------------------------------------------------------------------------
    // Errors
    // -------------------------------------------------------------------------

    public function testTamperedCiphertextIsRejected(): void
    {
        $model = new Vault();
        $model->secret_decrypted = 'integrity matters';

        $prefix  = 'v1:main:';
        $payload = substr($model->secret, strlen($prefix));
        $blob    = sodium_base642bin($payload, SODIUM_BASE64_VARIANT_ORIGINAL);
        $blob[strlen($blob) - 1] = $blob[-1] === 'x' ? 'y' : 'x'; // flip the last ciphertext byte
        $model->secret = $prefix . sodium_bin2base64($blob, SODIUM_BASE64_VARIANT_ORIGINAL);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('authentication tag mismatch');
        $model->secret_decrypted;
    }

    public function testMissingProfilesIsRejectedOnInit(): void
    {
        $this->expectException(InvalidConfigException::class);
        $this->expectExceptionMessage('$profiles must not be empty');

        new EncryptedAttributeBehavior(['attributes' => ['secret']]);
    }

    public function testMissingWriteProfileIsRejectedOnInit(): void
    {
        $this->expectException(InvalidConfigException::class);
        $this->expectExceptionMessage('$writeProfile must be set');

        new EncryptedAttributeBehavior([
            'attributes' => ['secret'],
            'profiles'   => [
                'main' => ['keyName' => 'main', 'cipher' => SodiumSecretboxCipher::class],
            ],
        ]);
    }

    public function testUnversionedDefaultsToPlaintextMode(): void
    {
        $behavior = new EncryptedAttributeBehavior([
            'attributes'   => ['secret'],
            'profiles'     => [
                'main' => ['keyName' => 'main', 'cipher' => SodiumSecretboxCipher::class],
            ],
            'writeProfile' => 'main',
        ]);

        $this->assertSame(['mode' => 'plaintext'], $behavior->unversioned);
    }

    public function testNullUnversionedIsAcceptedOnInit(): void
    {
        $behavior = new EncryptedAttributeBehavior([
            'attributes'   => ['secret'],
            'profiles'     => [
                'main' => ['keyName' => 'main', 'cipher' => SodiumSecretboxCipher::class],
            ],
            'writeProfile' => 'main',
            'unversioned'  => null,
        ]);

        $this->assertNull($behavior->unversioned);
    }

    public function testNullUnversionedRejectsUnversionedDataButStillReadsVersionedValues(): void
    {
        $model = new Vault();
        $this->attachProfile(
            $model,
            ['keyName' => 'main', 'cipher' => SodiumSecretboxCipher::class],
            ['unversioned' => null],
        );
        $model->secret_decrypted = 'versioned secret';
        $this->assertTrue($model->save());

        $reloaded = Vault::findOne($model->id);
        $this->attachProfile(
            $reloaded,
            ['keyName' => 'main', 'cipher' => SodiumSecretboxCipher::class],
            ['unversioned' => null],
        );
        $this->assertSame('versioned secret', $reloaded->secret_decrypted);

        $reloaded->secret = 'unversioned plaintext';

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('unversioned values are rejected');
        $reloaded->secret_decrypted;
    }

    public function testUnknownKeyNameBubblesUpFromProvider(): void
    {
        $model = new Vault();
        $this->attachProfile($model, ['keyName' => 'missing', 'cipher' => SodiumSecretboxCipher::class]);

        $this->expectException(InvalidKeyException::class);
        $model->secret_decrypted = 'boom';
    }

    // -------------------------------------------------------------------------
    // Cipher selection
    // -------------------------------------------------------------------------

    public function testAlternativeCipherWorksEndToEnd(): void
    {
        $model = new Vault();
        $this->attachProfile($model, ['keyName' => 'main', 'cipher' => AesGcmCipher::class]);

        $model->secret_decrypted = 'gcm secret';
        $this->assertTrue($model->save());

        $reloaded = Vault::findOne($model->id);
        $this->attachProfile($reloaded, ['keyName' => 'main', 'cipher' => new AesGcmCipher()]);

        $this->assertSame('gcm secret', $reloaded->secret_decrypted);
    }

    public function testInvalidCipherIsRejectedOnInit(): void
    {
        $model = new Vault();
        $model->detachBehavior('encryption');

        $this->expectException(InvalidConfigException::class);
        $model->attachBehavior('encryption', [
            'class'        => EncryptedAttributeBehavior::class,
            'attributes'   => ['secret'],
            'profiles'     => [
                'main' => ['keyName' => 'main', 'cipher' => \stdClass::class],
            ],
            'writeProfile' => 'main',
        ]);
    }

    // -------------------------------------------------------------------------
    // Cipher options
    // -------------------------------------------------------------------------

    private function attachAdBehavior(Vault $model): void
    {
        $this->attachProfile($model, [
            'keyName'             => 'main',
            'cipher'              => XChaCha20Poly1305Cipher::class,
            'cipherOptionMethods' => [
                XChaCha20Poly1305Cipher::OPTION_AD => 'encryptionContext',
            ],
        ]);
    }

    public function testCipherOptionMethodBindsContext(): void
    {
        $model = new Vault();
        $this->attachAdBehavior($model);
        $model->secret_decrypted = 'bound to vault.secret';
        $this->assertTrue($model->save());

        $reloaded = Vault::findOne($model->id);
        $this->attachAdBehavior($reloaded);
        $this->assertSame('bound to vault.secret', $reloaded->secret_decrypted);

        // Transplanting the ciphertext into another AD context must fail.
        $reloaded->token = $reloaded->secret;
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('authentication tag mismatch');
        $reloaded->token_decrypted;
    }

    public function testModelWithCipherOptionMethodsIsSerializable(): void
    {
        // The very reason method names exist instead of closures: a cached
        // owner (serialize($model)) must survive with dynamic options configured.
        $model = new Vault();
        $this->attachAdBehavior($model);
        $model->secret_decrypted = 'cache me';

        $restored = unserialize(serialize($model));

        $this->assertSame('cache me', $restored->secret_decrypted);
    }

    public function testClosureInCipherOptionsIsRejectedOnInit(): void
    {
        $model = new Vault();
        $model->detachBehavior('encryption');

        $this->expectException(InvalidConfigException::class);
        $this->expectExceptionMessage('not serializable');
        $model->attachBehavior('encryption', [
            'class'        => EncryptedAttributeBehavior::class,
            'attributes'   => ['secret'],
            'profiles'     => [
                'main' => [
                    'keyName'       => 'main',
                    'cipher'        => XChaCha20Poly1305Cipher::class,
                    'cipherOptions' => [
                        XChaCha20Poly1305Cipher::OPTION_AD => static fn () => 'x',
                    ],
                ],
            ],
            'writeProfile' => 'main',
        ]);
    }

    public function testNestedClosureInCipherOptionsIsRejectedOnInit(): void
    {
        $this->expectException(InvalidConfigException::class);
        $this->expectExceptionMessage('not serializable');

        new EncryptedAttributeBehavior([
            'attributes'   => ['secret'],
            'profiles'     => [
                'main' => [
                    'keyName'       => 'main',
                    'cipher'        => XChaCha20Poly1305Cipher::class,
                    'cipherOptions' => [
                        XChaCha20Poly1305Cipher::OPTION_AD => [
                            'nested' => static fn () => 'x',
                        ],
                    ],
                ],
            ],
            'writeProfile' => 'main',
        ]);
    }

    public function testMissingOwnerMethodIsRejected(): void
    {
        $model = new Vault();
        $this->attachProfile($model, [
            'keyName'             => 'main',
            'cipher'              => XChaCha20Poly1305Cipher::class,
            'cipherOptionMethods' => [
                XChaCha20Poly1305Cipher::OPTION_AD => 'noSuchMethod',
            ],
        ]);

        $this->expectException(InvalidConfigException::class);
        $this->expectExceptionMessage('noSuchMethod');
        $model->secret_decrypted = 'boom';
    }

    // -------------------------------------------------------------------------
    // Custom suffix
    // -------------------------------------------------------------------------

    public function testCustomSuffixIsRespected(): void
    {
        $model = new Vault();
        $this->attachProfile(
            $model,
            ['keyName' => 'main', 'cipher' => SodiumSecretboxCipher::class],
            ['attributes' => ['secret'], 'suffix' => '_plain'],
        );

        $model->secret_plain = 'suffixed';
        $this->assertSame('suffixed', $model->secret_plain);
        $this->assertNotSame('suffixed', $model->secret);
    }
}

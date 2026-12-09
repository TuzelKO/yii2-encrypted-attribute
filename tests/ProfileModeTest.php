<?php

namespace tuzelko\yii\encryptedattribute\tests;

use PHPUnit\Framework\TestCase;
use RuntimeException;
use tuzelko\yii\encryptedattribute\ciphers\AesGcmCipher;
use tuzelko\yii\encryptedattribute\ciphers\SodiumSecretboxCipher;
use tuzelko\yii\encryptedattribute\ciphers\XChaCha20Poly1305Cipher;
use tuzelko\yii\encryptedattribute\EncryptedAttributeBehavior;
use tuzelko\yii\encryptedattribute\Envelope;
use tuzelko\yii\encryptedattribute\tests\fixtures\RacingVault;
use tuzelko\yii\encryptedattribute\tests\fixtures\Vault;
use tuzelko\yii\keystorage\KeyProviderInterface;
use tuzelko\yii\keystorage\KeyStorage;
use tuzelko\yii\keystorage\types\SymmetricKey256;
use yii\base\InvalidConfigException;

class ProfileModeTest extends TestCase
{
    private const RAW_KEY   = '0123456789abcdef0123456789abcdef';
    private const OTHER_KEY = 'fedcba9876543210fedcba9876543210';

    protected function setUp(): void
    {
        parent::setUp();

        \Yii::$container->setSingleton(KeyProviderInterface::class, static fn () => new KeyStorage([
            'keys' => [
                'main'  => ['base64' => base64_encode(self::RAW_KEY), 'type' => SymmetricKey256::class],
                'other' => ['base64' => base64_encode(self::OTHER_KEY), 'type' => SymmetricKey256::class],
            ],
        ]));

        \Yii::$app->db->createCommand('DELETE FROM vault')->execute();
    }

    protected function tearDown(): void
    {
        RacingVault::$race      = false;
        RacingVault::$raceValue = null;

        \Yii::$container->clear(KeyProviderInterface::class);
        parent::tearDown();
    }

    private function attach(Vault $model, array $overrides = []): void
    {
        $model->detachBehavior('encryption');
        $model->attachBehavior('encryption', $overrides + [
            'class'        => EncryptedAttributeBehavior::class,
            'attributes'   => ['secret', 'token'],
            'profiles'     => [
                'primary' => [
                    'keyName' => 'main',
                    'cipher'  => SodiumSecretboxCipher::class,
                ],
            ],
            'writeProfile' => 'primary',
        ]);
    }

    private function reload(Vault $model, array $overrides = []): Vault
    {
        $reloaded = Vault::findOne($model->id);
        $this->assertNotNull($reloaded);
        $this->attach($reloaded, $overrides);

        return $reloaded;
    }

    public function testVersionedRoundtripAndStoredFormat(): void
    {
        $model = new Vault();
        $this->attach($model);
        $model->secret_decrypted = 'top secret';

        $this->assertMatchesRegularExpression('/^v1:primary:/', $model->secret);
        $this->assertStringNotContainsString('top secret', $model->secret);
        $this->assertTrue($model->save());

        $raw = \Yii::$app->db
            ->createCommand('SELECT secret FROM vault WHERE id = :id', [':id' => $model->id])
            ->queryScalar();

        $this->assertMatchesRegularExpression('/^v1:primary:/', $raw);
        $this->assertStringNotContainsString('top secret', $raw);

        $reloaded = $this->reload($model);
        $this->assertSame('top secret', $reloaded->secret_decrypted);
    }

    public function testMultipleProfilesSharingOneKeyWithDifferentCiphers(): void
    {
        $profiles = [
            'sodium' => [
                'keyName' => 'main',
                'cipher'  => SodiumSecretboxCipher::class,
            ],
            'xchacha' => [
                'keyName' => 'main',
                'cipher'  => XChaCha20Poly1305Cipher::class,
            ],
        ];

        $model = new Vault();
        $this->attach($model, ['profiles' => $profiles, 'writeProfile' => 'sodium']);
        $model->secret_decrypted = 'written with sodium';
        $this->assertTrue($model->save());

        $this->attach($model, ['profiles' => $profiles, 'writeProfile' => 'xchacha']);
        $model->token_decrypted = 'written with xchacha';
        $this->assertTrue($model->save());

        $this->assertMatchesRegularExpression('/^v1:sodium:/', $model->secret);
        $this->assertMatchesRegularExpression('/^v1:xchacha:/', $model->token);

        $reloaded = $this->reload($model, ['profiles' => $profiles, 'writeProfile' => 'xchacha']);

        $this->assertSame('written with sodium', $reloaded->secret_decrypted);
        $this->assertSame('written with xchacha', $reloaded->token_decrypted);
    }

    public function testProfilesWithDifferentKeyNamesRotateWritesAndReadBothValues(): void
    {
        $profiles = [
            'old-key' => [
                'keyName' => 'main',
                'cipher'  => SodiumSecretboxCipher::class,
            ],
            'new-key' => [
                'keyName' => 'other',
                'cipher'  => SodiumSecretboxCipher::class,
            ],
        ];

        $model = new Vault();
        $this->attach($model, ['profiles' => $profiles, 'writeProfile' => 'old-key']);
        $model->secret_decrypted = 'written with old key';
        $this->assertTrue($model->save());

        $this->attach($model, ['profiles' => $profiles, 'writeProfile' => 'new-key']);
        $model->token_decrypted = 'written with new key';
        $this->assertTrue($model->save());

        $this->assertMatchesRegularExpression('/^v1:old-key:/', $model->secret);
        $this->assertMatchesRegularExpression('/^v1:new-key:/', $model->token);

        $reloaded = $this->reload($model, ['profiles' => $profiles, 'writeProfile' => 'new-key']);

        $this->assertSame('written with old key', $reloaded->secret_decrypted);
        $this->assertSame('written with new key', $reloaded->token_decrypted);
    }

    public function testPerProfileCipherOptionsAreApplied(): void
    {
        $profiles = [
            'ad-a' => [
                'keyName'       => 'main',
                'cipher'        => XChaCha20Poly1305Cipher::class,
                'cipherOptions' => [XChaCha20Poly1305Cipher::OPTION_AD => 'context-a'],
            ],
            'ad-b' => [
                'keyName'       => 'main',
                'cipher'        => AesGcmCipher::class,
                'cipherOptions' => [AesGcmCipher::OPTION_AD => 'context-b'],
            ],
        ];

        $model = new Vault();
        $this->attach($model, ['profiles' => $profiles, 'writeProfile' => 'ad-a']);
        $model->secret_decrypted = 'bound to context-a';
        $this->assertTrue($model->save());

        $this->attach($model, ['profiles' => $profiles, 'writeProfile' => 'ad-b']);
        $model->token_decrypted = 'bound to context-b';
        $this->assertTrue($model->save());

        $reloaded = $this->reload($model, ['profiles' => $profiles, 'writeProfile' => 'ad-b']);

        $this->assertSame('bound to context-a', $reloaded->secret_decrypted);
        $this->assertSame('bound to context-b', $reloaded->token_decrypted);
    }

    public function testProfilesWithSameKeyAndCipherCanRotateAssociatedData(): void
    {
        $profiles = [
            'ad-2025' => [
                'keyName'       => 'main',
                'cipher'        => XChaCha20Poly1305Cipher::class,
                'cipherOptions' => [XChaCha20Poly1305Cipher::OPTION_AD => 'vault.secret/2025'],
            ],
            'ad-2026' => [
                'keyName'       => 'main',
                'cipher'        => XChaCha20Poly1305Cipher::class,
                'cipherOptions' => [XChaCha20Poly1305Cipher::OPTION_AD => 'vault.secret/2026'],
            ],
        ];

        $model = new Vault();
        $this->attach($model, ['profiles' => $profiles, 'writeProfile' => 'ad-2025']);
        $model->secret_decrypted = 'old profile';
        $this->assertTrue($model->save());

        $this->attach($model, ['profiles' => $profiles, 'writeProfile' => 'ad-2026']);
        $model->token_decrypted = 'new profile';
        $this->assertTrue($model->save());

        $reloaded = $this->reload($model, ['profiles' => $profiles, 'writeProfile' => 'ad-2026']);

        $this->assertSame('old profile', $reloaded->secret_decrypted);
        $this->assertSame('new profile', $reloaded->token_decrypted);
        $this->assertMatchesRegularExpression('/^v1:ad-2025:/', $reloaded->secret);
        $this->assertMatchesRegularExpression('/^v1:ad-2026:/', $reloaded->token);
    }

    public function testProfileCipherOptionsAreResolvedByOwnerMethod(): void
    {
        $profiles = [
            'primary' => [
                'keyName'             => 'main',
                'cipher'              => XChaCha20Poly1305Cipher::class,
                'cipherOptionMethods' => [
                    XChaCha20Poly1305Cipher::OPTION_AD => 'encryptionContext',
                ],
            ],
        ];

        $model = new Vault();
        $this->attach($model, ['profiles' => $profiles, 'writeProfile' => 'primary']);
        $model->secret_decrypted = 'bound to vault.secret';
        $this->assertTrue($model->save());

        $reloaded = $this->reload($model, ['profiles' => $profiles, 'writeProfile' => 'primary']);
        $this->assertSame('bound to vault.secret', $reloaded->secret_decrypted);

        $reloaded->token = $reloaded->secret;
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('authentication tag mismatch');
        $reloaded->token_decrypted;
    }

    public function testWrongProfileOptionsFailClosed(): void
    {
        $goodProfiles = [
            'primary' => [
                'keyName'       => 'main',
                'cipher'        => AesGcmCipher::class,
                'cipherOptions' => [AesGcmCipher::OPTION_AD => 'correct'],
            ],
        ];

        $model = new Vault();
        $this->attach($model, ['profiles' => $goodProfiles, 'writeProfile' => 'primary']);
        $model->secret_decrypted = 'authenticated';
        $this->assertTrue($model->save());

        $badProfiles = [
            'primary' => [
                'keyName'       => 'main',
                'cipher'        => AesGcmCipher::class,
                'cipherOptions' => [AesGcmCipher::OPTION_AD => 'wrong'],
            ],
        ];

        $reloaded = Vault::findOne($model->id);
        $this->attach($reloaded, ['profiles' => $badProfiles, 'writeProfile' => 'primary']);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('authentication tag mismatch');
        $reloaded->secret_decrypted;
    }

    public function testProfileModeDecryptsLegacyCiphertext(): void
    {
        $ciphertext = (new SodiumSecretboxCipher())->encrypt('1.x secret', self::RAW_KEY);
        $this->assertDoesNotMatchRegularExpression('/^v\d+:/', $ciphertext);

        \Yii::$app->db->createCommand()->insert('vault', ['secret' => $ciphertext])->execute();
        $id = (int) \Yii::$app->db->getLastInsertID();

        $profiles = [
            'legacy' => [
                'keyName' => 'main',
                'cipher'  => SodiumSecretboxCipher::class,
            ],
            'current' => [
                'keyName' => 'main',
                'cipher'  => XChaCha20Poly1305Cipher::class,
            ],
        ];

        $model = Vault::findOne($id);
        $this->attach($model, [
            'profiles'     => $profiles,
            'writeProfile' => 'current',
            'unversioned'  => ['mode' => 'profile', 'profile' => 'legacy'],
        ]);

        $this->assertSame('1.x secret', $model->secret_decrypted);

        $model->secret_decrypted = '1.x secret';
        $this->assertMatchesRegularExpression('/^v1:current:/', $model->secret);
        $this->assertTrue($model->save());

        $reloaded = $this->reload($model, [
            'profiles'     => $profiles,
            'writeProfile' => 'current',
            'unversioned'  => ['mode' => 'profile', 'profile' => 'legacy'],
        ]);
        $this->assertSame('1.x secret', $reloaded->secret_decrypted);
    }

    public function testPlaintextModeReturnsUnversionedValueAsIs(): void
    {
        $model = new Vault();
        $this->attach($model);
        $model->secret = 'existing plaintext';

        $this->assertSame('existing plaintext', $model->secret_decrypted);

        $model->secret_decrypted = 'now encrypted';
        $this->assertMatchesRegularExpression('/^v1:primary:/', $model->secret);
        $this->assertTrue($model->save());

        $reloaded = $this->reload($model);
        $this->assertSame('now encrypted', $reloaded->secret_decrypted);
    }

    public function testNullUnversionedRejectsUnversionedData(): void
    {
        $model = new Vault();
        $this->attach($model, ['unversioned' => null]);
        $model->secret = 'unversioned plaintext';

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('unversioned values are rejected');
        $model->secret_decrypted;
    }

    public function testStrippedEnvelopeIsRejectedWhenUnversionedIsNull(): void
    {
        $model = new Vault();
        $this->attach($model);
        $model->secret_decrypted = 'stripped envelope secret';

        $this->assertStringStartsWith('v1:primary:', $model->secret);
        $model->secret = substr($model->secret, strlen('v1:primary:'));
        $this->attach($model, ['unversioned' => null]);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('unversioned values are rejected');
        $model->secret_decrypted;
    }

    public function testProfileModeRejectsPlaintextInsteadOfReturningIt(): void
    {
        $profiles = [
            'legacy' => [
                'keyName' => 'main',
                'cipher'  => SodiumSecretboxCipher::class,
            ],
            'current' => [
                'keyName' => 'main',
                'cipher'  => SodiumSecretboxCipher::class,
            ],
        ];

        $model = new Vault();
        $model->secret = 'definitely not base64!';
        $this->attach($model, [
            'profiles'     => $profiles,
            'writeProfile' => 'current',
            'unversioned'  => ['mode' => 'profile', 'profile' => 'legacy'],
        ]);

        $this->expectException(RuntimeException::class);
        $model->secret_decrypted;
    }

    public function testNullUnversionedStillReadsVersionedData(): void
    {
        $model = new Vault();
        $this->attach($model, ['unversioned' => null]);
        $model->secret_decrypted = 'versioned secret';
        $this->assertTrue($model->save());

        $reloaded = $this->reload($model, ['unversioned' => null]);

        $this->assertSame('versioned secret', $reloaded->secret_decrypted);
    }

    public function testHeaderLike1xPlaintextRoundtripsThroughProfileMode(): void
    {
        $plaintext  = Envelope::protectHeader('v1:legitimate', 'ordinary 1.x plaintext with a header-like prefix');
        $ciphertext = (new SodiumSecretboxCipher())->encrypt($plaintext, self::RAW_KEY);

        \Yii::$app->db->createCommand()->insert('vault', ['secret' => $ciphertext])->execute();
        $id = (int) \Yii::$app->db->getLastInsertID();

        $profiles = [
            'legacy' => [
                'keyName' => 'main',
                'cipher'  => SodiumSecretboxCipher::class,
            ],
            'current' => [
                'keyName' => 'main',
                'cipher'  => SodiumSecretboxCipher::class,
            ],
        ];

        $profileReloaded = Vault::findOne($id);
        $this->attach($profileReloaded, [
            'profiles'     => $profiles,
            'writeProfile' => 'current',
            'unversioned'  => ['mode' => 'profile', 'profile' => 'legacy'],
        ]);

        $this->assertSame($plaintext, $profileReloaded->secret_decrypted);
    }

    public function testMixedPlaintextAndVersionedRows(): void
    {
        \Yii::$app->db->createCommand()->insert('vault', ['secret' => 'still plaintext'])->execute();

        $model = new Vault();
        $this->attach($model);
        $model->secret_decrypted = 'already versioned';
        $this->assertTrue($model->save());

        $plain = $this->reload(Vault::findOne(['secret' => 'still plaintext']));
        $this->assertSame('still plaintext', $plain->secret_decrypted);

        $versioned = $this->reload($model);
        $this->assertSame('already versioned', $versioned->secret_decrypted);
    }

    public function testMixedLegacyAndVersionedRows(): void
    {
        $ciphertext = (new SodiumSecretboxCipher())->encrypt('legacy row', self::RAW_KEY);
        \Yii::$app->db->createCommand()->insert('vault', ['secret' => $ciphertext])->execute();
        $legacyId = (int) \Yii::$app->db->getLastInsertID();

        $profiles = [
            'legacy' => [
                'keyName' => 'main',
                'cipher'  => SodiumSecretboxCipher::class,
            ],
            'current' => [
                'keyName' => 'main',
                'cipher'  => XChaCha20Poly1305Cipher::class,
            ],
        ];
        $config = [
            'profiles'     => $profiles,
            'writeProfile' => 'current',
            'unversioned'  => ['mode' => 'profile', 'profile' => 'legacy'],
        ];

        $versioned = new Vault();
        $this->attach($versioned, $config);
        $versioned->secret_decrypted = 'versioned row';
        $this->assertTrue($versioned->save());

        $legacyModel = $this->reload(Vault::findOne($legacyId), $config);
        $versionedModel = $this->reload($versioned, $config);

        $this->assertSame('legacy row', $legacyModel->secret_decrypted);
        $this->assertSame('versioned row', $versionedModel->secret_decrypted);
    }

    public function testUnknownProfileFailsClosed(): void
    {
        $model = new Vault();
        $this->attach($model);
        $model->secret = 'v1:ghost:' . base64_encode(random_bytes(48));

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('encryption profile');
        $model->secret_decrypted;
    }

    public function malformedEnvelopeProvider(): array
    {
        return [
            'incomplete v1'      => ['v1:'],
            'empty payload'      => ['v1:primary:'],
            'invalid base64'     => ['v1:primary:not base64!'],
            'whitespace payload' => ['v1:primary:AAAA '],
            'missing padding'    => ['v1:primary:AAA'],
            'non-zero pad bits'  => ['v1:primary:AR=='],
            'unsupported v2'     => ['v2:primary:AAAA'],
            'zero-padded version' => ['v01:primary:AAAA'],
            'valid envelope, bad ciphertext' => ['v1:primary:AAAA'],
        ];
    }

    /**
     * @dataProvider malformedEnvelopeProvider
     */
    public function testMalformedOrUnsupportedEnvelopeFailsClosed(string $stored): void
    {
        $model = new Vault();
        $this->attach($model);
        $model->secret = $stored;

        $this->expectException(RuntimeException::class);
        $model->secret_decrypted;
    }

    public function testTamperedOuterProfileIdIsRejectedByAuthenticatedHeader(): void
    {
        $profiles = [
            'a' => [
                'keyName' => 'main',
                'cipher'  => SodiumSecretboxCipher::class,
            ],
            'b' => [
                'keyName' => 'main',
                'cipher'  => SodiumSecretboxCipher::class,
            ],
        ];

        $model = new Vault();
        $this->attach($model, ['profiles' => $profiles, 'writeProfile' => 'a']);
        $model->secret_decrypted = 'move me to profile b';

        $this->assertStringStartsWith('v1:a:', $model->secret);

        $model->secret = 'v1:b:' . substr($model->secret, strlen('v1:a:'));

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('header mismatch');
        $model->secret_decrypted;
    }

    public function testProfileModeSerializationCarriesNeitherPlaintextNorKey(): void
    {
        $profiles = [
            'primary' => [
                'keyName'             => 'main',
                'cipher'              => XChaCha20Poly1305Cipher::class,
                'cipherOptionMethods' => [
                    XChaCha20Poly1305Cipher::OPTION_AD => 'encryptionContext',
                ],
            ],
        ];

        $model = new Vault();
        $this->attach($model, ['profiles' => $profiles, 'writeProfile' => 'primary']);
        $model->secret_decrypted = 'cache me if you can';

        $serialized = serialize($model);

        $this->assertStringNotContainsString('cache me if you can', $serialized);
        $this->assertStringNotContainsString(self::RAW_KEY, $serialized);
        $this->assertStringNotContainsString(base64_encode(self::RAW_KEY), $serialized);

        $restored = unserialize($serialized);
        $this->assertSame('cache me if you can', $restored->secret_decrypted);
    }

    public function testNullAndEmptyStringRoundtrip(): void
    {
        $model = new Vault();
        $this->attach($model);

        $model->secret_decrypted = null;
        $this->assertNull($model->secret);
        $this->assertNull($model->secret_decrypted);
        $this->assertFalse(isset($model->secret_decrypted));

        $model->token_decrypted = '';
        $this->assertMatchesRegularExpression('/^v1:primary:/', $model->token);
        $this->assertSame('', $model->token_decrypted);
    }

    public function invalidConfigurationProvider(): array
    {
        $profile = [
            'keyName' => 'main',
            'cipher'  => SodiumSecretboxCipher::class,
        ];

        return [
            'writeProfile missing' => [[
                'profiles' => ['p' => $profile],
            ], '$writeProfile must be set'],
            'profiles missing' => [[
                'writeProfile' => 'p',
            ], '$profiles must not be empty'],
            'writeProfile unknown' => [[
                'profiles'     => ['p' => $profile],
                'writeProfile' => 'q',
            ], 'not defined'],
            'unversioned profile undefined' => [[
                'profiles'     => ['p' => $profile],
                'writeProfile' => 'p',
                'unversioned'  => ['mode' => 'profile', 'profile' => 'q'],
            ], 'not defined'],
            'writeProfile invalid ID' => [[
                'profiles'     => ['p' => $profile],
                'writeProfile' => 'bad id',
            ], 'not a valid profile ID'],
            'unversioned profile invalid ID' => [[
                'profiles'     => ['p' => $profile],
                'writeProfile' => 'p',
                'unversioned'  => ['mode' => 'profile', 'profile' => 'bad id'],
            ], 'not a valid profile ID'],
            'unversioned mode missing' => [[
                'profiles'     => ['p' => $profile],
                'writeProfile' => 'p',
                'unversioned'  => ['profile' => 'p'],
            ], 'must define a mode'],
            'unversioned plaintext mode with profile key' => [[
                'profiles'     => ['p' => $profile],
                'writeProfile' => 'p',
                'unversioned'  => ['mode' => 'plaintext', 'profile' => 'p'],
            ], 'must not define a profile'],
            'unversioned both plaintext and profile keys' => [[
                'profiles'     => ['p' => $profile],
                'writeProfile' => 'p',
                'unversioned'  => ['profile' => 'p', 'mode' => 'plaintext'],
            ], 'must not define a profile'],
            'unversioned profile mode without profile' => [[
                'profiles'     => ['p' => $profile],
                'writeProfile' => 'p',
                'unversioned'  => ['mode' => 'profile'],
            ], 'requires a non-empty profile ID'],
            'unversioned empty profile' => [[
                'profiles'     => ['p' => $profile],
                'writeProfile' => 'p',
                'unversioned'  => ['mode' => 'profile', 'profile' => ''],
            ], 'requires a non-empty profile ID'],
            'unversioned non-string profile' => [[
                'profiles'     => ['p' => $profile],
                'writeProfile' => 'p',
                'unversioned'  => ['mode' => 'profile', 'profile' => 42],
            ], 'requires a non-empty profile ID'],
            'unversioned unknown mode' => [[
                'profiles'     => ['p' => $profile],
                'writeProfile' => 'p',
                'unversioned'  => ['mode' => 'legacy'],
            ], 'mode must be "plaintext" or "profile"'],
            'unversioned non-string mode' => [[
                'profiles'     => ['p' => $profile],
                'writeProfile' => 'p',
                'unversioned'  => ['mode' => ['plaintext']],
            ], 'mode must be "plaintext" or "profile"'],
            'unversioned unknown key' => [[
                'profiles'     => ['p' => $profile],
                'writeProfile' => 'p',
                'unversioned'  => ['mode' => 'plaintext', 'typo' => true],
            ], 'unknown option'],
            'invalid profile key' => [[
                'profiles' => [
                    'p'       => $profile,
                    'bad id'  => $profile,
                ],
                'writeProfile' => 'p',
            ], 'profile ID "bad id" is invalid'],
            'profile config not array' => [[
                'profiles'     => ['p' => new \stdClass()],
                'writeProfile' => 'p',
            ], 'must be an array'],
            'unknown profile key' => [[
                'profiles'     => ['p' => $profile + ['typo' => true]],
                'writeProfile' => 'p',
            ], 'unknown option'],
            'missing keyName' => [[
                'profiles'     => ['p' => ['cipher' => SodiumSecretboxCipher::class]],
                'writeProfile' => 'p',
            ], 'keyName'],
            'missing cipher' => [[
                'profiles'     => ['p' => ['keyName' => 'main']],
                'writeProfile' => 'p',
            ], 'cipher must be'],
            'invalid cipher' => [[
                'profiles'     => ['p' => ['keyName' => 'main', 'cipher' => \stdClass::class]],
                'writeProfile' => 'p',
            ], 'cipher must be'],
            'cipherOptions not array' => [[
                'profiles'     => ['p' => $profile + ['cipherOptions' => 'nope']],
                'writeProfile' => 'p',
            ], 'cipherOptions must be an array'],
            'cipherOptionMethods not array' => [[
                'profiles'     => ['p' => $profile + ['cipherOptionMethods' => 'nope']],
                'writeProfile' => 'p',
            ], 'cipherOptionMethods must be an array'],
            'closure option' => [[
                'profiles'     => ['p' => $profile + ['cipherOptions' => ['x' => static fn () => 1]]],
                'writeProfile' => 'p',
            ], 'not serializable'],
            'nested closure option' => [[
                'profiles'     => ['p' => $profile + ['cipherOptions' => ['x' => ['nested' => static fn () => 1]]]],
                'writeProfile' => 'p',
            ], 'not serializable'],
            'non-string option method' => [[
                'profiles'     => ['p' => $profile + ['cipherOptionMethods' => ['x' => 42]]],
                'writeProfile' => 'p',
            ], 'must be an owner method name'],
            'null unversioned without profiles' => [[
                'unversioned' => null,
            ], '$profiles must not be empty'],
        ];
    }

    /**
     * @dataProvider invalidConfigurationProvider
     */
    public function testInvalidProfileConfigurationIsRejected(array $config, string $message): void
    {
        $this->expectException(InvalidConfigException::class);
        $this->expectExceptionMessage($message);

        new EncryptedAttributeBehavior($config);
    }
}

<?php

namespace tuzelko\yii\encryptedattribute\tests;

use PHPUnit\Framework\TestCase;
use RuntimeException;
use tuzelko\yii\encryptedattribute\ciphers\AesGcmCipher;
use tuzelko\yii\encryptedattribute\ciphers\SodiumSecretboxCipher;
use tuzelko\yii\encryptedattribute\ciphers\XChaCha20Poly1305Cipher;
use tuzelko\yii\encryptedattribute\EncryptedAttributeBehavior;
use tuzelko\yii\encryptedattribute\Envelope;
use tuzelko\yii\encryptedattribute\ReencryptMigration;
use tuzelko\yii\encryptedattribute\tests\fixtures\AfterFindRacingVault;
use tuzelko\yii\encryptedattribute\tests\fixtures\AesAdVault;
use tuzelko\yii\encryptedattribute\tests\fixtures\ArrayVault;
use tuzelko\yii\encryptedattribute\tests\fixtures\CasAliasVault;
use tuzelko\yii\encryptedattribute\tests\fixtures\CompositeVault;
use tuzelko\yii\encryptedattribute\tests\fixtures\FailClosedVault;
use tuzelko\yii\encryptedattribute\tests\fixtures\IdOnlyVault;
use tuzelko\yii\encryptedattribute\tests\fixtures\IndexByVault;
use tuzelko\yii\encryptedattribute\tests\fixtures\JoinedVault;
use tuzelko\yii\encryptedattribute\tests\fixtures\KeyRotatingVault;
use tuzelko\yii\encryptedattribute\tests\fixtures\NoCaseRacingVault;
use tuzelko\yii\encryptedattribute\tests\fixtures\OffsetVault;
use tuzelko\yii\encryptedattribute\tests\fixtures\PlaintextVault;
use tuzelko\yii\encryptedattribute\tests\fixtures\RacingVault;
use tuzelko\yii\encryptedattribute\tests\fixtures\SecretOnlyVault;
use tuzelko\yii\encryptedattribute\tests\fixtures\Utf16Vault;
use tuzelko\yii\encryptedattribute\tests\fixtures\UuidVault;
use tuzelko\yii\encryptedattribute\tests\fixtures\VersionedVault;
use tuzelko\yii\encryptedattribute\tests\fixtures\Vault;
use tuzelko\yii\encryptedattribute\tests\fixtures\XChaChaAdVault;
use tuzelko\yii\keystorage\KeyProviderInterface;
use tuzelko\yii\keystorage\KeyStorage;
use tuzelko\yii\keystorage\types\SymmetricKey256;
use yii\base\InvalidConfigException;

class ReencryptMigrationTest extends TestCase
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
        \Yii::$app->db->createCommand('DELETE FROM composite_vault')->execute();
        \Yii::$app->db->createCommand('DELETE FROM uuid_vault')->execute();
        \Yii::$app->db->createCommand('DELETE FROM nocase_vault')->execute();
        \Yii::$app->db->createCommand('DELETE FROM cas_alias_vault')->execute();
        \Yii::$app->utf16->createCommand('DELETE FROM utf16_vault')->execute();

        RacingVault::$race       = false;
        RacingVault::$raceValue  = null;
        RacingVault::$raceColumn = 'secret';

        AfterFindRacingVault::$race      = false;
        AfterFindRacingVault::$raceValue = null;

        NoCaseRacingVault::$race      = false;
        NoCaseRacingVault::$raceValue = null;
    }

    protected function tearDown(): void
    {
        RacingVault::$race       = false;
        RacingVault::$raceValue  = null;
        RacingVault::$raceColumn = 'secret';

        AfterFindRacingVault::$race      = false;
        AfterFindRacingVault::$raceValue = null;

        NoCaseRacingVault::$race      = false;
        NoCaseRacingVault::$raceValue = null;

        \Yii::$container->clear(KeyProviderInterface::class);
        parent::tearDown();
    }

    private function attachBehaviorConfig(Vault $model, array $config): void
    {
        $model->detachBehavior('encryption');
        $model->attachBehavior('encryption', $config + [
            'class'      => EncryptedAttributeBehavior::class,
            'attributes' => ['secret', 'token'],
        ]);
    }

    private function insertRow(array $values): int
    {
        \Yii::$app->db->createCommand()->insert('vault', $values)->execute();

        return (int) \Yii::$app->db->getLastInsertID();
    }

    private function rawColumn(int $id, string $column = 'secret'): ?string
    {
        $value = \Yii::$app->db
            ->createCommand("SELECT $column FROM vault WHERE id = :id", [':id' => $id])
            ->queryScalar();

        return $value === false ? null : $value;
    }

    public function testPlaintextMigrationEncryptsRowsAndIsIdempotent(): void
    {
        $first  = $this->insertRow(['secret' => 'alpha']);
        $second = $this->insertRow(['secret' => null]);
        $third  = $this->insertRow(['secret' => 'beta']);

        $migration = new ReencryptMigration(PlaintextVault::class, ['secret'], 100);
        $result    = $migration->run();

        $this->assertSame(2, $result['scanned']);
        $this->assertSame(2, $result['encrypted']);
        $this->assertSame(0, $result['skipped']);
        $this->assertSame(0, $result['conflicts']);

        $this->assertMatchesRegularExpression('/^v1:current:/', $this->rawColumn($first));
        $this->assertNull($this->rawColumn($second));
        $this->assertMatchesRegularExpression('/^v1:current:/', $this->rawColumn($third));

        $this->assertSame('alpha', PlaintextVault::findOne($first)->secret_decrypted);
        $this->assertSame('beta', PlaintextVault::findOne($third)->secret_decrypted);

        $firstRaw  = $this->rawColumn($first);
        $thirdRaw  = $this->rawColumn($third);
        $idempotent = $migration->run();

        $this->assertSame(0, $idempotent['scanned']);
        $this->assertSame(0, $idempotent['encrypted']);
        $this->assertSame(0, $idempotent['skipped']);
        $this->assertSame(0, $idempotent['conflicts']);
        $this->assertSame($firstRaw, $this->rawColumn($first));
        $this->assertSame($thirdRaw, $this->rawColumn($third));
    }

    public function testCurrentVersionedRowsAreNotSelectedWhenUnversionedRejected(): void
    {
        $model = new FailClosedVault();
        $model->secret_decrypted = 'already current';
        $this->assertTrue($model->save());
        $raw = $this->rawColumn($model->id);

        $migration = new ReencryptMigration(FailClosedVault::class, ['secret'], 100);
        $result    = $migration->run();

        $this->assertSame(0, $result['scanned']);
        $this->assertSame(0, $result['encrypted']);
        $this->assertSame(0, $result['skipped']);
        $this->assertSame(0, $result['conflicts']);
        $this->assertSame($raw, $this->rawColumn($model->id));
        $this->assertSame('already current', FailClosedVault::findOne($model->id)->secret_decrypted);
    }

    public function testSqliteUtf16PlaintextMigrationUsesDatabaseCasTokens(): void
    {
        $db = \Yii::$app->get('utf16');
        $this->assertSame('UTF-16le', $db->createCommand('PRAGMA encoding')->queryScalar());

        $rows = [
            'ascii' => 'plain ascii',
            'unicode' => 'Привет мир',
        ];
        $ids = [];

        foreach ($rows as $label => $plaintext) {
            $db->createCommand()->insert('utf16_vault', ['secret' => $plaintext])->execute();
            $id = (int) $db->getLastInsertID();
            $ids[$label] = $id;

            $this->assertSame($plaintext, $db->createCommand(
                'SELECT secret FROM utf16_vault WHERE id = :id',
                [':id' => $id]
            )->queryScalar());
            $this->assertNotSame(strtoupper(bin2hex($plaintext)), $db->createCommand(
                'SELECT hex(secret) FROM utf16_vault WHERE id = :id',
                [':id' => $id]
            )->queryScalar());
        }

        $migration = new ReencryptMigration(Utf16Vault::class, ['secret'], 100);
        $result    = $migration->run();

        $this->assertSame(2, $result['scanned']);
        $this->assertSame(2, $result['encrypted']);
        $this->assertSame(0, $result['skipped']);
        $this->assertSame(0, $result['conflicts']);

        $second = $migration->run();
        $this->assertSame(0, $second['scanned']);
        $this->assertSame(0, $second['encrypted']);
        $this->assertSame(0, $second['skipped']);
        $this->assertSame(0, $second['conflicts']);

        foreach ($rows as $label => $plaintext) {
            $this->assertMatchesRegularExpression(
                '/^v1:current:/',
                $db->createCommand(
                    'SELECT secret FROM utf16_vault WHERE id = :id',
                    [':id' => $ids[$label]]
                )->queryScalar()
            );
            $this->assertSame($plaintext, Utf16Vault::findOne($ids[$label])->secret_decrypted);
        }
    }

    public function testLegacyCiphertextMigrationEncryptsCurrentProfile(): void
    {
        $secret = (new SodiumSecretboxCipher())->encrypt('legacy secret', self::RAW_KEY);
        $token  = (new SodiumSecretboxCipher())->encrypt('legacy token', self::RAW_KEY);
        $id     = $this->insertRow(['secret' => $secret, 'token' => $token]);

        $this->assertDoesNotMatchRegularExpression('/^v\d+:/', $secret);

        $migration = new ReencryptMigration(VersionedVault::class, ['secret', 'token'], 100);
        $result    = $migration->run();

        $this->assertSame(1, $result['scanned']);
        $this->assertSame(1, $result['encrypted']);
        $this->assertSame(0, $result['skipped']);
        $this->assertSame(0, $result['conflicts']);

        $this->assertMatchesRegularExpression('/^v1:current:/', $this->rawColumn($id, 'secret'));
        $this->assertMatchesRegularExpression('/^v1:current:/', $this->rawColumn($id, 'token'));

        $reloaded = VersionedVault::findOne($id);
        $this->assertSame('legacy secret', $reloaded->secret_decrypted);
        $this->assertSame('legacy token', $reloaded->token_decrypted);

        $second = $migration->run();
        $this->assertSame(0, $second['scanned']);
        $this->assertSame(0, $second['encrypted']);
    }

    public function testEmptyStringPlaintextIsMigrated(): void
    {
        $id = $this->insertRow(['secret' => '']);

        $migration = new ReencryptMigration(PlaintextVault::class, ['secret'], 100);
        $result    = $migration->run();

        $this->assertSame(1, $result['scanned']);
        $this->assertSame(1, $result['encrypted']);
        $this->assertMatchesRegularExpression('/^v1:current:/', $this->rawColumn($id));
        $this->assertSame('', PlaintextVault::findOne($id)->secret_decrypted);
    }

    public function testCasAliasesAvoidRealColumnsAndSurviveCustomFindSelect(): void
    {
        \Yii::$app->db->createCommand()->insert('cas_alias_vault', ['__ea_cas_0' => 'alias plaintext'])->execute();
        $id = (int) \Yii::$app->db->getLastInsertID();

        $migration = new ReencryptMigration(CasAliasVault::class, ['__ea_cas_0'], 100);
        $result    = $migration->run();

        $this->assertSame(1, $result['scanned']);
        $this->assertSame(1, $result['encrypted']);
        $this->assertSame(0, $result['skipped']);
        $this->assertSame(0, $result['conflicts']);
        $this->assertSame('alias plaintext', CasAliasVault::findOne($id)->__ea_cas_0_decrypted);
    }

    public function testHeaderLike1xPlaintextIsMigrated(): void
    {
        $plaintext  = Envelope::protectHeader('v1:legitimate', 'ordinary 1.x plaintext with a header-like prefix');
        $ciphertext = (new SodiumSecretboxCipher())->encrypt($plaintext, self::RAW_KEY);
        $id         = $this->insertRow(['secret' => $ciphertext]);

        $migration = new ReencryptMigration(VersionedVault::class, ['secret'], 100);
        $result    = $migration->run();

        $this->assertSame(1, $result['scanned']);
        $this->assertSame(1, $result['encrypted']);
        $this->assertSame(0, $result['conflicts']);
        $this->assertMatchesRegularExpression('/^v1:current:/', $this->rawColumn($id));
        $this->assertSame($plaintext, VersionedVault::findOne($id)->secret_decrypted);
    }

    public function testLegacyXChaChaCiphertextWithAdIsMigratedThroughProfileMode(): void
    {
        $ciphertext = (new XChaCha20Poly1305Cipher())->encrypt(
            'xchacha ad secret',
            self::RAW_KEY,
            [XChaCha20Poly1305Cipher::OPTION_AD => 'vault.secret'],
        );
        $id = $this->insertRow(['secret' => $ciphertext]);

        $this->assertDoesNotMatchRegularExpression('/^v\d+:/', $ciphertext);

        $migration = new ReencryptMigration(XChaChaAdVault::class, ['secret'], 100);
        $result    = $migration->run();

        $this->assertSame(1, $result['scanned']);
        $this->assertSame(1, $result['encrypted']);
        $this->assertSame(0, $result['conflicts']);
        $this->assertMatchesRegularExpression('/^v1:current:/', $this->rawColumn($id));
        $this->assertSame('xchacha ad secret', XChaChaAdVault::findOne($id)->secret_decrypted);
    }

    public function testLegacyAesCiphertextWithAdIsMigratedThroughProfileMode(): void
    {
        $ciphertext = (new AesGcmCipher())->encrypt(
            'aes ad secret',
            self::RAW_KEY,
            [AesGcmCipher::OPTION_AD => 'vault.secret'],
        );
        $id = $this->insertRow(['secret' => $ciphertext]);

        $this->assertDoesNotMatchRegularExpression('/^v\d+:/', $ciphertext);

        $migration = new ReencryptMigration(AesAdVault::class, ['secret'], 100);
        $result    = $migration->run();

        $this->assertSame(1, $result['scanned']);
        $this->assertSame(1, $result['encrypted']);
        $this->assertSame(0, $result['conflicts']);
        $this->assertMatchesRegularExpression('/^v1:current:/', $this->rawColumn($id));
        $this->assertSame('aes ad secret', AesAdVault::findOne($id)->secret_decrypted);
    }

    public function testRepeatedBatchesSelectOnlyRemainingUnmigratedRows(): void
    {
        $ids = [];
        foreach (['one', 'two', 'three', 'four', 'five'] as $value) {
            $ids[] = $this->insertRow(['secret' => $value]);
        }

        $migration = new ReencryptMigration(PlaintextVault::class, ['secret'], 2);

        $first = $migration->run();
        $this->assertSame(2, $first['scanned']);
        $this->assertSame(2, $first['encrypted']);

        $second = $migration->run();
        $this->assertSame(2, $second['scanned']);
        $this->assertSame(2, $second['encrypted']);

        $third = $migration->run();
        $this->assertSame(1, $third['scanned']);
        $this->assertSame(1, $third['encrypted']);

        $done = $migration->run();
        $this->assertSame(0, $done['scanned']);

        foreach ($ids as $id) {
            $this->assertMatchesRegularExpression('/^v1:current:/', $this->rawColumn($id));
        }
    }

    public function testIndexByDoesNotDropRowsWithDuplicateKeys(): void
    {
        $ids = [
            $this->insertRow(['secret' => 'one', 'note' => 'same']),
            $this->insertRow(['secret' => 'two', 'note' => 'same']),
            $this->insertRow(['secret' => 'three', 'note' => 'other']),
        ];

        $migration = new ReencryptMigration(IndexByVault::class, ['secret'], 100);
        $result    = $migration->run();

        $this->assertSame(3, $result['scanned']);
        $this->assertSame(3, $result['encrypted']);
        $this->assertSame(0, $result['conflicts']);

        foreach ($ids as $id) {
            $this->assertMatchesRegularExpression('/^v1:current:/', $this->rawColumn($id));
        }
    }

    public function testCustomOffsetDoesNotSkipRows(): void
    {
        $ids = [
            $this->insertRow(['secret' => 'one']),
            $this->insertRow(['secret' => 'two']),
            $this->insertRow(['secret' => 'three']),
        ];

        $migration = new ReencryptMigration(OffsetVault::class, ['secret'], 100);
        $result    = $migration->run();

        $this->assertSame(3, $result['scanned']);
        $this->assertSame(3, $result['encrypted']);
        $this->assertSame(0, $result['conflicts']);

        foreach ($ids as $id) {
            $this->assertMatchesRegularExpression('/^v1:current:/', $this->rawColumn($id));
        }
    }

    public function testJoinedLoadingQueryQualifiesPrimaryKey(): void
    {
        $ids = [];
        foreach (['one', 'two', 'three'] as $value) {
            $ids[] = $this->insertRow(['secret' => $value]);
        }

        $migration = new ReencryptMigration(JoinedVault::class, ['secret'], 2);

        $first = $migration->run();
        $this->assertSame(2, $first['scanned']);
        $this->assertSame(2, $first['encrypted']);
        $this->assertSame(0, $first['conflicts']);

        $second = $migration->run();
        $this->assertSame(1, $second['scanned']);
        $this->assertSame(1, $second['encrypted']);
        $this->assertSame(0, $second['conflicts']);

        foreach ($ids as $index => $id) {
            $this->assertMatchesRegularExpression('/^v1:current:/', $this->rawColumn($id));
            $this->assertSame(['one', 'two', 'three'][$index], PlaintextVault::findOne($id)->secret_decrypted);
        }
    }

    public function testMigrationForcesActiveRecordResultsWhenFindUsesAsArray(): void
    {
        $id = $this->insertRow(['secret' => 'array plaintext']);

        $migration = new ReencryptMigration(ArrayVault::class, ['secret'], 100);
        $result    = $migration->run();

        $this->assertSame(1, $result['scanned']);
        $this->assertSame(1, $result['encrypted']);
        $this->assertSame(0, $result['skipped']);
        $this->assertSame(0, $result['conflicts']);
        $this->assertMatchesRegularExpression('/^v1:current:/', $this->rawColumn($id));
        $this->assertSame('array plaintext', PlaintextVault::findOne($id)->secret_decrypted);
    }

    public function testVersionedValueFromAnotherProfileIsRewrittenToWriteProfile(): void
    {
        $profiles = [
            'previous' => [
                'keyName' => 'main',
                'cipher'  => XChaCha20Poly1305Cipher::class,
            ],
            'current' => [
                'keyName' => 'main',
                'cipher'  => XChaCha20Poly1305Cipher::class,
            ],
        ];

        $model = new Vault();
        $model->detachBehavior('encryption');
        $model->attachBehavior('encryption', [
            'class'        => EncryptedAttributeBehavior::class,
            'attributes'   => ['secret'],
            'profiles'     => $profiles,
            'writeProfile' => 'previous',
        ]);
        $model->secret_decrypted = 'rotate this row';
        $this->assertTrue($model->save());
        $this->assertStringStartsWith('v1:previous:', $model->secret);

        $migration = new ReencryptMigration(VersionedVault::class, ['secret'], 100);
        $result    = $migration->run();

        $this->assertSame(1, $result['encrypted']);
        $this->assertSame(0, $result['skipped']);
        $this->assertStringStartsWith('v1:current:', $this->rawColumn($model->id));
        $this->assertSame('rotate this row', VersionedVault::findOne($model->id)->secret_decrypted);

        $again = $migration->run();
        $this->assertSame(0, $again['scanned']);
        $this->assertSame(0, $again['encrypted']);
    }

    public function testVersionedValueRotatesToDifferentKeyName(): void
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
        $this->attachBehaviorConfig($model, [
            'attributes'   => ['secret'],
            'profiles'     => $profiles,
            'writeProfile' => 'old-key',
        ]);
        $model->secret_decrypted = 'rotate across keys';
        $this->assertTrue($model->save());
        $this->assertStringStartsWith('v1:old-key:', $this->rawColumn($model->id));

        $migration = new ReencryptMigration(KeyRotatingVault::class, ['secret'], 100);
        $result    = $migration->run();

        $this->assertSame(1, $result['scanned']);
        $this->assertSame(1, $result['encrypted']);
        $this->assertSame(0, $result['skipped']);
        $this->assertSame(0, $result['conflicts']);
        $this->assertStringStartsWith('v1:new-key:', $this->rawColumn($model->id));
        $this->assertSame('rotate across keys', KeyRotatingVault::findOne($model->id)->secret_decrypted);
    }

    public function testCasConflictDoesNotClobberConcurrentWrite(): void
    {
        $writer = new RacingVault();
        $writer->secret_decrypted = 'concurrent value';
        RacingVault::$raceValue = $writer->secret;

        $id = $this->insertRow(['secret' => 'stale plaintext']);

        $migration = new ReencryptMigration(RacingVault::class, ['secret'], 100);
        RacingVault::$race = true;

        $result = $migration->run();

        $this->assertSame(1, $result['scanned']);
        $this->assertSame(0, $result['encrypted']);
        $this->assertSame(0, $result['skipped']);
        $this->assertSame(1, $result['conflicts']);
        $this->assertSame(RacingVault::$raceValue, $this->rawColumn($id));
        $this->assertSame('concurrent value', RacingVault::findOne($id)->secret_decrypted);
    }

    public function testConcurrentChangeAfterLoadingSelectConflictsAgainstSnapshotToken(): void
    {
        $id = $this->insertRow(['secret' => 'stale plaintext']);

        AfterFindRacingVault::$raceValue = 'concurrent after find';
        AfterFindRacingVault::$race      = true;

        $migration = new ReencryptMigration(AfterFindRacingVault::class, ['secret'], 100);
        $result    = $migration->run();

        $this->assertSame(1, $result['scanned']);
        $this->assertSame(0, $result['encrypted']);
        $this->assertSame(0, $result['skipped']);
        $this->assertSame(1, $result['conflicts']);
        $this->assertSame(AfterFindRacingVault::$raceValue, $this->rawColumn($id));
        $this->assertSame('concurrent after find', AfterFindRacingVault::findOne($id)->secret_decrypted);
    }

    public function testMultiAttributeRowUpdatesOnlyStaleColumn(): void
    {
        $model = new VersionedVault();
        $model->secret_decrypted = 'current secret';
        $model->token_decrypted  = 'stale token';
        $this->assertTrue($model->save());

        $currentSecret = $this->rawColumn($model->id, 'secret');
        $legacyToken   = (new SodiumSecretboxCipher())->encrypt('stale token', self::RAW_KEY);
        \Yii::$app->db
            ->createCommand('UPDATE vault SET token = :token WHERE id = :id', [':token' => $legacyToken, ':id' => $model->id])
            ->execute();

        $migration = new ReencryptMigration(VersionedVault::class, ['secret', 'token'], 100);
        $result    = $migration->run();

        $this->assertSame(1, $result['scanned']);
        $this->assertSame(1, $result['encrypted']);
        $this->assertSame(0, $result['skipped']);
        $this->assertSame(0, $result['conflicts']);
        $this->assertSame($currentSecret, $this->rawColumn($model->id, 'secret'));
        $this->assertMatchesRegularExpression('/^v1:current:/', $this->rawColumn($model->id, 'token'));

        $reloaded = VersionedVault::findOne($model->id);
        $this->assertSame('current secret', $reloaded->secret_decrypted);
        $this->assertSame('stale token', $reloaded->token_decrypted);
    }

    public function racingColumnProvider(): array
    {
        return [
            'secret changes concurrently' => ['secret'],
            'token changes concurrently'  => ['token'],
        ];
    }

    /**
     * @dataProvider racingColumnProvider
     */
    public function testTwoStaleAttributesConflictWhenOneColumnChangesConcurrently(string $raceColumn): void
    {
        $writer = new RacingVault();
        $writer->{$raceColumn . '_decrypted'} = 'concurrent ' . $raceColumn;

        RacingVault::$raceColumn = $raceColumn;
        RacingVault::$raceValue  = $writer->getAttribute($raceColumn);

        $id = $this->insertRow([
            'secret' => 'stale secret',
            'token'  => 'stale token',
        ]);

        $migration = new ReencryptMigration(RacingVault::class, ['secret', 'token'], 100);
        RacingVault::$race = true;

        $result = $migration->run();

        $expectedSecret = $raceColumn === 'secret' ? RacingVault::$raceValue : 'stale secret';
        $expectedToken  = $raceColumn === 'token' ? RacingVault::$raceValue : 'stale token';

        $this->assertSame(1, $result['scanned']);
        $this->assertSame(0, $result['encrypted']);
        $this->assertSame(0, $result['skipped']);
        $this->assertSame(1, $result['conflicts']);
        $this->assertSame($expectedSecret, $this->rawColumn($id, 'secret'));
        $this->assertSame($expectedToken, $this->rawColumn($id, 'token'));
        $this->assertSame(
            'concurrent ' . $raceColumn,
            RacingVault::findOne($id)->{$raceColumn . '_decrypted'}
        );
    }

    public function testCaseOnlyConcurrentChangeIsConflictOnNoCaseColumn(): void
    {
        \Yii::$app->db
            ->createCommand('INSERT INTO nocase_vault (secret) VALUES (:secret)', [':secret' => 'StAle'])
            ->execute();
        $id = (int) \Yii::$app->db->getLastInsertID();

        $migration = new ReencryptMigration(NoCaseRacingVault::class, ['secret'], 100);

        NoCaseRacingVault::$raceValue = 'stale';
        NoCaseRacingVault::$race      = true;

        $result = $migration->run();

        $this->assertSame(1, $result['scanned']);
        $this->assertSame(0, $result['encrypted']);
        $this->assertSame(0, $result['skipped']);
        $this->assertSame(1, $result['conflicts']);

        $raw = \Yii::$app->db
            ->createCommand('SELECT secret FROM nocase_vault WHERE id = :id', [':id' => $id])
            ->queryScalar();

        $this->assertSame('stale', $raw);
    }

    public function testMalformedEnvelopeFailsClosed(): void
    {
        $this->insertRow(['secret' => 'v9:current:AAAA']);

        $migration = new ReencryptMigration(PlaintextVault::class, ['secret'], 100);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Unsupported encryption envelope version');
        $migration->run();
    }

    public function testUnknownProfileFailsClosed(): void
    {
        $this->insertRow(['secret' => 'v1:ghost:' . base64_encode(random_bytes(48))]);

        $migration = new ReencryptMigration(VersionedVault::class, ['secret'], 100);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('unknown encryption profile');
        $migration->run();
    }

    public function testAttributeNotHandledByEncryptedBehaviorIsRejected(): void
    {
        $this->expectException(InvalidConfigException::class);
        $this->expectExceptionMessage('exactly one');

        new ReencryptMigration(PlaintextVault::class, ['note']);
    }

    public function testCustomFindMustSelectEncryptedPhysicalColumns(): void
    {
        $this->insertRow(['secret' => 'plaintext']);

        $migration = new ReencryptMigration(IdOnlyVault::class, ['secret'], 100);

        $this->expectException(InvalidConfigException::class);
        $this->expectExceptionMessage('must select physical column "secret" for attribute "secret"');
        $migration->run();
    }

    public function testMultiAttributeMigrationRejectsPartialSelectMissingSecondAttribute(): void
    {
        $this->insertRow(['secret' => 'plaintext secret', 'token' => 'plaintext token']);

        $migration = new ReencryptMigration(SecretOnlyVault::class, ['secret', 'token'], 100);

        $this->expectException(InvalidConfigException::class);
        $this->expectExceptionMessage('must select physical column "token" for attribute "token"');
        $migration->run();
    }

    public function testDuplicateAttributesAreRejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('listed more than once');

        new ReencryptMigration(PlaintextVault::class, ['secret', 'secret']);
    }

    public function testEmptyBatchSizeIsRejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('batchSize');

        new ReencryptMigration(PlaintextVault::class, ['secret'], 0);
    }

    public function testUuidPrimaryKeyPicksRowsInsertedBehindPreviousOrder(): void
    {
        $laterUuid = 'ffffffff-ffff-ffff-ffff-ffffffffffff';
        $earlierUuid = '00000000-0000-0000-0000-000000000001';

        \Yii::$app->db->createCommand()->insert('uuid_vault', ['id' => $laterUuid, 'secret' => 'later'])->execute();

        $migration = new ReencryptMigration(UuidVault::class, ['secret'], 1);
        $first    = $migration->run();

        $this->assertSame(1, $first['scanned']);
        $this->assertSame(1, $first['encrypted']);

        \Yii::$app->db->createCommand()->insert('uuid_vault', ['id' => $earlierUuid, 'secret' => 'earlier'])->execute();
        $second = $migration->run();

        $this->assertSame(1, $second['scanned']);
        $this->assertSame(1, $second['encrypted']);
        $this->assertSame('earlier', UuidVault::findOne($earlierUuid)->secret_decrypted);
        $this->assertSame('later', UuidVault::findOne($laterUuid)->secret_decrypted);
    }

    public function testCompositePrimaryKeyIsSupported(): void
    {
        \Yii::$app->db->createCommand()->insert('composite_vault', ['id_a' => 1, 'id_b' => 1, 'secret' => 'one'])->execute();
        \Yii::$app->db->createCommand()->insert('composite_vault', ['id_a' => 1, 'id_b' => 2, 'secret' => 'two'])->execute();

        $migration = new ReencryptMigration(CompositeVault::class, ['secret'], 1);

        $first = $migration->run();
        $this->assertSame(1, $first['scanned']);
        $this->assertSame(1, $first['encrypted']);
        $this->assertSame(0, $first['conflicts']);

        $second = $migration->run();
        $this->assertSame(1, $second['scanned']);
        $this->assertSame(1, $second['encrypted']);
        $this->assertSame(0, $second['conflicts']);

        $done = $migration->run();
        $this->assertSame(0, $done['scanned']);

        $this->assertSame('one', CompositeVault::findOne(['id_a' => 1, 'id_b' => 1])->secret_decrypted);
        $this->assertSame('two', CompositeVault::findOne(['id_a' => 1, 'id_b' => 2])->secret_decrypted);
    }
}

<?php

namespace tuzelko\yii\encryptedattribute\tests;

use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use tuzelko\yii\encryptedattribute\console\ReencryptController;
use tuzelko\yii\encryptedattribute\tests\fixtures\PlaintextVault;
use tuzelko\yii\encryptedattribute\tests\fixtures\SkippedOnlyVault;
use tuzelko\yii\keystorage\KeyProviderInterface;
use tuzelko\yii\keystorage\KeyStorage;
use tuzelko\yii\keystorage\types\SymmetricKey256;

class ReencryptControllerTest extends TestCase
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
        SkippedOnlyVault::$shadowValue = null;
    }

    protected function tearDown(): void
    {
        SkippedOnlyVault::$shadowValue = null;
        \Yii::$container->clear(KeyProviderInterface::class);

        parent::tearDown();
    }

    private function controller(): ReencryptController
    {
        return new class('tuzelko-encrypted-attribute', \Yii::$app) extends ReencryptController {
            public function stdout($string)
            {
            }

            public function stderr($string)
            {
            }
        };
    }

    public function testZeroRetriesIsRejected(): void
    {
        $controller          = $this->controller();
        $controller->retries = 0;

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('--retries');
        $controller->actionIndex(PlaintextVault::class, 'secret');
    }

    public function testNegativeBatchIsRejected(): void
    {
        $controller      = $this->controller();
        $controller->batch = -1;

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('--batch');
        $controller->actionIndex(PlaintextVault::class, 'secret');
    }

    public function testOneBatchProcessesOnlyOneBatch(): void
    {
        foreach (['one', 'two', 'three'] as $value) {
            \Yii::$app->db->createCommand()->insert('vault', ['secret' => $value])->execute();
        }

        $controller      = $this->controller();
        $controller->batch = 2;

        $this->assertSame(0, $controller->actionIndex(PlaintextVault::class, 'secret'));
        $this->assertSame(2, (int) \Yii::$app->db->createCommand("SELECT COUNT(*) FROM vault WHERE secret LIKE 'v1:current:%'")->queryScalar());
    }

    public function testAllProcessesEveryUnmigratedRow(): void
    {
        foreach (['one', 'two', 'three'] as $value) {
            \Yii::$app->db->createCommand()->insert('vault', ['secret' => $value])->execute();
        }

        $controller      = $this->controller();
        $controller->batch = 2;
        $controller->all   = true;

        $this->assertSame(0, $controller->actionIndex(PlaintextVault::class, 'secret'));
        $this->assertSame(3, (int) \Yii::$app->db->createCommand("SELECT COUNT(*) FROM vault WHERE secret LIKE 'v1:current:%'")->queryScalar());
    }

    public function testAllStopsAfterConsecutiveSkippedOnlyBatches(): void
    {
        $model = new PlaintextVault();
        $model->secret_decrypted = 'shadow current value';
        SkippedOnlyVault::$shadowValue = $model->secret;

        \Yii::$app->db->createCommand()->insert('vault', ['secret' => 'still plaintext'])->execute();

        $controller          = $this->controller();
        $controller->batch    = 1;
        $controller->all      = true;
        $controller->retries  = 2;

        $this->assertSame(3, $controller->actionIndex(SkippedOnlyVault::class, 'secret'));
    }
}

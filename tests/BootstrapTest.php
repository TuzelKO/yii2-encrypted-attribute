<?php

namespace tuzelko\yii\encryptedattribute\tests;

use PHPUnit\Framework\TestCase;
use tuzelko\yii\encryptedattribute\Bootstrap;
use tuzelko\yii\encryptedattribute\console\ReencryptController;

class BootstrapTest extends TestCase
{
    private array $originalControllerMap;

    protected function setUp(): void
    {
        parent::setUp();

        $this->originalControllerMap = \Yii::$app->controllerMap;
        unset(\Yii::$app->controllerMap['tuzelko-encrypted-attribute']);
    }

    protected function tearDown(): void
    {
        \Yii::$app->controllerMap = $this->originalControllerMap;

        parent::tearDown();
    }

    public function testRegistersConsoleController(): void
    {
        (new Bootstrap())->bootstrap(\Yii::$app);

        $this->assertSame(ReencryptController::class, \Yii::$app->controllerMap['tuzelko-encrypted-attribute']);
    }

    public function testNamespacedRouteResolvesToReencryptAction(): void
    {
        (new Bootstrap())->bootstrap(\Yii::$app);

        [$controller, $action] = \Yii::$app->createController('tuzelko-encrypted-attribute/reencrypt');

        $this->assertInstanceOf(ReencryptController::class, $controller);
        $this->assertSame('reencrypt', $action);
    }

    public function testDoesNotOverrideExistingController(): void
    {
        \Yii::$app->controllerMap['tuzelko-encrypted-attribute'] = 'app\\console\\CustomReencryptController';

        (new Bootstrap())->bootstrap(\Yii::$app);

        $this->assertSame('app\\console\\CustomReencryptController', \Yii::$app->controllerMap['tuzelko-encrypted-attribute']);
    }
}

<?php

namespace tuzelko\yii\encryptedattribute;

use tuzelko\yii\encryptedattribute\console\ReencryptController;
use yii\base\BootstrapInterface;
use yii\console\Application as ConsoleApplication;

class Bootstrap implements BootstrapInterface
{
    public function bootstrap($app): void
    {
        if ($app instanceof ConsoleApplication && !isset($app->controllerMap['tuzelko-encrypted-attribute'])) {
            $app->controllerMap['tuzelko-encrypted-attribute'] = ReencryptController::class;
        }
    }
}

<?php

namespace tuzelko\yii\encryptedattribute\tests\fixtures;

use yii\db\Connection;

class Utf16Vault extends PlaintextVault
{
    public static function tableName(): string
    {
        return 'utf16_vault';
    }

    public static function getDb(): Connection
    {
        return \Yii::$app->get('utf16');
    }
}

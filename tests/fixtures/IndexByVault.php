<?php

namespace tuzelko\yii\encryptedattribute\tests\fixtures;

use yii\db\ActiveQuery;

class IndexByVault extends PlaintextVault
{
    public static function find(): ActiveQuery
    {
        return parent::find()->indexBy('note');
    }
}

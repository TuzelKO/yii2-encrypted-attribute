<?php

namespace tuzelko\yii\encryptedattribute\tests\fixtures;

use yii\db\ActiveQuery;

class OffsetVault extends PlaintextVault
{
    public static function find(): ActiveQuery
    {
        return parent::find()->offset(1);
    }
}

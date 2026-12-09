<?php

namespace tuzelko\yii\encryptedattribute\tests\fixtures;

use yii\db\ActiveQuery;

class SecretOnlyVault extends VersionedVault
{
    public static function find(): ActiveQuery
    {
        return parent::find()->select(['id', 'secret']);
    }
}

<?php

namespace tuzelko\yii\encryptedattribute\tests\fixtures;

use yii\db\ActiveQuery;

class JoinedVault extends PlaintextVault
{
    public static function find(): ActiveQuery
    {
        return parent::find()
            ->from(['v' => 'vault'])
            ->select(['v.*'])
            ->innerJoin('vault AS joined_vault', 'joined_vault.id = v.id');
    }
}

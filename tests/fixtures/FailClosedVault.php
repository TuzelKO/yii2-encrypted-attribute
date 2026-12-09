<?php

namespace tuzelko\yii\encryptedattribute\tests\fixtures;

class FailClosedVault extends PlaintextVault
{
    public function behaviors(): array
    {
        $behaviors = parent::behaviors();
        $behaviors['encryption']['unversioned'] = null;

        return $behaviors;
    }
}

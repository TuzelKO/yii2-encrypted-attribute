<?php

namespace tuzelko\yii\encryptedattribute\tests\fixtures;

class SkippedOnlyVault extends PlaintextVault
{
    public static ?string $shadowValue = null;

    public function afterFind(): void
    {
        parent::afterFind();

        if (self::$shadowValue !== null) {
            $this->secret = self::$shadowValue;
        }
    }
}

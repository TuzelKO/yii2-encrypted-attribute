<?php

namespace tuzelko\yii\encryptedattribute\tests\fixtures;

class AfterFindRacingVault extends PlaintextVault
{
    public static bool $race      = false;
    public static ?string $raceValue = null;

    public function afterFind(): void
    {
        parent::afterFind();

        if (self::$race) {
            self::$race = false;
            static::updateAll(['secret' => self::$raceValue], ['id' => $this->id]);
        }
    }
}

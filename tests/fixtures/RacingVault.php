<?php

namespace tuzelko\yii\encryptedattribute\tests\fixtures;

use tuzelko\yii\encryptedattribute\ciphers\XChaCha20Poly1305Cipher;
use tuzelko\yii\encryptedattribute\EncryptedAttributeBehavior;
use yii\db\ActiveRecord;

/**
 * @property int $id
 * @property string|null $secret
 * @property string|null $token
 * @property string|null $note
 *
 * @property string|null $secret_decrypted
 */
class RacingVault extends ActiveRecord
{
    public static bool $race = false;
    public static ?string $raceValue = null;
    public static string $raceColumn = 'secret';

    public static function tableName(): string
    {
        return 'vault';
    }

    public function behaviors(): array
    {
        return [
            'encryption' => [
                'class'               => EncryptedAttributeBehavior::class,
                'attributes'          => ['secret', 'token'],
                'profiles'            => [
                    'current' => [
                        'keyName'             => 'main',
                        'cipher'              => XChaCha20Poly1305Cipher::class,
                        'cipherOptionMethods' => [
                            XChaCha20Poly1305Cipher::OPTION_AD => 'raceContext',
                        ],
                    ],
                ],
                'writeProfile'        => 'current',
            ],
        ];
    }

    public function raceContext(string $attribute): string
    {
        if (self::$race) {
            self::$race = false;
            static::updateAll([self::$raceColumn => self::$raceValue], ['id' => $this->id]);
        }

        return self::tableName() . '.' . $attribute;
    }
}

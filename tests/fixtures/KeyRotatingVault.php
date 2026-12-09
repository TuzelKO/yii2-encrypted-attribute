<?php

namespace tuzelko\yii\encryptedattribute\tests\fixtures;

use tuzelko\yii\encryptedattribute\ciphers\SodiumSecretboxCipher;
use tuzelko\yii\encryptedattribute\EncryptedAttributeBehavior;
use yii\db\ActiveRecord;

/**
 * @property int $id
 * @property string|null $secret
 *
 * @property string|null $secret_decrypted
 */
class KeyRotatingVault extends ActiveRecord
{
    public static function tableName(): string
    {
        return 'vault';
    }

    public function behaviors(): array
    {
        return [
            'encryption' => [
                'class'        => EncryptedAttributeBehavior::class,
                'attributes'   => ['secret'],
                'profiles'     => [
                    'old-key' => [
                        'keyName' => 'main',
                        'cipher'  => SodiumSecretboxCipher::class,
                    ],
                    'new-key' => [
                        'keyName' => 'other',
                        'cipher'  => SodiumSecretboxCipher::class,
                    ],
                ],
                'writeProfile' => 'new-key',
            ],
        ];
    }
}

<?php

namespace tuzelko\yii\encryptedattribute\tests\fixtures;

use tuzelko\yii\encryptedattribute\ciphers\AesGcmCipher;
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
class AesAdVault extends ActiveRecord
{
    public static function tableName(): string
    {
        return 'vault';
    }

    public function encryptionContext(string $attribute): string
    {
        return self::tableName() . '.' . $attribute;
    }

    public function behaviors(): array
    {
        return [
            'encryption' => [
                'class'        => EncryptedAttributeBehavior::class,
                'attributes'   => ['secret'],
                'profiles'     => [
                    'legacy' => [
                        'keyName'             => 'main',
                        'cipher'              => AesGcmCipher::class,
                        'cipherOptionMethods' => [
                            AesGcmCipher::OPTION_AD => 'encryptionContext',
                        ],
                    ],
                    'current' => [
                        'keyName'             => 'main',
                        'cipher'              => AesGcmCipher::class,
                        'cipherOptionMethods' => [
                            AesGcmCipher::OPTION_AD => 'encryptionContext',
                        ],
                    ],
                ],
                'writeProfile'       => 'current',
                'unversioned'        => ['mode' => 'profile', 'profile' => 'legacy'],
            ],
        ];
    }
}

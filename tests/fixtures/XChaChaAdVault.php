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
class XChaChaAdVault extends ActiveRecord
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
                        'cipher'              => XChaCha20Poly1305Cipher::class,
                        'cipherOptionMethods' => [
                            XChaCha20Poly1305Cipher::OPTION_AD => 'encryptionContext',
                        ],
                    ],
                    'current' => [
                        'keyName'             => 'main',
                        'cipher'              => XChaCha20Poly1305Cipher::class,
                        'cipherOptionMethods' => [
                            XChaCha20Poly1305Cipher::OPTION_AD => 'encryptionContext',
                        ],
                    ],
                ],
                'writeProfile'       => 'current',
                'unversioned'        => ['mode' => 'profile', 'profile' => 'legacy'],
            ],
        ];
    }
}

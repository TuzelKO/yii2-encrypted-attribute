<?php

namespace tuzelko\yii\encryptedattribute\tests\fixtures;

use tuzelko\yii\encryptedattribute\ciphers\XChaCha20Poly1305Cipher;
use tuzelko\yii\encryptedattribute\EncryptedAttributeBehavior;
use yii\db\ActiveRecord;

/**
 * @property int $id_a
 * @property int $id_b
 * @property string|null $secret
 *
 * @property string|null $secret_decrypted
 */
class CompositeVault extends ActiveRecord
{
    public static function tableName(): string
    {
        return 'composite_vault';
    }

    public function behaviors(): array
    {
        return [
            'encryption' => [
                'class'        => EncryptedAttributeBehavior::class,
                'attributes'   => ['secret'],
                'profiles'     => [
                    'current' => [
                        'keyName' => 'main',
                        'cipher'  => XChaCha20Poly1305Cipher::class,
                    ],
                ],
                'writeProfile' => 'current',
            ],
        ];
    }
}

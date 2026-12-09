<?php

namespace tuzelko\yii\encryptedattribute\tests\fixtures;

use tuzelko\yii\encryptedattribute\ciphers\SodiumSecretboxCipher;
use tuzelko\yii\encryptedattribute\EncryptedAttributeBehavior;
use yii\db\ActiveRecord;

/**
 * @property int $id
 * @property string|null $secret
 * @property string|null $token
 * @property string|null $note
 *
 * @property string|null $secret_decrypted
 * @property string|null $token_decrypted
 */
class Vault extends ActiveRecord
{
    public static function tableName(): string
    {
        return 'vault';
    }

    /**
     * AD context for cipherOptionMethods-based tests.
     */
    public function encryptionContext(string $attribute): string
    {
        return self::tableName() . '.' . $attribute;
    }

    public function behaviors(): array
    {
        return [
            'encryption' => [
                'class'        => EncryptedAttributeBehavior::class,
                'attributes'   => ['secret', 'token'],
                'profiles'     => [
                    'main' => [
                        'keyName' => 'main',
                        'cipher'  => SodiumSecretboxCipher::class,
                    ],
                ],
                'writeProfile' => 'main',
            ],
        ];
    }
}
<?php

namespace tuzelko\yii\encryptedattribute\tests\fixtures;

use tuzelko\yii\encryptedattribute\ciphers\XChaCha20Poly1305Cipher;
use tuzelko\yii\encryptedattribute\EncryptedAttributeBehavior;
use yii\db\ActiveQuery;
use yii\db\ActiveRecord;

/**
 * @property int $id
 * @property string|null $__ea_cas_0
 *
 * @property string|null $__ea_cas_0_decrypted
 */
class CasAliasVault extends ActiveRecord
{
    public static function tableName(): string
    {
        return 'cas_alias_vault';
    }

    public static function find(): ActiveQuery
    {
        return parent::find()->select(['id', '__ea_cas_0']);
    }

    public function behaviors(): array
    {
        return [
            'encryption' => [
                'class'        => EncryptedAttributeBehavior::class,
                'attributes'   => ['__ea_cas_0'],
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

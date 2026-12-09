<?php

namespace tuzelko\yii\encryptedattribute;

use RuntimeException;
use tuzelko\yii\encryptedattribute\ciphers\CipherInterface;
use tuzelko\yii\keystorage\KeyProviderInterface;
use Yii;
use yii\base\Behavior;
use yii\base\InvalidConfigException;
use yii\db\ActiveRecord;

/**
 * Transparent encryption for AR attributes via virtual `{attribute}_decrypted` accessors.
 *
 * Physical AR attributes hold a versioned envelope, unversioned 1.x ciphertext,
 * or — only while `$unversioned` is in plaintext mode — plaintext. Access plain
 * values through the virtual `_decrypted` sibling:
 *
 *   $model->secret_decrypted = 'raw value';  // encrypts → stores in $model->secret
 *   echo $model->secret_decrypted;           // reads $model->secret → decrypts → returns raw
 *
 * This keeps serialized encrypted models free of plaintext; rows still stored as
 * plaintext in plaintext mode are the exception until they are migrated.
 *
 * 2.0 configuration — profiles + writeProfile are required:
 *
 *   [
 *       'class'        => EncryptedAttributeBehavior::class,
 *       'attributes'   => ['secret_column'],
 *       'profiles'     => [
 *           'app-2026' => [
 *               'keyName' => 'appCrypto',
 *               'cipher'  => SomeCipher::class,
 *               // Per-call cipher options, keyed by the chosen cipher's OPTION_* constants:
 *               'cipherOptions'       => [SomeCipher::OPTION_FOO => 'literal value'],
 *               // ...or resolved per operation by an owner method:
 *               'cipherOptionMethods' => [SomeCipher::OPTION_FOO => 'encryptionContext'],
 *           ],
 *       ],
 *       'writeProfile' => 'app-2026',
 *   ]
 *
 * There is no 1.x configuration mode: keyName/cipher/cipherOptions/
 * cipherOptionMethods belong inside a profile. An existing 1.x column is read
 * through `unversioned` in profile mode with the old keyName/cipher/options
 * reproduced in the named profile, then re-encrypted into writeProfile.
 *
 * After migrating a plaintext or 1.x ciphertext column, set
 * `unversioned => null`; every value that is not a versioned envelope is then
 * rejected.
 *
 * The raw key is resolved lazily from the KeyProviderInterface registered in the DI container
 * (see tuzelko/yii2-key-storage) and is never stored on the behavior — a cached owner model
 * serialized to Redis/Valkey does not carry the key.
 *
 * @property ActiveRecord $owner
 */
class EncryptedAttributeBehavior extends Behavior
{
    private const PROFILE_KEYS = ['keyName', 'cipher', 'cipherOptions', 'cipherOptionMethods'];

    private const UNVERSIONED_KEYS = ['mode', 'profile'];

    private const UNVERSIONED_MODES = ['plaintext', 'profile'];

    public array  $attributes = [];
    public string $suffix     = '_decrypted';

    /**
     * Profile registry: profile ID => cipher/key configuration.
     *
     * Several profiles may use the same keyName when rotating the cipher or
     * associated data. Reads select the profile from the stored envelope;
     * new writes use $writeProfile.
     *
     * @var array<string, array{
     *     keyName: string,
     *     cipher: CipherInterface|class-string<CipherInterface>,
     *     cipherOptions?: array<string, mixed>,
     *     cipherOptionMethods?: array<string, string>
     * }>
     */
    public array $profiles = [];

    /**
     * Profile ID used to encrypt new values. Required.
     */
    public string $writeProfile = '';

    /**
     * How values without a valid envelope are interpreted.
     *
     * - `['mode' => 'plaintext']` — unversioned values are existing plaintext,
     *   returned as-is. The default.
     * - `['mode' => 'profile', 'profile' => '<id>']` — unversioned values are
     *   1.x ciphertext decrypted with the named profile.
     * - `null` — every unversioned value is rejected; only versioned envelopes
     *   are accepted.
     *
     * @var array{mode: string, profile?: string}|null
     */
    public ?array $unversioned = ['mode' => 'plaintext'];

    /** @var array<string, CipherInterface> */
    private array $cipherInstances = [];

    /**
     * @throws InvalidConfigException
     */
    public function init(): void
    {
        parent::init();

        $this->initProfiles();
        $this->initUnversioned();
    }

    /**
     * @throws InvalidConfigException
     */
    private function initProfiles(): void
    {
        if ($this->profiles === []) {
            throw new InvalidConfigException(self::class . ': $profiles must not be empty.');
        }

        if ($this->writeProfile === '') {
            throw new InvalidConfigException(self::class . ': $writeProfile must be set.');
        }

        if (!Envelope::isValidProfileId($this->writeProfile)) {
            throw new InvalidConfigException(self::class . ': $writeProfile is not a valid profile ID.');
        }

        if (!isset($this->profiles[$this->writeProfile])) {
            throw new InvalidConfigException(
                self::class . ": \$writeProfile \"{$this->writeProfile}\" is not defined in \$profiles."
            );
        }

        foreach ($this->profiles as $profileId => $config) {
            $profileId = (string) $profileId;

            if (!Envelope::isValidProfileId($profileId)) {
                throw new InvalidConfigException(self::class . ": profile ID \"$profileId\" is invalid.");
            }

            if (!is_array($config)) {
                throw new InvalidConfigException(self::class . ": profile \"$profileId\" must be an array.");
            }

            $unknown = array_diff(array_keys($config), self::PROFILE_KEYS);
            if ($unknown !== []) {
                throw new InvalidConfigException(sprintf(
                    '%s: profile "%s" has unknown option(s): %s. Supported: %s.',
                    self::class,
                    $profileId,
                    implode(', ', $unknown),
                    implode(', ', self::PROFILE_KEYS),
                ));
            }

            if (!isset($config['keyName']) || !is_string($config['keyName']) || $config['keyName'] === '') {
                throw new InvalidConfigException(
                    self::class . ": profile \"$profileId\" must define a non-empty keyName."
                );
            }

            $cipher = $config['cipher'] ?? null;
            if (!$this->isValidCipher($cipher)) {
                throw new InvalidConfigException(
                    self::class . ": profile \"$profileId\" cipher must be a " . CipherInterface::class
                    . ' instance or class name.'
                );
            }

            $options = $config['cipherOptions'] ?? [];
            if (!is_array($options)) {
                throw new InvalidConfigException(self::class . ": profile \"$profileId\" cipherOptions must be an array.");
            }

            foreach ($options as $key => $value) {
                $this->assertSerializableOption($value, $key, "profile \"$profileId\" cipherOptions");
            }

            $methods = $config['cipherOptionMethods'] ?? [];
            if (!is_array($methods)) {
                throw new InvalidConfigException(
                    self::class . ": profile \"$profileId\" cipherOptionMethods must be an array."
                );
            }

            foreach ($methods as $key => $method) {
                $this->assertOptionMethod($method, $key, "profile \"$profileId\" cipherOptionMethods");
            }

            $this->profiles[$profileId]['cipherOptions'] = $options;
            $this->profiles[$profileId]['cipherOptionMethods'] = $methods;
        }
    }

    /**
     * @throws InvalidConfigException
     */
    private function initUnversioned(): void
    {
        if ($this->unversioned === null) {
            return;
        }

        $unknown = array_diff(array_keys($this->unversioned), self::UNVERSIONED_KEYS);
        if ($unknown !== []) {
            throw new InvalidConfigException(sprintf(
                '%s: $unversioned has unknown option(s): %s. Supported: %s.',
                self::class,
                implode(', ', $unknown),
                implode(', ', self::UNVERSIONED_KEYS),
            ));
        }

        if (!array_key_exists('mode', $this->unversioned)) {
            throw new InvalidConfigException(self::class . ': $unversioned must define a mode.');
        }

        $mode = $this->unversioned['mode'];

        if (!is_string($mode) || !in_array($mode, self::UNVERSIONED_MODES, true)) {
            throw new InvalidConfigException(
                self::class . ': $unversioned mode must be "plaintext" or "profile".'
            );
        }

        if ($mode === 'plaintext') {
            if (array_key_exists('profile', $this->unversioned)) {
                throw new InvalidConfigException(
                    self::class . ': $unversioned mode "plaintext" must not define a profile.'
                );
            }

            return;
        }

        $profileId = $this->unversioned['profile'] ?? null;

        if (!is_string($profileId) || $profileId === '') {
            throw new InvalidConfigException(
                self::class . ': $unversioned mode "profile" requires a non-empty profile ID.'
            );
        }

        if (!Envelope::isValidProfileId($profileId)) {
            throw new InvalidConfigException(self::class . ': $unversioned profile is not a valid profile ID.');
        }

        if (!isset($this->profiles[$profileId])) {
            throw new InvalidConfigException(
                self::class . ": \$unversioned profile \"$profileId\" is not defined in \$profiles."
            );
        }
    }

    private function isValidCipher($cipher): bool
    {
        return $cipher instanceof CipherInterface
            || (is_string($cipher) && is_subclass_of($cipher, CipherInterface::class));
    }

    /**
     * @param mixed $value
     */
    private function assertSerializableOption($value, string $key, string $where): void
    {
        if ($value instanceof \Closure) {
            throw new InvalidConfigException(
                self::class . ": cipher option \"$key\" in $where is a Closure; closures are not serializable and"
                . ' would break caching of the owner model. Use cipherOptionMethods for dynamic values.'
            );
        }

        if (is_array($value)) {
            foreach ($value as $nestedKey => $nestedValue) {
                $this->assertSerializableOption($nestedValue, $key . '[' . $nestedKey . ']', $where);
            }
        }
    }

    /**
     * @param mixed $method
     */
    private function assertOptionMethod($method, $key, string $where): void
    {
        if (!is_string($method)) {
            throw new InvalidConfigException(
                self::class . ': ' . $where . '["' . $key . '"] must be an owner method name (string).'
            );
        }
    }

    /**
     * @throws RuntimeException when the profile is unknown.
     */
    private function keyFor(string $profileId): string
    {
        return Yii::$container->get(KeyProviderInterface::class)->getRaw($this->profile($profileId)['keyName']);
    }

    /**
     * Lazily instantiates and caches the cipher of a profile.
     *
     * @throws RuntimeException when the profile is unknown.
     */
    private function cipherFor(string $profileId): CipherInterface
    {
        if (!isset($this->cipherInstances[$profileId])) {
            $cipher = $this->profile($profileId)['cipher'];
            $this->cipherInstances[$profileId] = $cipher instanceof CipherInterface
                ? $cipher
                : new $cipher();
        }

        return $this->cipherInstances[$profileId];
    }

    /**
     * @return array{keyName: string, cipher: CipherInterface|class-string<CipherInterface>, cipherOptions: array, cipherOptionMethods: array}
     * @throws RuntimeException when a stored envelope references an unknown profile.
     */
    private function profile(string $profileId): array
    {
        if (!isset($this->profiles[$profileId])) {
            throw new RuntimeException(self::class . ": unknown encryption profile \"$profileId\".");
        }

        return $this->profiles[$profileId];
    }

    public function canGetProperty($name, $checkVars = true): bool
    {
        return $this->isVirtual($name) || parent::canGetProperty($name, $checkVars);
    }

    public function canSetProperty($name, $checkVars = true): bool
    {
        return $this->isVirtual($name) || parent::canSetProperty($name, $checkVars);
    }

    public function __isset($name): bool
    {
        if ($this->isVirtual($name)) {
            return $this->owner->getAttribute($this->physical($name)) !== null;
        }
        return parent::__isset($name);
    }

    public function __get($name)
    {
        if ($this->isVirtual($name)) {
            $physical = $this->physical($name);
            $stored   = $this->owner->getAttribute($physical);
            return $stored !== null ? $this->decryptValue($physical, $stored) : null;
        }
        return parent::__get($name);
    }

    public function __set($name, $value): void
    {
        if ($this->isVirtual($name)) {
            $physical = $this->physical($name);
            $this->owner->setAttribute(
                $physical,
                $value !== null ? $this->encryptValue($physical, $value) : null,
            );
            return;
        }
        parent::__set($name, $value);
    }

    private function decryptValue(string $attribute, string $stored): string
    {
        $envelope = Envelope::decode($stored);

        if ($envelope === null) {
            if ($this->unversioned === null) {
                throw new RuntimeException(
                    self::class . ': unversioned value found, but unversioned values are rejected by configuration.'
                );
            }

            if ($this->unversioned['mode'] === 'profile') {
                return $this->decryptUnversionedValue($attribute, $stored);
            }

            return $stored;
        }

        $profileId = $envelope->profileId;

        return Envelope::unprotectHeader(
            $this->cipherFor($profileId)->decrypt(
                $envelope->payload,
                $this->keyFor($profileId),
                $this->optionsFor($profileId, $attribute),
            ),
            Envelope::header($profileId),
        );
    }

    private function decryptUnversionedValue(string $attribute, string $stored): string
    {
        $profileId = $this->unversioned['profile'];

        return $this->cipherFor($profileId)->decrypt(
            $stored,
            $this->keyFor($profileId),
            $this->optionsFor($profileId, $attribute),
        );
    }

    /**
     * @param string $attribute
     * @param mixed  $plaintext
     */
    private function encryptValue(string $attribute, $plaintext): string
    {
        $profileId = $this->writeProfile;
        $header    = Envelope::header($profileId);

        $payload = $this->cipherFor($profileId)->encrypt(
            Envelope::protectHeader($header, $plaintext),
            $this->keyFor($profileId),
            $this->optionsFor($profileId, $attribute),
        );

        return Envelope::encode($profileId, $payload);
    }

    /**
     * @return array<string, mixed>
     * @throws InvalidConfigException
     */
    private function optionsFor(string $profileId, string $attribute): array
    {
        $profile = $this->profile($profileId);

        return $this->resolveOptions($profile['cipherOptions'], $profile['cipherOptionMethods'], $attribute, $profileId);
    }

    /**
     * @param array<string, mixed>  $options
     * @param array<string, string> $methods
     * @return array<string, mixed>
     * @throws InvalidConfigException
     */
    private function resolveOptions(array $options, array $methods, string $attribute, string $profileId): array
    {
        $resolved = $options;

        foreach ($methods as $key => $method) {
            if (!$this->owner->hasMethod($method)) {
                throw new InvalidConfigException(
                    self::class . ": owner method \"$method\" configured for cipher option \"$key\""
                    . " in encryption profile \"$profileId\" does not exist."
                );
            }
            $resolved[$key] = $this->owner->{$method}($attribute);
        }

        return $resolved;
    }

    private function isVirtual(string $name): bool
    {
        return str_ends_with($name, $this->suffix)
            && in_array($this->physical($name), $this->attributes, true);
    }

    private function physical(string $name): string
    {
        return substr($name, 0, -strlen($this->suffix));
    }
}

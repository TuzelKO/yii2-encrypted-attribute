<?php

namespace tuzelko\yii\encryptedattribute;

use InvalidArgumentException;
use yii\base\InvalidConfigException;
use yii\db\ActiveQuery;
use yii\db\ActiveRecord;

/**
 * @internal
 */
class ReencryptMigration
{
    private const SUPPORTED_DRIVERS = ['sqlite', 'mysql', 'pgsql'];

    /** @var class-string<ActiveRecord> */
    private string $modelClass;

    /** @var string[] */
    private array $attributes;

    /** @var array<string, string> attribute => physical column name */
    private array $columns = [];

    /** @var string[] */
    private array $primaryKeys = [];

    /** @var array<string, string> primary key attribute => physical column name */
    private array $primaryKeyColumns = [];

    /** @var array<string, string> attribute => write profile ID */
    private array $writeProfiles = [];

    private int $batchSize;
    private string $driverName;

    /**
     * @param class-string<ActiveRecord> $modelClass
     * @param string[] $attributes physical encrypted column names
     * @throws InvalidArgumentException
     * @throws InvalidConfigException
     */
    public function __construct(string $modelClass, array $attributes, int $batchSize = 1000)
    {
        if (!class_exists($modelClass) || !is_subclass_of($modelClass, ActiveRecord::class)) {
            throw new InvalidConfigException(
                self::class . ": model class \"$modelClass\" must be a " . ActiveRecord::class . ' subclass.'
            );
        }

        if ($batchSize < 1) {
            throw new InvalidArgumentException(self::class . ': $batchSize must be at least 1.');
        }

        if ($attributes === []) {
            throw new InvalidArgumentException(self::class . ': $attributes must not be empty.');
        }

        $normalized = [];
        foreach ($attributes as $attribute) {
            if (!is_string($attribute) || $attribute === '') {
                throw new InvalidArgumentException(self::class . ': every attribute name must be a non-empty string.');
            }

            if (in_array($attribute, $normalized, true)) {
                throw new InvalidArgumentException(self::class . ": attribute \"$attribute\" is listed more than once.");
            }

            $normalized[] = $attribute;
        }

        $tableSchema = $modelClass::getTableSchema();
        $primaryKeys = $tableSchema->primaryKey;

        if ($primaryKeys === []) {
            throw new InvalidConfigException(self::class . ": $modelClass must declare at least one primary key column.");
        }

        $this->modelClass = $modelClass;
        $this->attributes = $normalized;
        $this->batchSize  = $batchSize;
        $this->primaryKeys = array_map('strval', $primaryKeys);

        foreach ($this->primaryKeys as $primaryKey) {
            $column = $tableSchema->getColumn($primaryKey);
            if ($column === null) {
                throw new InvalidConfigException(
                    self::class . ": primary key column \"$primaryKey\" does not exist on $modelClass."
                );
            }

            $this->primaryKeyColumns[$primaryKey] = $column->name;
        }

        $this->driverName = $modelClass::getDb()->driverName;
        if (!in_array($this->driverName, self::SUPPORTED_DRIVERS, true)) {
            throw new InvalidConfigException(sprintf(
                '%s: byte-exact CAS is not implemented for database driver "%s"; supported: %s.',
                self::class,
                $this->driverName,
                implode(', ', self::SUPPORTED_DRIVERS),
            ));
        }

        $probe = new $modelClass();

        foreach ($this->attributes as $attribute) {
            if (in_array($attribute, $this->primaryKeys, true)) {
                throw new InvalidConfigException(
                    self::class . ": primary key column \"$attribute\" cannot be migrated."
                );
            }

            $column = $tableSchema->getColumn($attribute);
            if ($column === null) {
                throw new InvalidConfigException(
                    self::class . ": attribute \"$attribute\" is not a physical column on $modelClass."
                );
            }

            $this->columns[$attribute] = $column->name;
            $this->writeProfiles[$attribute] = $this->behaviorFor($probe, $attribute)->writeProfile;
        }
    }

    /**
     * @return array{scanned: int, encrypted: int, skipped: int, conflicts: int}
     * @throws InvalidConfigException
     * @throws \RuntimeException
     */
    public function run(): array
    {
        $modelClass = $this->modelClass;
        $db         = $modelClass::getDb();
        $query      = $modelClass::find();

        $query->prepare($db->getQueryBuilder());
        $query->asArray(false);
        $query->indexBy = null;
        $query->offset = null;

        $table = $this->primaryTableReference($query);
        $order = [];

        foreach ($this->primaryKeyColumns as $column) {
            $order[$table . '.' . $db->quoteColumnName($column)] = SORT_ASC;
        }

        $query->orderBy($order)->limit($this->batchSize);

        [$unmigratedCondition, $unmigratedParams] = $this->unmigratedCondition($table, $db);
        $query->andWhere($unmigratedCondition, $unmigratedParams);

        $casAliases = $this->casAliases($query);
        $casSelect  = [];

        foreach ($this->attributes as $attribute) {
            $column = $db->quoteColumnName($this->columns[$attribute]);
            $casSelect[$casAliases[$attribute]] = $this->hexExpression($table . '.' . $column);
        }

        if ($query->select === null) {
            $query->addSelect('*');
        }
        $query->addSelect($casSelect);

        $rows      = $query->createCommand()->queryAll();
        $models    = $query->populate($rows);
        $casTokens = $this->casTokens($rows, $casAliases);

        $result = [
            'scanned'   => 0,
            'encrypted' => 0,
            'skipped'   => 0,
            'conflicts' => 0,
        ];

        foreach ($models as $model) {
            $result['scanned']++;

            $updates    = [];
            $conditions = [];
            $tokenKey   = $this->modelKey($model);

            foreach ($this->attributes as $attribute) {
                $behavior = $this->behaviorFor($model, $attribute);
                $stored   = $model->getAttribute($attribute);

                if ($stored === null) {
                    continue;
                }

                $envelope  = Envelope::decode($stored);
                $virtual   = $attribute . $behavior->suffix;
                $plaintext = $model->{$virtual};

                if ($envelope !== null && $envelope->profileId === $behavior->writeProfile) {
                    continue;
                }

                $model->{$virtual} = $plaintext;

                $updates[$this->columns[$attribute]]    = $model->getAttribute($attribute);
                $conditions[$attribute]               = $casTokens[$tokenKey][$attribute];
            }

            if ($updates === []) {
                $result['skipped']++;
            } else {
                [$condition, $params] = $this->casCondition($model, $conditions);

                $affected = $modelClass::updateAll($updates, $condition, $params);

                if ($affected === 1) {
                    $result['encrypted']++;
                } else {
                    $result['conflicts']++;
                }
            }
        }

        return $result;
    }

    /**
     * @return array{0: string, 1: array<string, int|string>}
     */
    private function unmigratedCondition(string $table, \yii\db\Connection $db): array
    {
        $conditions = [];
        $params     = [];
        $index      = 0;

        foreach ($this->attributes as $attribute) {
            $column     = $db->quoteColumnName($this->columns[$attribute]);
            $qualified  = $table . '.' . $column;
            $prefix     = 'v1:' . $this->writeProfiles[$attribute] . ':';
            $lengthName = ':unmigratedLength' . $index;
            $valueName  = ':unmigratedValue' . $index;

            $conditions[] = $qualified . ' IS NOT NULL AND '
                . $this->prefixExpression($qualified, $lengthName) . ' <> ' . $valueName;

            $params[$lengthName] = strlen($prefix);
            $params[$valueName]  = $this->driverName === 'sqlite'
                ? $prefix
                : ($this->driverName === 'pgsql' ? bin2hex($prefix) : strtoupper(bin2hex($prefix)));
            $index++;
        }

        return ['(' . implode(' OR ', $conditions) . ')', $params];
    }

    private function prefixExpression(string $quotedColumn, string $lengthParameter): string
    {
        switch ($this->driverName) {
            case 'sqlite':
                return 'substr(' . $quotedColumn . ', 1, ' . $lengthParameter . ') COLLATE BINARY';
            case 'mysql':
                return 'HEX(CONVERT(SUBSTRING(' . $quotedColumn . ', 1, ' . $lengthParameter . ') USING utf8mb4))';
            case 'pgsql':
                return "encode(convert_to(SUBSTRING(" . $quotedColumn . ' FROM 1 FOR ' . $lengthParameter
                    . "), current_setting('server_encoding')), 'hex')";
            default:
                throw new InvalidConfigException(
                    self::class . ": byte-exact CAS is not implemented for database driver \"{$this->driverName}\"."
                );
        }
    }

    /**
     * @return array<string, string>
     */
    private function casAliases(ActiveQuery $query): array
    {
        $used = $this->modelClass::getTableSchema()->getColumnNames();

        if (is_array($query->select)) {
            foreach ($query->select as $alias => $definition) {
                if (is_string($alias)) {
                    $used[] = $alias;
                }
            }
        } elseif (is_string($query->select)) {
            foreach (preg_split('/\s*,\s*/', $query->select, -1, PREG_SPLIT_NO_EMPTY) as $column) {
                if (preg_match('/\s+([A-Za-z0-9_-]+)$/', $column, $matches)) {
                    $used[] = $matches[1];
                }
            }
        }

        $used    = array_map('strtolower', $used);
        $aliases = [];
        $index   = 0;

        foreach ($this->attributes as $attribute) {
            do {
                $alias = '__ea_cas_' . $index++;
            } while (in_array(strtolower($alias), $used, true));

            $used[]             = strtolower($alias);
            $aliases[$attribute] = $alias;
        }

        return $aliases;
    }

    /**
     * @param array<int, array<string, mixed>> $rows
     * @param array<string, string> $aliases
     * @return array<string, array<string, string>>
     * @throws InvalidConfigException
     */
    private function casTokens(array $rows, array $aliases): array
    {
        $tokens = [];

        foreach ($rows as $row) {
            foreach ($this->primaryKeyColumns as $column) {
                if (!array_key_exists($column, $row)) {
                    throw new InvalidConfigException(
                        self::class . ": the loading query must select primary key column \"$column\"."
                    );
                }
            }

            foreach ($this->attributes as $attribute) {
                $column = $this->columns[$attribute];
                if (!array_key_exists($column, $row)) {
                    throw new InvalidConfigException(
                        self::class . ": the loading query must select physical column \"$column\" for attribute \"$attribute\"."
                    );
                }
            }

            $primaryKey = $this->rowKey($row);

            foreach ($aliases as $attribute => $alias) {
                if (!array_key_exists($alias, $row)) {
                    throw new InvalidConfigException(
                        self::class . ": the loading query must select CAS token \"$alias\" for attribute \"$attribute\"."
                    );
                }

                $tokens[$primaryKey][$attribute] = $row[$alias];
            }
        }

        return $tokens;
    }

    /**
     * @param array<string, mixed> $row
     */
    private function rowKey(array $row): string
    {
        $values = [];

        foreach ($this->primaryKeyColumns as $column) {
            $values[] = (string) ($row[$column] ?? '');
        }

        return json_encode($values, JSON_THROW_ON_ERROR);
    }

    private function modelKey(ActiveRecord $model): string
    {
        $values = [];

        foreach ($this->primaryKeys as $primaryKey) {
            $values[] = (string) $model->getAttribute($primaryKey);
        }

        return json_encode($values, JSON_THROW_ON_ERROR);
    }

    private function primaryTableReference(ActiveQuery $query): string
    {
        $db = $this->modelClass::getDb();

        foreach ($query->from as $alias => $table) {
            if (is_string($alias)) {
                return $db->quoteTableName($alias);
            }
            if (is_string($table)) {
                if (preg_match('/^(.*?)\s+(\w+)$/', $table, $matches)) {
                    return $db->quoteTableName($matches[2]);
                }

                return $db->quoteTableName($table);
            }

            break;
        }

        return $db->quoteTableName($this->modelClass::getTableSchema()->name);
    }

    /**
     * @param array<string, string> $casTokens attribute => database-produced token
     * @return array{0: array, 1: array<string, string>}
     */
    private function casCondition(ActiveRecord $model, array $casTokens): array
    {
        $db = $this->modelClass::getDb();

        $condition = ['and'];
        $params    = [];
        $index     = 0;

        foreach ($this->primaryKeys as $primaryKey) {
            $condition[] = [
                $this->primaryKeyColumns[$primaryKey] => $model->getAttribute($primaryKey),
            ];
        }

        foreach ($casTokens as $attribute => $token) {
            $column    = $db->quoteColumnName($this->columns[$attribute]);
            $parameter = ':casOld' . $index++;

            $condition[] = $this->hexExpression($column) . ' = ' . $parameter;
            $condition[] = $column . ' IS NOT NULL';

            $params[$parameter] = $token;
        }

        return [$condition, $params];
    }

    private function hexExpression(string $quotedColumn): string
    {
        switch ($this->driverName) {
            case 'sqlite':
                return 'hex(' . $quotedColumn . ')';
            case 'mysql':
                return 'HEX(' . $quotedColumn . ')';
            case 'pgsql':
                return "encode(convert_to($quotedColumn, current_setting('server_encoding')), 'hex')";
            default:
                throw new InvalidConfigException(
                    self::class . ": byte-exact CAS is not implemented for database driver \"{$this->driverName}\"."
                );
        }
    }

    /**
     * @throws InvalidConfigException
     */
    private function behaviorFor(ActiveRecord $model, string $attribute): EncryptedAttributeBehavior
    {
        $matches = [];

        foreach ($model->getBehaviors() as $name => $behavior) {
            if (
                $behavior instanceof EncryptedAttributeBehavior
                && in_array($attribute, $behavior->attributes, true)
            ) {
                $matches[$name] = $behavior;
            }
        }

        if (count($matches) !== 1) {
            throw new InvalidConfigException(
                self::class . ": attribute \"$attribute\" must be handled by exactly one "
                . EncryptedAttributeBehavior::class . '; found ' . count($matches) . '.'
            );
        }

        /** @var EncryptedAttributeBehavior $behavior */
        $behavior = reset($matches);

        if ($behavior->profiles === [] || $behavior->writeProfile === '') {
            throw new InvalidConfigException(
                self::class . ": attribute \"$attribute\" must use profiles and writeProfile."
            );
        }

        return $behavior;
    }
}

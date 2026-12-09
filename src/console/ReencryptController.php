<?php

namespace tuzelko\yii\encryptedattribute\console;

use InvalidArgumentException;
use tuzelko\yii\encryptedattribute\ReencryptMigration;
use yii\console\Controller;
use yii\console\ExitCode;

/**
 * Re-encrypts encrypted attributes of an Active Record model in batches.
 *
 * The Composer bootstrap registers this controller as `tuzelko-encrypted-attribute` in console applications.
 */
class ReencryptController extends Controller
{
    public $defaultAction = 'reencrypt';

    private const EXIT_CODE_CONFLICTS = 3;

    /**
     * @var int|string|null number of rows per batch; defaults to 1000
     */
    public $batch;

    /**
     * @var bool process batches until no unmigrated rows remain
     */
    public $all = false;

    /**
     * @var int|string|null maximum consecutive conflict-only batches under --all; defaults to 3
     */
    public $retries;

    /**
     * {@inheritdoc}
     */
    public function options($actionID)
    {
        return array_merge(parent::options($actionID), ['batch', 'all', 'retries']);
    }

    public function actionReencrypt($model, $attributes)
    {
        return $this->actionIndex($model, $attributes);
    }

    /**
     * Re-encrypts one batch, or all unmigrated rows with --all.
     *
     * @param string $model Active Record class name.
     * @param string $attributes comma-separated physical encrypted column names.
     * @return int exit code: 0 on success, 3 when conflicts remain.
     * @throws InvalidArgumentException
     */
    public function actionIndex($model, $attributes)
    {
        $attributes = $this->parseAttributes($attributes);
        $batch      = $this->positiveInt($this->batch, 'batch', 1000);
        $retries    = $this->positiveInt($this->retries, 'retries', 3);
        $migration  = new ReencryptMigration($model, $attributes, $batch);

        if (!$this->all) {
            $result = $migration->run();
            $this->printBatch($result);

            if ($result['conflicts'] > 0) {
                $this->stderr("Conflicts remain; retry the batch or use --all.\n");

                return self::EXIT_CODE_CONFLICTS;
            }

            return ExitCode::OK;
        }

        $stalled = 0;

        do {
            $result = $migration->run();
            $this->printBatch($result);

            if ($result['scanned'] === 0) {
                return ExitCode::OK;
            }

            if ($result['encrypted'] === 0) {
                $stalled++;
            } else {
                $stalled = 0;
            }

            if ($stalled >= $retries) {
                $this->stderr("No progress after $retries consecutive batches; remaining rows may be changing concurrently.\n");

                return self::EXIT_CODE_CONFLICTS;
            }
        } while (true);
    }

    /**
     * @return string[]
     * @throws InvalidArgumentException
     */
    private function parseAttributes($attributes): array
    {
        if (!is_string($attributes)) {
            throw new InvalidArgumentException(
                'The "attributes" argument must be a comma-separated string of physical encrypted column names.'
            );
        }

        $parsed = [];

        foreach (explode(',', $attributes) as $attribute) {
            $attribute = trim($attribute);

            if ($attribute !== '') {
                $parsed[] = $attribute;
            }
        }

        if ($parsed === []) {
            throw new InvalidArgumentException(
                'The "attributes" argument must contain at least one physical encrypted column name.'
            );
        }

        return $parsed;
    }

    /**
     * @param mixed $value
     * @throws InvalidArgumentException
     */
    private function positiveInt($value, string $option, int $default): int
    {
        if ($value === null) {
            return $default;
        }

        if (is_int($value)) {
            $parsed = $value;
        } elseif (is_string($value) && preg_match('/^[0-9]+$/', $value) === 1) {
            $parsed = (int) $value;
        } else {
            $parsed = 0;
        }

        if ($parsed < 1) {
            throw new InvalidArgumentException(sprintf(
                'Option --%s must be an integer greater than or equal to 1, %s given.',
                $option,
                var_export($value, true)
            ));
        }

        return $parsed;
    }

    /**
     * @param array{scanned: int, encrypted: int, skipped: int, conflicts: int} $result
     */
    private function printBatch(array $result): void
    {
        $this->stdout(sprintf(
            "scanned=%d encrypted=%d skipped=%d conflicts=%d\n",
            $result['scanned'],
            $result['encrypted'],
            $result['skipped'],
            $result['conflicts']
        ));
    }
}

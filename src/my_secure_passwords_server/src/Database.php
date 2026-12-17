<?php

declare(strict_types=1);

namespace MspServer;

use PDO;

/** PDO connection with the few differences between MySQL and SQLite. */
final class Database
{
    private function __construct(
        public readonly PDO $pdo,
        public readonly string $driver
    ) {
    }

    /** @param array<string, mixed> $config The db section of config.php. */
    public static function connect(array $config): self
    {
        $driver = (string) ($config['driver'] ?? 'mysql');
        $options = [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES => false,
        ];
        if ($driver === 'sqlite') {
            $pdo = new PDO('sqlite:' . (string) $config['path'], null, null, $options);
            $pdo->exec('PRAGMA foreign_keys = ON');
            $pdo->exec('PRAGMA busy_timeout = 5000');
            return new self($pdo, 'sqlite');
        }
        if ($driver !== 'mysql') {
            throw new \RuntimeException('unsupported database driver');
        }
        $dsn = sprintf(
            'mysql:host=%s;port=%d;dbname=%s;charset=%s',
            (string) ($config['host'] ?? 'localhost'),
            (int) ($config['port'] ?? 3306),
            (string) $config['name'],
            (string) ($config['charset'] ?? 'utf8mb4')
        );
        $pdo = new PDO(
            $dsn,
            (string) ($config['user'] ?? ''),
            (string) ($config['password'] ?? ''),
            $options
        );
        $pdo->exec("SET time_zone = '+00:00'");
        return new self($pdo, 'mysql');
    }

    /** Suffix that locks the selected row until the transaction ends. */
    public function forUpdate(): string
    {
        return $this->driver === 'mysql' ? ' FOR UPDATE' : '';
    }

    /**
     * Run a function in a transaction and return its result.
     *
     * SQLite takes the write lock at the start, so the checks made inside
     * stay true until the commit.
     *
     * @template T
     * @param callable(): T $work
     * @return T
     */
    public function transaction(callable $work): mixed
    {
        if ($this->driver === 'sqlite') {
            $this->pdo->exec('BEGIN IMMEDIATE');
        } else {
            $this->pdo->beginTransaction();
        }
        try {
            $result = $work();
        } catch (\Throwable $error) {
            if ($this->driver === 'sqlite') {
                $this->pdo->exec('ROLLBACK');
            } else {
                $this->pdo->rollBack();
            }
            throw $error;
        }
        if ($this->driver === 'sqlite') {
            $this->pdo->exec('COMMIT');
        } else {
            $this->pdo->commit();
        }
        return $result;
    }

    /**
     * Prepare and run a statement.
     *
     * Values that are strings of raw bytes are bound as large objects.
     *
     * @param array<int, mixed> $params
     */
    public function run(string $sql, array $params = []): \PDOStatement
    {
        $statement = $this->pdo->prepare($sql);
        foreach (array_values($params) as $index => $value) {
            $type = match (true) {
                $value === null => PDO::PARAM_NULL,
                is_int($value) => PDO::PARAM_INT,
                $value instanceof Blob => PDO::PARAM_LOB,
                default => PDO::PARAM_STR,
            };
            $statement->bindValue(
                $index + 1,
                $value instanceof Blob ? $value->bytes : $value,
                $type
            );
        }
        $statement->execute();
        return $statement;
    }
}

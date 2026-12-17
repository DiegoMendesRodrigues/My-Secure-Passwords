<?php

declare(strict_types=1);

namespace MspServer;

/**
 * Reads and writes the header and the records of one vault.
 *
 * The rules that can be checked on the clear fields (the category tree and
 * the versions) are applied here, in the same transaction as the write,
 * exactly as the local file storage does.
 */
final class VaultStore
{
    private const CATEGORY = 1;
    private const CREDENTIAL = 2;
    private const ATTACHMENT = 3;
    private const REPORT = 4;
    private const MAX_ATTACHMENTS = 3;
    private const PAGE_BYTES = 4194304;

    public function __construct(
        private readonly Database $db,
        private readonly Config $config
    ) {
    }

    /** @return array{header: string, version: int} */
    public function getHeader(string $vaultId): array
    {
        $row = $this->db->run(
            'SELECT header, header_version FROM vaults WHERE id = ?',
            [$vaultId]
        )->fetch();
        if ($row === false || (int) $row['header_version'] === 0) {
            throw ApiError::notFound();
        }
        return [
            'header' => base64_encode(self::bytes($row['header'])),
            'version' => (int) $row['header_version'],
        ];
    }

    public function putHeader(
        string $vaultId,
        string $header,
        int $expected
    ): int {
        return $this->db->transaction(
            function () use ($vaultId, $header, $expected): int {
                $current = $this->lockVault($vaultId);
                if ($current !== $expected) {
                    throw ApiError::conflict($current);
                }
                $this->db->run(
                    'UPDATE vaults SET header = ?, header_version = ?'
                    . ' WHERE id = ?',
                    [new Blob($header), $expected + 1, $vaultId]
                );
                return $expected + 1;
            }
        );
    }

    /**
     * @return array{items: list<array<string, mixed>>, next_cursor: ?string}
     */
    public function listRecords(
        string $vaultId,
        ?string $cursor,
        int $limit,
        ?array $types = null,
        ?string $parentId = null
    ): array {
        $sql = 'SELECT id, type, parent_id, depth, version, updated_at,'
            . ' blob_data FROM records WHERE vault_id = ? AND id > ?';
        $params = [$vaultId, $cursor ?? ''];
        if ($types !== null) {
            $marks = implode(',', array_fill(0, count($types), '?'));
            $sql .= ' AND type IN (' . $marks . ')';
            array_push($params, ...$types);
        }
        if ($parentId !== null) {
            $sql .= ' AND parent_id = ?';
            $params[] = $parentId;
        }
        $params[] = $limit + 1;
        $statement = $this->db->run($sql . ' ORDER BY id LIMIT ?', $params);
        $items = [];
        $bytes = 0;
        $more = false;
        while (($row = $statement->fetch()) !== false) {
            $size = strlen(self::bytes($row['blob_data']));
            if (count($items) >= $limit
                || ($items !== [] && $bytes + $size > self::PAGE_BYTES)
            ) {
                $more = true;
                break;
            }
            $bytes += $size;
            $items[] = self::present($row);
        }
        $last = $items === [] ? null : $items[count($items) - 1]['id'];
        return ['items' => $items, 'next_cursor' => $more ? $last : null];
    }

    /** @return array<string, mixed> */
    public function getRecord(string $vaultId, string $id): array
    {
        $row = $this->find($vaultId, $id);
        if ($row === null) {
            throw ApiError::notFound();
        }
        return self::present($row);
    }

    /**
     * @param array{id: string, type: int, parent_id: ?string, depth: int,
     *     blob: string} $record
     * @return array<string, mixed> The record as stored.
     */
    public function putRecord(
        string $vaultId,
        array $record,
        int $expected
    ): array {
        return $this->db->transaction(
            function () use ($vaultId, $record, $expected): array {
                $this->lockVault($vaultId);
                $row = $this->find($vaultId, $record['id']);
                $current = $row === null ? 0 : (int) $row['version'];
                if ($current !== $expected) {
                    throw ApiError::conflict($current);
                }
                if ($row !== null && (int) $row['type'] !== $record['type']) {
                    throw ApiError::hierarchy('a record cannot change type');
                }
                $this->checkPlace($vaultId, $record);
                $stamp = (new \DateTimeImmutable('now', new \DateTimeZone('UTC')))
                    ->format('Y-m-d\TH:i:s.u\Z');
                if ($row === null) {
                    $this->db->run(
                        'INSERT INTO records (vault_id, id, type, parent_id,'
                        . ' depth, version, updated_at, blob_data)'
                        . ' VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
                        [
                            $vaultId, $record['id'], $record['type'],
                            $record['parent_id'], $record['depth'], 1, $stamp,
                            new Blob($record['blob']),
                        ]
                    );
                } else {
                    $this->db->run(
                        'UPDATE records SET parent_id = ?, depth = ?,'
                        . ' version = ?, updated_at = ?, blob_data = ?'
                        . ' WHERE vault_id = ? AND id = ?',
                        [
                            $record['parent_id'], $record['depth'],
                            $expected + 1, $stamp, new Blob($record['blob']),
                            $vaultId, $record['id'],
                        ]
                    );
                }
                $stored = $this->find($vaultId, $record['id']);
                return self::present($stored);
            }
        );
    }

    public function deleteRecord(
        string $vaultId,
        string $id,
        int $expected
    ): void {
        $this->db->transaction(
            function () use ($vaultId, $id, $expected): void {
                $this->lockVault($vaultId);
                $row = $this->find($vaultId, $id);
                if ($row === null) {
                    throw ApiError::notFound();
                }
                if ((int) $row['version'] !== $expected) {
                    throw ApiError::conflict((int) $row['version']);
                }
                if ($this->hasChild($vaultId, $id)) {
                    throw ApiError::categoryNotEmpty();
                }
                $this->db->run(
                    'DELETE FROM records WHERE vault_id = ? AND id = ?',
                    [$vaultId, $id]
                );
            }
        );
    }

    /** Lock the vault row and return the version of its header. */
    private function lockVault(string $vaultId): int
    {
        $row = $this->db->run(
            'SELECT header_version FROM vaults WHERE id = ?'
            . $this->db->forUpdate(),
            [$vaultId]
        )->fetch();
        if ($row === false) {
            throw ApiError::unauthorized();
        }
        return (int) $row['header_version'];
    }

    /** @return array<string, mixed>|null */
    private function find(string $vaultId, string $id): ?array
    {
        $row = $this->db->run(
            'SELECT id, type, parent_id, depth, version, updated_at,'
            . ' blob_data FROM records WHERE vault_id = ? AND id = ?',
            [$vaultId, $id]
        )->fetch();
        return $row === false ? null : $row;
    }

    private function hasChild(
        string $vaultId,
        string $id,
        ?int $type = null
    ): bool {
        $sql = 'SELECT 1 FROM records WHERE vault_id = ? AND parent_id = ?';
        $params = [$vaultId, $id];
        if ($type !== null) {
            $sql .= ' AND type = ?';
            $params[] = $type;
        }
        return $this->db->run($sql . ' LIMIT 1', $params)->fetch() !== false;
    }

    /**
     * Check the clear fields against the category tree.
     *
     * @param array{id: string, type: int, parent_id: ?string, depth: int,
     *     blob: string} $record
     */
    private function checkPlace(string $vaultId, array $record): void
    {
        $isCategory = $record['type'] === self::CATEGORY;
        if ($record['type'] === self::REPORT) {
            if ($record['depth'] !== 0 || $record['parent_id'] !== null) {
                throw ApiError::hierarchy('a report has no parent');
            }
            return;
        }
        if ($record['type'] === self::ATTACHMENT) {
            $this->checkAttachment($vaultId, $record);
            return;
        }
        $expectedDepth = ($isCategory && $record['parent_id'] !== null) ? 1 : 0;
        if ($record['depth'] !== $expectedDepth) {
            throw ApiError::hierarchy('wrong depth');
        }
        if ($record['parent_id'] === null) {
            if (!$isCategory) {
                throw ApiError::hierarchy('a credential needs a category');
            }
            return;
        }
        if ($record['parent_id'] === $record['id']) {
            throw ApiError::hierarchy('a category cannot contain itself');
        }
        $parent = $this->find($vaultId, $record['parent_id']);
        if ($parent === null || (int) $parent['type'] !== self::CATEGORY) {
            throw ApiError::hierarchy('the parent category does not exist');
        }
        if ($isCategory) {
            if ($parent['parent_id'] !== null
                || $this->hasChild($vaultId, $record['id'], self::CATEGORY)
            ) {
                throw ApiError::hierarchy('categories have at most two levels');
            }
        }
    }

    /**
     * @param array{id: string, type: int, parent_id: ?string, depth: int,
     *     blob: string} $record
     */
    private function checkAttachment(string $vaultId, array $record): void
    {
        if ($record['depth'] !== 0) {
            throw ApiError::hierarchy('wrong depth');
        }
        $parent = $record['parent_id'] === null
            ? null
            : $this->find($vaultId, $record['parent_id']);
        if ($parent === null || (int) $parent['type'] !== self::CREDENTIAL) {
            throw ApiError::hierarchy('the credential does not exist');
        }
        if ($this->find($vaultId, $record['id']) === null) {
            $count = (int) $this->db->run(
                'SELECT COUNT(*) FROM records WHERE vault_id = ?'
                . ' AND parent_id = ?',
                [$vaultId, $record['parent_id']]
            )->fetchColumn();
            if ($count >= self::MAX_ATTACHMENTS) {
                throw ApiError::hierarchy('too many attachments');
            }
        }
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private static function present(array $row): array
    {
        return [
            'id' => $row['id'],
            'type' => (int) $row['type'],
            'parent_id' => $row['parent_id'],
            'depth' => (int) $row['depth'],
            'version' => (int) $row['version'],
            'updated_at' => $row['updated_at'],
            'blob' => base64_encode(self::bytes($row['blob_data'])),
        ];
    }

    /** PDO may return a large object as a stream. */
    private static function bytes(mixed $value): string
    {
        if (is_resource($value)) {
            return (string) stream_get_contents($value);
        }
        return (string) $value;
    }
}

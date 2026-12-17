<?php

declare(strict_types=1);

namespace MspServer;

/**
 * The HTTP API: one POST per action, JSON in and out.
 *
 * Every vault is reached with a random token that only its owner knows;
 * the service keeps just the SHA-256 of it. Nothing here ever sees the
 * master password or a key, and records are opaque blobs.
 */
final class Api
{
    private const UUID = '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/';
    private const HEX64 = '/^[0-9a-f]{64}$/';
    private const TOKEN = '/^[A-Za-z0-9_-]{32,128}$/';
    private const HEADER_MAGIC = 'MSPV';
    private const HEADER_SIZE = 108;
    private const MAX_PAGE = 500;

    private VaultStore $store;
    private RateLimiter $limiter;

    public function __construct(
        private readonly Config $config,
        private readonly Database $db
    ) {
        $this->store = new VaultStore($db, $config);
        $this->limiter = new RateLimiter($db);
    }

    /**
     * Answer one request.
     *
     * @return array{0: int, 1: array<string, mixed>, 2: array<string, string>}
     *     Status, JSON body and extra headers.
     */
    public function handle(
        string $method,
        string $path,
        string $token,
        string $ip,
        bool $https,
        string $body
    ): array {
        try {
            return [200, $this->dispatch($method, $path, $token, $ip, $https, $body), []];
        } catch (ApiError $error) {
            return [
                $error->status,
                ['error' => $error->errorCode] + $error->extra,
                $error->headers,
            ];
        }
    }

    /** @return array<string, mixed> */
    private function dispatch(
        string $method,
        string $path,
        string $token,
        string $ip,
        bool $https,
        string $body
    ): array {
        if ($this->config->requireHttps() && !$https) {
            throw new ApiError(403, 'https_required');
        }
        $position = strpos($path, '/api/v1/');
        $action = $position === false ? '' : substr($path, $position + 8);
        if (!in_array($action, self::actions(), true)) {
            throw ApiError::notFound();
        }
        if ($method !== 'POST') {
            throw new ApiError(
                405,
                'method_not_allowed',
                [],
                ['Allow' => 'POST']
            );
        }
        $this->throttle($ip);
        $input = $this->decode($body);

        if ($action === 'vault.create') {
            return $this->createVault($input, $ip);
        }
        $vaultId = $this->authenticate($token, $ip);
        return match ($action) {
            'vault.header.get' => $this->store->getHeader($vaultId),
            'vault.header.put' => $this->putHeader($vaultId, $input),
            'records.list' => $this->listRecords($vaultId, $input),
            'records.get' => ['record' => $this->store->getRecord(
                $vaultId,
                $this->uuid($input, 'id')
            )],
            'records.put' => $this->putRecord($vaultId, $input),
            'records.delete' => $this->deleteRecord($vaultId, $input),
            'token.rotate' => $this->rotateToken($vaultId, $input),
            'vault.revoke' => $this->revoke($vaultId),
        };
    }

    /** @return list<string> */
    private static function actions(): array
    {
        return [
            'vault.create', 'vault.header.get', 'vault.header.put',
            'records.list', 'records.get', 'records.put', 'records.delete',
            'token.rotate', 'vault.revoke',
        ];
    }

    private function throttle(string $ip): void
    {
        [$limit, $window] = $this->config->limit('ip_requests');
        $wait = $this->limiter->retryAfter('ip:' . $ip, $limit, $window);
        if ($wait > 0) {
            throw ApiError::rateLimited($wait);
        }
        $this->limiter->record('ip:' . $ip, $window);
        [$limit, $window] = $this->config->limit('auth_failures');
        $wait = $this->limiter->retryAfter('fail:' . $ip, $limit, $window);
        if ($wait > 0) {
            throw ApiError::rateLimited($wait);
        }
    }

    private function failed(string $ip): never
    {
        [, $window] = $this->config->limit('auth_failures');
        $this->limiter->record('fail:' . $ip, $window);
        throw ApiError::unauthorized();
    }

    /** Return the id of the vault that owns the token. */
    private function authenticate(string $token, string $ip): string
    {
        if (preg_match(self::TOKEN, $token) !== 1) {
            $this->failed($ip);
        }
        $hash = hash('sha256', $token);
        $row = $this->db->run(
            'SELECT id FROM vaults WHERE token_hash = ?'
            . ' AND revoked_at IS NULL',
            [$hash]
        )->fetch();
        if ($row === false) {
            $this->failed($ip);
        }
        [$limit, $window] = $this->config->limit('token_requests');
        $wait = $this->limiter->retryAfter('token:' . $hash, $limit, $window);
        if ($wait > 0) {
            throw ApiError::rateLimited($wait);
        }
        $this->limiter->record('token:' . $hash, $window);
        return (string) $row['id'];
    }

    /** @return array<string, mixed> */
    private function decode(string $body): array
    {
        if (trim($body) === '') {
            return [];
        }
        try {
            $input = json_decode($body, true, 8, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw ApiError::badRequest('the body is not valid JSON');
        }
        if (!is_array($input) || array_is_list($input) && $input !== []) {
            throw ApiError::badRequest('the body must be a JSON object');
        }
        return $input;
    }

    /**
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    private function createVault(array $input, string $ip): array
    {
        $code = $input['invite'] ?? null;
        $tokenHash = $input['token_hash'] ?? null;
        if (!is_string($code) || strlen($code) < 16 || strlen($code) > 128
            || !is_string($tokenHash)
            || preg_match(self::HEX64, $tokenHash) !== 1
        ) {
            throw ApiError::badRequest('invite or token_hash is not valid');
        }
        $vaultId = bin2hex(random_bytes(16));
        $now = gmdate('Y-m-d H:i:s');
        $accepted = $this->db->transaction(
            function () use ($code, $tokenHash, $vaultId, $now): bool|string {
                $invite = $this->db->run(
                    'SELECT code_hash FROM invites WHERE code_hash = ?'
                    . ' AND used_at IS NULL AND expires_at > ?'
                    . $this->db->forUpdate(),
                    [hash('sha256', $code), $now]
                )->fetch();
                if ($invite === false) {
                    return false;
                }
                $taken = $this->db->run(
                    'SELECT 1 FROM vaults WHERE token_hash = ?',
                    [$tokenHash]
                )->fetch();
                if ($taken !== false) {
                    return 'taken';
                }
                $this->db->run(
                    'UPDATE invites SET used_at = ? WHERE code_hash = ?',
                    [$now, hash('sha256', $code)]
                );
                $this->db->run(
                    'INSERT INTO vaults (id, token_hash, header_version,'
                    . ' created_at) VALUES (?, ?, 0, ?)',
                    [$vaultId, $tokenHash, $now]
                );
                return true;
            }
        );
        if ($accepted === false) {
            [, $window] = $this->config->limit('auth_failures');
            $this->limiter->record('fail:' . $ip, $window);
            throw new ApiError(401, 'invalid_invite');
        }
        if ($accepted === 'taken') {
            throw new ApiError(409, 'token_in_use');
        }
        return ['vault_id' => $vaultId];
    }

    /**
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    private function putHeader(string $vaultId, array $input): array
    {
        $header = $this->base64($input, 'header');
        if (strlen($header) !== self::HEADER_SIZE
            || substr($header, 0, 4) !== self::HEADER_MAGIC
        ) {
            throw ApiError::badRequest('the header is not a vault header');
        }
        $version = $this->store->putHeader(
            $vaultId,
            $header,
            $this->version($input)
        );
        return ['version' => $version];
    }

    /**
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    private function listRecords(string $vaultId, array $input): array
    {
        $cursor = $input['cursor'] ?? null;
        if ($cursor !== null
            && (!is_string($cursor) || preg_match(self::UUID, $cursor) !== 1)
        ) {
            throw ApiError::badRequest('cursor is not valid');
        }
        $limit = $input['limit'] ?? 200;
        if (!is_int($limit) || $limit < 1 || $limit > self::MAX_PAGE) {
            throw ApiError::badRequest('limit must be between 1 and 500');
        }
        $types = $input['types'] ?? null;
        if ($types !== null) {
            if (!is_array($types) || $types === [] || count($types) > 4) {
                throw ApiError::badRequest('types is not valid');
            }
            foreach ($types as $type) {
                if (!in_array($type, [1, 2, 3, 4], true)) {
                    throw ApiError::badRequest('types is not valid');
                }
            }
            $types = array_values(array_unique($types));
        }
        $parent = $input['parent_id'] ?? null;
        if ($parent !== null
            && (!is_string($parent) || preg_match(self::UUID, $parent) !== 1)
        ) {
            throw ApiError::badRequest('parent_id is not valid');
        }
        return $this->store->listRecords(
            $vaultId,
            $cursor,
            $limit,
            $types,
            $parent
        );
    }

    /**
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    private function putRecord(string $vaultId, array $input): array
    {
        $raw = $input['record'] ?? null;
        if (!is_array($raw)) {
            throw ApiError::badRequest('record is missing');
        }
        $type = $raw['type'] ?? null;
        $depth = $raw['depth'] ?? null;
        $parent = $raw['parent_id'] ?? null;
        if (!in_array($type, [1, 2, 3, 4], true)
            || ($depth !== 0 && $depth !== 1)
            || ($parent !== null
                && (!is_string($parent)
                    || preg_match(self::UUID, $parent) !== 1))
        ) {
            throw ApiError::badRequest('record fields are not valid');
        }
        $blob = $this->base64($raw, 'blob');
        if ($blob === '') {
            throw ApiError::badRequest('blob is empty');
        }
        $maxBlob = $type === 3 || $type === 4
            ? $this->config->maxAttachmentBytes()
            : $this->config->maxBlobBytes();
        if (strlen($blob) > $maxBlob) {
            throw ApiError::tooLarge();
        }
        $record = [
            'id' => $this->uuid($raw, 'id'),
            'type' => $type,
            'parent_id' => $parent,
            'depth' => $depth,
            'blob' => $blob,
        ];
        return [
            'record' => $this->store->putRecord(
                $vaultId,
                $record,
                $this->version($input)
            ),
        ];
    }

    /**
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    private function deleteRecord(string $vaultId, array $input): array
    {
        $this->store->deleteRecord(
            $vaultId,
            $this->uuid($input, 'id'),
            $this->version($input)
        );
        return ['ok' => true];
    }

    /**
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    private function rotateToken(string $vaultId, array $input): array
    {
        $hash = $input['token_hash'] ?? null;
        if (!is_string($hash) || preg_match(self::HEX64, $hash) !== 1) {
            throw ApiError::badRequest('token_hash is not valid');
        }
        $taken = $this->db->run(
            'SELECT 1 FROM vaults WHERE token_hash = ? AND id <> ?',
            [$hash, $vaultId]
        )->fetch();
        if ($taken !== false) {
            throw new ApiError(409, 'token_in_use');
        }
        $this->db->run(
            'UPDATE vaults SET token_hash = ? WHERE id = ?',
            [$hash, $vaultId]
        );
        return ['ok' => true];
    }

    /** @return array<string, mixed> */
    private function revoke(string $vaultId): array
    {
        $this->db->run(
            'UPDATE vaults SET revoked_at = ? WHERE id = ?',
            [gmdate('Y-m-d H:i:s'), $vaultId]
        );
        return ['ok' => true];
    }

    /** @param array<string, mixed> $input */
    private function uuid(array $input, string $name): string
    {
        $value = $input[$name] ?? null;
        if (!is_string($value) || preg_match(self::UUID, $value) !== 1) {
            throw ApiError::badRequest($name . ' is not a valid id');
        }
        return $value;
    }

    /** @param array<string, mixed> $input */
    private function version(array $input): int
    {
        $value = $input['expected_version'] ?? null;
        if (!is_int($value) || $value < 0 || $value > 4294967294) {
            throw ApiError::badRequest('expected_version is not valid');
        }
        return $value;
    }

    /** @param array<string, mixed> $input */
    private function base64(array $input, string $name): string
    {
        $value = $input[$name] ?? null;
        $bytes = is_string($value) ? base64_decode($value, true) : false;
        if ($bytes === false) {
            throw ApiError::badRequest($name . ' is not valid base64');
        }
        return $bytes;
    }
}

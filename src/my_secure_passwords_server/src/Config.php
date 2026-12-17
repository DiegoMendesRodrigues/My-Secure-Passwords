<?php

declare(strict_types=1);

namespace MspServer;

/** Settings of the service, read from config.php. */
final class Config
{
    /** @param array<string, mixed> $values */
    private function __construct(private readonly array $values)
    {
    }

    /** @param array<string, mixed> $values */
    public static function fromArray(array $values): self
    {
        return new self($values);
    }

    public static function load(string $root): self
    {
        $path = getenv('MSP_CONFIG');
        if ($path === false || $path === '') {
            $path = $root . '/config.php';
        }
        if (!is_file($path)) {
            throw new \RuntimeException('config.php was not found');
        }
        $values = require $path;
        if (!is_array($values)) {
            throw new \RuntimeException('config.php must return an array');
        }
        return new self($values);
    }

    /** @return array<string, mixed> */
    public function database(): array
    {
        $db = $this->values['db'] ?? null;
        if (!is_array($db)) {
            throw new \RuntimeException('config.php has no db section');
        }
        return $db;
    }

    public function requireHttps(): bool
    {
        return (bool) ($this->values['require_https'] ?? true);
    }

    public function trustForwardedProto(): bool
    {
        return (bool) ($this->values['trust_forwarded_proto'] ?? false);
    }

    public function clientIpHeader(): ?string
    {
        $name = $this->values['client_ip_header'] ?? null;
        return is_string($name) && $name !== '' ? $name : null;
    }

    /**
     * The request size limit; never below what a record that may carry an
     * attachment needs once it is base64 text in JSON.
     */
    public function maxBodyBytes(): int
    {
        $configured = (int) ($this->values['max_body_bytes'] ?? 196608);
        $needed = intdiv($this->maxAttachmentBytes() * 4, 3) + 65536;
        return max($configured, $needed);
    }

    public function maxAttachmentBytes(): int
    {
        return (int) ($this->values['max_attachment_bytes'] ?? 4292608);
    }

    public function maxBlobBytes(): int
    {
        return (int) ($this->values['max_blob_bytes'] ?? 65536);
    }

    /** @return array{0: int, 1: int} Attempts and window in seconds. */
    public function limit(string $name): array
    {
        $defaults = [
            'auth_failures' => [20, 900],
            'ip_requests' => [600, 60],
            'token_requests' => [300, 60],
        ];
        $limit = $this->values['limits'][$name] ?? $defaults[$name];
        return [(int) $limit[0], (int) $limit[1]];
    }
}

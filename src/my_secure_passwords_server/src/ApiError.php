<?php

declare(strict_types=1);

namespace MspServer;

/** An error that is reported to the client as a JSON response. */
final class ApiError extends \RuntimeException
{
    /**
     * @param array<string, mixed> $extra Fields added to the JSON body.
     * @param array<string, string> $headers Extra response headers.
     */
    public function __construct(
        public readonly int $status,
        public readonly string $errorCode,
        public readonly array $extra = [],
        public readonly array $headers = []
    ) {
        parent::__construct($errorCode);
    }

    public static function badRequest(string $message): self
    {
        return new self(400, 'bad_request', ['message' => $message]);
    }

    public static function hierarchy(string $message): self
    {
        return new self(400, 'hierarchy', ['message' => $message]);
    }

    public static function unauthorized(): self
    {
        return new self(401, 'unauthorized');
    }

    public static function notFound(): self
    {
        return new self(404, 'not_found');
    }

    public static function conflict(int $currentVersion): self
    {
        return new self(
            409,
            'conflict',
            ['current_version' => $currentVersion]
        );
    }

    public static function categoryNotEmpty(): self
    {
        return new self(409, 'category_not_empty');
    }

    public static function tooLarge(): self
    {
        return new self(413, 'payload_too_large');
    }

    public static function rateLimited(int $retryAfter): self
    {
        return new self(
            429,
            'rate_limited',
            ['retry_after' => $retryAfter],
            ['Retry-After' => (string) $retryAfter]
        );
    }
}

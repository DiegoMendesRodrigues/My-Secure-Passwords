<?php

declare(strict_types=1);

namespace MspServer;

/** Fixed-window counters kept in the database, so they survive requests. */
final class RateLimiter
{
    public function __construct(private readonly Database $db)
    {
    }

    /** Seconds to wait when the bucket is full, else 0. Counts nothing. */
    public function retryAfter(string $bucket, int $limit, int $window): int
    {
        $row = $this->db->run(
            'SELECT window_start, hits FROM rate_limits WHERE bucket = ?',
            [self::key($bucket)]
        )->fetch();
        if ($row === false) {
            return 0;
        }
        $left = (int) $row['window_start'] + $window - time();
        if ($left <= 0 || (int) $row['hits'] < $limit) {
            return 0;
        }
        return $left;
    }

    /** Count one event in the bucket, starting a new window if needed. */
    public function record(string $bucket, int $window): void
    {
        $key = self::key($bucket);
        $now = time();
        $this->db->transaction(function () use ($key, $now, $window): void {
            $row = $this->db->run(
                'SELECT window_start FROM rate_limits WHERE bucket = ?'
                . $this->db->forUpdate(),
                [$key]
            )->fetch();
            if ($row === false) {
                $this->db->run(
                    'INSERT INTO rate_limits (bucket, window_start, hits)'
                    . ' VALUES (?, ?, 1)',
                    [$key, $now]
                );
            } elseif ((int) $row['window_start'] + $window <= $now) {
                $this->db->run(
                    'UPDATE rate_limits SET window_start = ?, hits = 1'
                    . ' WHERE bucket = ?',
                    [$now, $key]
                );
            } else {
                $this->db->run(
                    'UPDATE rate_limits SET hits = hits + 1 WHERE bucket = ?',
                    [$key]
                );
            }
        });
        if (random_int(1, 100) === 1) {
            $this->db->run(
                'DELETE FROM rate_limits WHERE window_start < ?',
                [$now - 86400]
            );
        }
    }

    private static function key(string $bucket): string
    {
        return hash('sha256', $bucket);
    }
}

<?php

declare(strict_types=1);

namespace MspServer;

/** The administrator: one password, and the invite codes it issues. */
final class Admin
{
    public const PASSWORD_LENGTH = 32;
    public const INVITE_HOURS = 48;

    public function __construct(private readonly Database $db)
    {
    }

    /** Tell whether a password has the required length and characters. */
    public static function acceptable(string $password): bool
    {
        return preg_match_all('/./us', $password) === self::PASSWORD_LENGTH
            && preg_match('/\p{Lu}/u', $password) === 1
            && preg_match('/\p{Ll}/u', $password) === 1
            && preg_match('/\d/', $password) === 1
            && preg_match('/[^\p{L}\d]/u', $password) === 1;
    }

    /**
     * Store the password (as a hash), replacing the previous one.
     *
     * @throws \InvalidArgumentException The password is not acceptable.
     */
    public function setPassword(string $password): void
    {
        if (!self::acceptable($password)) {
            throw new \InvalidArgumentException(
                'The password needs exactly ' . self::PASSWORD_LENGTH
                . ' characters with upper case, lower case, digits and'
                . ' special characters.'
            );
        }
        $algorithm = defined('PASSWORD_ARGON2ID')
            ? PASSWORD_ARGON2ID
            : PASSWORD_DEFAULT;
        $hash = password_hash($password, $algorithm);
        $now = gmdate('Y-m-d H:i:s');
        $this->db->transaction(function () use ($hash, $now): void {
            $this->db->run('DELETE FROM admin WHERE id = 1');
            $this->db->run(
                'INSERT INTO admin (id, password_hash, updated_at)'
                . ' VALUES (1, ?, ?)',
                [$hash, $now]
            );
        });
    }

    /** Check a password; false too when none has been set. */
    public function verify(string $password): bool
    {
        $row = $this->db->run(
            'SELECT password_hash FROM admin WHERE id = 1'
        )->fetch();
        $hash = $row === false ? self::dummyHash() : (string) $row['password_hash'];
        $valid = password_verify($password, $hash);
        return $valid && $row !== false;
    }

    /**
     * Create a single-use invite code, valid for 48 hours.
     *
     * @return array{code: string, expires_at: string} The code is shown
     *     once; only its SHA-256 is stored.
     */
    public function createInvite(): array
    {
        $code = bin2hex(random_bytes(16));
        $now = time();
        $expires = gmdate('Y-m-d H:i:s', $now + self::INVITE_HOURS * 3600);
        $this->db->run(
            'INSERT INTO invites (code_hash, created_at, expires_at)'
            . ' VALUES (?, ?, ?)',
            [hash('sha256', $code), gmdate('Y-m-d H:i:s', $now), $expires]
        );
        return ['code' => $code, 'expires_at' => $expires];
    }

    /** A hash to verify against when no password exists (same cost). */
    private static function dummyHash(): string
    {
        return password_hash(
            'no administrator password',
            defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_DEFAULT
        );
    }
}

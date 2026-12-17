<?php

declare(strict_types=1);

/**
 * Configuration of the My Secure Passwords sync service.
 *
 * Copy this file to config.php OUTSIDE the public web folder (for example
 * one level above public_html) and fill in the values. Never commit it.
 * The path can also be given with the MSP_CONFIG environment variable.
 */

return [
    'db' => [
        'driver' => 'mysql',
        'host' => 'localhost',
        'port' => 3306,
        'name' => 'database_name',
        'user' => 'database_user',
        'password' => 'database_password',
        'charset' => 'utf8mb4',
    ],

    // Refuse requests that did not arrive over HTTPS.
    'require_https' => true,

    // Set only when a trusted reverse proxy terminates TLS.
    'trust_forwarded_proto' => false,
    // Server variable with the client address set by that proxy, for
    // example 'HTTP_X_FORWARDED_FOR'; the last address of the list is used.
    'client_ip_header' => null,

    // Largest request body and largest stored record, in bytes.
    'max_body_bytes' => 196608,
    'max_blob_bytes' => 65536,
    // Larger limit for the one kind of record that holds a file.
    'max_attachment_bytes' => 4292608,

    // Rate limits: [attempts, window in seconds].
    'limits' => [
        // Rejected tokens and invite codes, per client address.
        'auth_failures' => [20, 900],
        // Requests per client address.
        'ip_requests' => [600, 60],
        // Requests per vault.
        'token_requests' => [300, 60],
    ],
];

<?php

declare(strict_types=1);

/**
 * Front controller of the My Secure Passwords sync service.
 *
 * This is the Phase 0 stub: every request receives a JSON 404 response.
 * The API routes are added in Phase 8.
 */

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');

http_response_code(404);
echo json_encode(
    ['error' => 'not_found'],
    JSON_THROW_ON_ERROR
);

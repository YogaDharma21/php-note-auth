<?php
declare(strict_types=1);

function ensure_session_started(): void
{
    if (session_status() === PHP_SESSION_NONE && !headers_sent()) {
        session_start();
    }
}

function csrf_token(?array &$session = null): string
{
    if ($session === null) {
        ensure_session_started();
        if (!isset($_SESSION) || !is_array($_SESSION)) {
            $_SESSION = [];
        }
        if (empty($_SESSION['_csrf_token']) || !is_string($_SESSION['_csrf_token'])) {
            $_SESSION['_csrf_token'] = bin2hex(random_bytes(32));
        }
        return $_SESSION['_csrf_token'];
    }
    if (empty($session['_csrf_token']) || !is_string($session['_csrf_token'])) {
        $session['_csrf_token'] = bin2hex(random_bytes(32));
    }
    return $session['_csrf_token'];
}

function csrf_verify(?string $token, ?array &$session = null): bool
{
    if (!is_string($token) || $token === '') {
        return false;
    }
    $expected = csrf_token($session);
    return hash_equals($expected, $token);
}

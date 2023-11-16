<?php
declare(strict_types=1);

require_once __DIR__ . '/auth.php';
require_once __DIR__ . '/csrf.php';

ensure_session_started();
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    if (!headers_sent()) {
        header('Location: index.php');
    }
    exit;
}
if (!csrf_verify((string) ($_POST['csrf_token'] ?? ''))) {
    http_response_code(403);
    set_auth_flash('error', 'Invalid security token for sign out.');
    if (!headers_sent()) {
        header('Location: index.php');
    }
    exit;
}
logout_session();
set_auth_flash('success', 'You have been signed out.');
if (!headers_sent()) {
    header('Location: login.php');
}
exit;

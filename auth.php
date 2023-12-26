<?php
declare(strict_types=1);

require_once __DIR__ . '/csrf.php';

function e(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
}

function text_len(string $value): int
{
    if (function_exists('mb_strlen')) {
        return mb_strlen($value, 'UTF-8');
    }
    return strlen($value);
}

function validate_registration(string $username, string $email, string $password, string $confirmPassword): array
{
    $cleanUser = trim($username);
    $cleanEmail = strtolower(trim($email));
    $errors = [];

    $userLen = text_len($cleanUser);
    if ($userLen < 3 || $userLen > 30) {
        $errors['username'] = 'Username must be between 3 and 30 characters.';
    }
    elseif (preg_match('/^[a-zA-Z0-9_]+$/', $cleanUser) !== 1) {
        $errors['username'] = 'Username may only contain letters, numbers, and underscores.';
    }

    if ($cleanEmail === '' || filter_var($cleanEmail, FILTER_VALIDATE_EMAIL) === false) {
        $errors['email'] = 'Please enter a valid email address.';
    }

    $passLen = strlen($password);
    if ($passLen < 8 || $passLen > 128) {
        $errors['password'] = 'Password must be between 8 and 128 characters.';
    }

    if ($password !== $confirmPassword) {
        $errors['confirm_password'] = 'Passwords do not match.';
    }

    return [
        'valid' => $errors === [],
        'errors' => $errors,
        'data' => [
            'username' => $cleanUser,
            'email' => $cleanEmail,
        ],
    ];
}

function find_user_by_login(PDO $pdo, string $identifier): ?array
{
    $trimmed = trim($identifier);
    if ($trimmed === '') {
        return null;
    }
    $emailCandidate = strtolower($trimmed);
    $stmt = $pdo->prepare('SELECT id, username, email, password_hash, created_at FROM users WHERE username = :username OR email = :email LIMIT 1');
    $stmt->execute([':username' => $trimmed, ':email' => $emailCandidate]);
    $row = $stmt->fetch();
    return is_array($row) ? $row : null;
}

function find_user_by_id(PDO $pdo, int $userId): ?array
{
    if ($userId <= 0) {
        return null;
    }
    $stmt = $pdo->prepare('SELECT id, username, email, created_at FROM users WHERE id = :id LIMIT 1');
    $stmt->bindValue(':id', $userId, PDO::PARAM_INT);
    $stmt->execute();
    $row = $stmt->fetch();
    return is_array($row) ? $row : null;
}

function register_user(PDO $pdo, string $username, string $email, string $password, string $confirmPassword, ?string $now = null): array
{
    $check = validate_registration($username, $email, $password, $confirmPassword);
    if (!$check['valid']) {
        return ['ok' => false, 'user_id' => null, 'errors' => $check['errors']];
    }
    $cleanUser = $check['data']['username'];
    $cleanEmail = $check['data']['email'];

    $dupUser = $pdo->prepare('SELECT id FROM users WHERE LOWER(username) = LOWER(:username) LIMIT 1');
    $dupUser->execute([':username' => $cleanUser]);
    if ($dupUser->fetch() !== false) {
        return ['ok' => false, 'user_id' => null, 'errors' => ['username' => 'Username is already taken.']];
    }

    $dupEmail = $pdo->prepare('SELECT id FROM users WHERE email = :email LIMIT 1');
    $dupEmail->execute([':email' => $cleanEmail]);
    if ($dupEmail->fetch() !== false) {
        return ['ok' => false, 'user_id' => null, 'errors' => ['email' => 'Email is already registered.']];
    }

    $hash = password_hash($password, PASSWORD_DEFAULT);
    $ts = $now ?? gmdate('Y-m-d\TH:i:s\Z');
    $stmt = $pdo->prepare(
        'INSERT INTO users (username, email, password_hash, created_at) VALUES (:username, :email, :password_hash, :created_at)'
    );
    $stmt->execute([
        ':username' => $cleanUser,
        ':email' => $cleanEmail,
        ':password_hash' => $hash,
        ':created_at' => $ts,
    ]);
    return ['ok' => true, 'user_id' => (int) $pdo->lastInsertId(), 'errors' => []];
}

function authenticate_user(PDO $pdo, string $identifier, string $password): ?array
{
    $row = find_user_by_login($pdo, $identifier);
    if ($row === null) {
        return null;
    }
    $hash = (string) ($row['password_hash'] ?? '');
    if (!password_verify($password, $hash)) {
        return null;
    }
    if (password_needs_rehash($hash, PASSWORD_DEFAULT)) {
        $newHash = password_hash($password, PASSWORD_DEFAULT);
        $rehashStmt = $pdo->prepare('UPDATE users SET password_hash = :hash WHERE id = :id');
        $rehashStmt->execute([':hash' => $newHash, ':id' => (int) $row['id']]);
    }
    unset($row['password_hash']);
    $row['id'] = (int) $row['id'];
    return $row;
}

function login_session(array $user, ?array &$session = null): void
{
    if ($session === null) {
        ensure_session_started();
        if (!isset($_SESSION) || !is_array($_SESSION)) {
            $_SESSION = [];
        }
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_regenerate_id(true);
        }
        $_SESSION['user_id'] = (int) $user['id'];
        $_SESSION['username'] = (string) $user['username'];
        return;
    }
    $session['user_id'] = (int) $user['id'];
    $session['username'] = (string) $user['username'];
}

function logout_session(?array &$session = null): void
{
    if ($session === null) {
        ensure_session_started();
        $_SESSION = [];
        if (PHP_SAPI !== 'cli' && session_status() === PHP_SESSION_ACTIVE) {
            if (ini_get('session.use_cookies')) {
                $params = session_get_cookie_params();
                setcookie(session_name(), '', time() - 42000, $params['path'], $params['domain'], (bool) $params['secure'], (bool) $params['httponly']);
            }
            session_destroy();
        }
        return;
    }
    unset($session['user_id'], $session['username']);
}

function current_user_id(?array $session = null): ?int
{
    if ($session === null) {
        ensure_session_started();
        $raw = $_SESSION['user_id'] ?? null;
    } else {
        $raw = $session['user_id'] ?? null;
    }
    return is_int($raw) && $raw > 0 ? $raw : (is_numeric($raw) && (int) $raw > 0 ? (int) $raw : null);
}

function current_user(PDO $pdo, ?array $session = null): ?array
{
    $userId = current_user_id($session);
    if ($userId === null) {
        return null;
    }
    $user = find_user_by_id($pdo, $userId);
    if ($user === null && $session === null) {
        logout_session();
    }
    return $user;
}

function require_auth_user_id(?array $session = null): int
{
    $userId = current_user_id($session);
    if ($userId === null) {
        throw new RuntimeException('Authentication required.');
    }
    return $userId;
}

function require_auth_or_redirect(PDO $pdo, string $loginPath = 'login.php'): array
{
    $user = current_user($pdo);
    if ($user === null) {
        if (PHP_SAPI !== 'cli' && !headers_sent()) {
            header('Location: ' . $loginPath);
        }
        exit;
    }
    return $user;
}

function set_auth_flash(string $type, string $message, ?array &$session = null): void
{
    if ($session === null) {
        ensure_session_started();
        $_SESSION['_flash'] = ['type' => $type, 'text' => $message];
        return;
    }
    $session['_flash'] = ['type' => $type, 'text' => $message];
}

function take_auth_flash(?array &$session = null): ?array
{
    if ($session === null) {
        ensure_session_started();
        if (!isset($_SESSION['_flash']) || !is_array($_SESSION['_flash'])) {
            return null;
        }
        $flash = $_SESSION['_flash'];
        unset($_SESSION['_flash']);
        return $flash;
    }
    if (!isset($session['_flash']) || !is_array($session['_flash'])) {
        return null;
    }
    $flash = $session['_flash'];
    unset($session['_flash']);
    return $flash;
}

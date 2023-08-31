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
    if ($passLen < 8) {
        $errors['password'] = 'Password must be at least 8 characters.';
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
    $stmt = $pdo->prepare('SELECT id, username, email, password_hash, created_at FROM users WHERE username = :username OR email = :email LIMIT 1');
    $stmt->execute([':username' => $trimmed, ':email' => $trimmed]);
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

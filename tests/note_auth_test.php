<?php
declare(strict_types=1);

require_once __DIR__ . '/../db.php';
require_once __DIR__ . '/../csrf.php';
require_once __DIR__ . '/../auth.php';
require_once __DIR__ . '/../notes.php';

$assertions = 0;

function na_assert(bool $condition, string $label): void
{
    global $assertions;
    $assertions++;
    if (!$condition) {
        fwrite(STDERR, 'FAIL: ' . $label . PHP_EOL);
        exit(1);
    }
}

function na_assert_same(mixed $expected, mixed $actual, string $label): void
{
    na_assert($expected === $actual, $label . ' (expected ' . var_export($expected, true) . ', got ' . var_export($actual, true) . ')');
}

function na_assert_throws(callable $fn, string $expectedSubstr, string $label): void
{
    try {
        $fn();
        na_assert(false, $label . ' (expected exception)');
    } catch (Throwable $err) {
        na_assert(str_contains($err->getMessage(), $expectedSubstr), $label . ' (got: ' . $err->getMessage() . ')');
    }
}

$tempDb = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'note_auth_test_' . bin2hex(random_bytes(6)) . '.sqlite';
try {
    $pdo = notes_connect($tempDb);
    na_assert(is_file($tempDb), 'Temp SQLite DB created in sys_get_temp_dir');
    $usersCnt = (int) $pdo->query("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'users'")->fetchColumn();
    $notesCnt = (int) $pdo->query("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'notes'")->fetchColumn();
    na_assert_same(1, $usersCnt, 'users table created');
    na_assert_same(1, $notesCnt, 'notes table created');
    na_assert_same(1, (int) $pdo->query('PRAGMA foreign_keys')->fetchColumn(), 'foreign_keys pragma active');
    $badUser = validate_registration('ab', 'a@b.com', 'password123', 'password123');
    na_assert(!$badUser['valid'] && isset($badUser['errors']['username']), 'Short username rejected');
    $badChars = validate_registration('bad-user!', 'a@b.com', 'password123', 'password123');
    na_assert(!$badChars['valid'] && isset($badChars['errors']['username']), 'Special username chars rejected');
    $badEmail = validate_registration('alice_1', 'not-email', 'password123', 'password123');
    na_assert(!$badEmail['valid'] && isset($badEmail['errors']['email']), 'Invalid email rejected');
    $badPass = validate_registration('alice_1', 'alice@example.com', 'short', 'short');
    na_assert(!$badPass['valid'] && isset($badPass['errors']['password']), 'Short password rejected');
    $badConfirm = validate_registration('alice_1', 'alice@example.com', 'password123', 'different123');
    na_assert(!$badConfirm['valid'] && isset($badConfirm['errors']['confirm_password']), 'Mismatched confirmation rejected');
} finally {
    $delUser = null;
    $pdo = null;
    gc_collect_cycles();
    foreach ([$tempDb, $tempDb . '-wal', $tempDb . '-shm', $tempDb . '-journal'] as $artifact) {
        if (is_file($artifact)) {
            unlink($artifact);
        }
    }
}

echo 'Note auth tests: ' . $assertions . ' assertions passed' . PHP_EOL;

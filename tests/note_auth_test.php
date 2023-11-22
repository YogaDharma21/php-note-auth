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

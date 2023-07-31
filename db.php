<?php
declare(strict_types=1);

function notes_db_path(): string
{
    $envPath = getenv('NOTES_DB_PATH');
    if (is_string($envPath) && trim($envPath) !== '') {
        return trim($envPath);
    }
    return __DIR__ . '/data/notes.sqlite';
}

function notes_init_schema(PDO $pdo): void
{
    $schemaPath = __DIR__ . '/schema.sql';
    if (!is_file($schemaPath)) {
        throw new RuntimeException('Missing schema.sql file.');
    }
    $sql = file_get_contents($schemaPath);
    if ($sql === false) {
        throw new RuntimeException('Failed to read schema.sql.');
    }
    $pdo->exec($sql);
}

function notes_connect(?string $dbPath = null): PDO
{
    $path = $dbPath ?? notes_db_path();
    if ($path !== ':memory:') {
        $dir = dirname($path);
        if (!is_dir($dir) && !mkdir($dir, 0775, true) && !is_dir($dir)) {
            throw new RuntimeException('Unable to create data directory: ' . $dir);
        }
    }
    $pdo = new PDO('sqlite:' . $path);
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $pdo->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
    $pdo->setAttribute(PDO::ATTR_EMULATE_PREPARES, false);
    $pdo->exec('PRAGMA foreign_keys = ON');
    $pdo->exec('PRAGMA busy_timeout = 3000');
    notes_init_schema($pdo);
    return $pdo;
}

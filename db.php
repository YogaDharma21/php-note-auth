<?php
declare(strict_types=1);

function notes_db_path(): string
{
    return __DIR__ . '/data/notes.sqlite';
}

function notes_connect(?string $dbPath = null): PDO
{
    $path = $dbPath ?? notes_db_path();
    $pdo = new PDO('sqlite:' . $path);
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $pdo->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
    $pdo->setAttribute(PDO::ATTR_EMULATE_PREPARES, false);
    $pdo->exec('PRAGMA foreign_keys = ON');
    $pdo->exec('PRAGMA busy_timeout = 3000');
    return $pdo;
}

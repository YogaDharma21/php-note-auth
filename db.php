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
    return $pdo;
}

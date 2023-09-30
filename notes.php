<?php
declare(strict_types=1);

require_once __DIR__ . '/db.php';
require_once __DIR__ . '/auth.php';
require_once __DIR__ . '/csrf.php';

function normalize_note_tag(string $tag): string
{
    $clean = strtolower(trim($tag));
    $clean = preg_replace('/[^a-z0-9_-]+/', '-', $clean);
    $clean = is_string($clean) ? trim($clean, '-') : '';
    return $clean !== '' ? $clean : 'general';
}

function validate_note_input(string $title, string $body, string $tag = 'general'): array
{
    $cleanTitle = trim($title);
    $cleanBody = str_replace(["\r\n", "\r"], "\n", trim($body));
    $errors = [];

    $titleLen = text_len($cleanTitle);
    if ($cleanTitle === '') {
        $errors['title'] = 'Title is required.';
    } elseif ($titleLen > 120) {
        $errors['title'] = 'Title must be 120 characters or fewer.';
    }

    $bodyLen = text_len($cleanBody);
    if ($cleanBody === '') {
        $errors['body'] = 'Note body is required.';
    } elseif ($bodyLen > 4000) {
        $errors['body'] = 'Note body must be 4000 characters or fewer.';
    }

    $cleanTag = normalize_note_tag($tag);
    return [
        'valid' => $errors === [],
        'errors' => $errors,
        'data' => [
            'title' => $cleanTitle,
            'body' => $cleanBody,
            'tag' => $cleanTag,
        ],
    ];
}

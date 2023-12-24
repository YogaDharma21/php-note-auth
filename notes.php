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
    if ($clean === '') {
        return 'general';
    }
    return substr($clean, 0, 30);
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

function create_note(PDO $pdo, int $userId, string $title, string $body, string $tag = 'general', bool $pinned = false, ?string $now = null): int
{
    if ($userId <= 0) {
        throw new InvalidArgumentException('User id must be positive.');
    }
    $check = validate_note_input($title, $body, $tag);
    if (!$check['valid']) {
        throw new InvalidArgumentException('Invalid note fields.');
    }
    $ts = ($now !== null && $now !== '') ? $now : gmdate('Y-m-d\TH:i:s\Z');
    $stmt = $pdo->prepare(
        'INSERT INTO notes (user_id, title, body, tag, pinned, created_at, updated_at) VALUES (:user_id, :title, :body, :tag, :pinned, :created_at, :updated_at)'
    );
    $stmt->execute([
        ':user_id' => $userId,
        ':title' => $check['data']['title'],
        ':body' => $check['data']['body'],
        ':tag' => $check['data']['tag'],
        ':pinned' => $pinned ? 1 : 0,
        ':created_at' => $ts,
        ':updated_at' => $ts,
    ]);
    return (int) $pdo->lastInsertId();
}

function get_note_for_user(PDO $pdo, int $noteId, int $userId): ?array
{
    if ($noteId <= 0 || $userId <= 0) {
        return null;
    }
    $stmt = $pdo->prepare(
        'SELECT id, user_id, title, body, tag, pinned, created_at, updated_at FROM notes WHERE id = :id AND user_id = :user_id LIMIT 1'
    );
    $stmt->execute([':id' => $noteId, ':user_id' => $userId]);
    $row = $stmt->fetch();
    return is_array($row) ? $row : null;
}

function assert_note_owner(PDO $pdo, int $noteId, int $userId): array
{
    if ($noteId <= 0 || $userId <= 0) {
        throw new RuntimeException('Note not found.');
    }
    $stmt = $pdo->prepare('SELECT id, user_id, title, body, tag, pinned, created_at, updated_at FROM notes WHERE id = :id LIMIT 1');
    $stmt->execute([':id' => $noteId]);
    $row = $stmt->fetch();
    if (!is_array($row)) {
        throw new RuntimeException('Note not found.');
    }
    if ((int) $row['user_id'] !== $userId) {
        throw new RuntimeException('Forbidden: you do not own this note.');
    }
    return $row;
}

function list_user_notes(PDO $pdo, int $userId, string $search = '', string $tag = ''): array
{
    if ($userId <= 0) {
        return [];
    }
    $sql = 'SELECT id, user_id, title, body, tag, pinned, created_at, updated_at FROM notes WHERE user_id = :user_id';
    $params = [':user_id' => $userId];
    $trimmedSearch = trim($search);
    if ($trimmedSearch !== '') {
        $escaped = str_replace(['!', '%', '_'], ['!!', '!%', '!_'], $trimmedSearch);
        $sql .= " AND (title LIKE :q ESCAPE '!' OR body LIKE :q ESCAPE '!')";
        $params[':q'] = '%' . $escaped . '%';
    }
    $trimmedTag = strtolower(trim($tag));
    if ($trimmedTag !== '') {
        $sql .= ' AND tag = :tag';
        $params[':tag'] = $trimmedTag;
    }
    $sql .= ' ORDER BY pinned DESC, updated_at DESC, id DESC';
    $stmt = $pdo->prepare($sql);
    $stmt->execute($params);
    return $stmt->fetchAll();
}

function list_user_tags(PDO $pdo, int $userId): array
{
    if ($userId <= 0) {
        return [];
    }
    $stmt = $pdo->prepare('SELECT DISTINCT tag FROM notes WHERE user_id = :user_id ORDER BY tag ASC');
    $stmt->execute([':user_id' => $userId]);
    return array_values(array_map('strval', $stmt->fetchAll(PDO::FETCH_COLUMN)));
}

function update_user_note(PDO $pdo, int $noteId, int $userId, string $title, string $body, string $tag = 'general', bool $pinned = false, ?string $now = null): bool
{
    assert_note_owner($pdo, $noteId, $userId);
    $check = validate_note_input($title, $body, $tag);
    if (!$check['valid']) {
        throw new InvalidArgumentException('Invalid note fields.');
    }
    $ts = ($now !== null && $now !== '') ? $now : gmdate('Y-m-d\TH:i:s\Z');
    $stmt = $pdo->prepare(
        'UPDATE notes SET title = :title, body = :body, tag = :tag, pinned = :pinned, updated_at = :updated_at WHERE id = :id AND user_id = :user_id'
    );
    $stmt->execute([
        ':title' => $check['data']['title'],
        ':body' => $check['data']['body'],
        ':tag' => $check['data']['tag'],
        ':pinned' => $pinned ? 1 : 0,
        ':updated_at' => $ts,
        ':id' => $noteId,
        ':user_id' => $userId,
    ]);
    return $stmt->rowCount() > 0;
}

function delete_user_note(PDO $pdo, int $noteId, int $userId): bool
{
    assert_note_owner($pdo, $noteId, $userId);
    $stmt = $pdo->prepare('DELETE FROM notes WHERE id = :id AND user_id = :user_id');
    $stmt->execute([':id' => $noteId, ':user_id' => $userId]);
    return $stmt->rowCount() > 0;
}

function toggle_note_pin(PDO $pdo, int $noteId, int $userId, ?string $now = null): bool
{
    $existing = assert_note_owner($pdo, $noteId, $userId);
    $nextPin = ((int) $existing['pinned']) === 1 ? 0 : 1;
    $ts = ($now !== null && $now !== '') ? $now : gmdate('Y-m-d\TH:i:s\Z');
    $stmt = $pdo->prepare('UPDATE notes SET pinned = :pinned, updated_at = :updated_at WHERE id = :id AND user_id = :user_id');
    $stmt->execute([
        ':pinned' => $nextPin,
        ':updated_at' => $ts,
        ':id' => $noteId,
        ':user_id' => $userId,
    ]);
    return $stmt->rowCount() > 0;
}

function render_note_card(array $note, string $csrfInputHtml): string
{
    $id = (int) ($note['id'] ?? 0);
    $title = e((string) ($note['title'] ?? ''));
    $body = nl2br(e((string) ($note['body'] ?? '')));
    $tag = e((string) ($note['tag'] ?? 'general'));
    $updated = e((string) ($note['updated_at'] ?? ''));
    $isPinned = ((int) ($note['pinned'] ?? 0)) === 1;
    $pinBadge = $isPinned ? '<span class="badge badge-pin">Pinned</span>' : '';
    $pinLabel = $isPinned ? 'Unpin' : 'Pin';
    return '<article class="card note-card">'
        . '<div class="note-head">'
        . '<h3>' . $title . '</h3>'
        . '<div class="note-badges">' . $pinBadge . '<span class="badge">' . $tag . '</span></div>'
        . '</div>'
        . '<p class="note-body">' . $body . '</p>'
        . '<div class="note-foot">'
        . '<span class="timestamp">' . $updated . '</span>'
        . '<div class="note-actions">'
        . '<a class="btn btn-ghost" href="index.php?edit=' . $id . '">Edit</a>'
        . '<form method="post" action="index.php" class="inline-form">'
        . $csrfInputHtml
        . '<input type="hidden" name="action" value="toggle_pin">'
        . '<input type="hidden" name="note_id" value="' . $id . '">'
        . '<button type="submit" class="btn btn-ghost">' . $pinLabel . '</button>'
        . '</form>'
        . '<form method="post" action="index.php" class="inline-form">'
        . $csrfInputHtml
        . '<input type="hidden" name="action" value="delete">'
        . '<input type="hidden" name="note_id" value="' . $id . '">'
        . '<button type="submit" class="btn btn-danger">Delete</button>'
        . '</form>'
        . '</div>'
        . '</div>'
        . '</article>';
}

if (PHP_SAPI !== 'cli' && isset($_SERVER['SCRIPT_FILENAME']) && realpath((string) $_SERVER['SCRIPT_FILENAME']) === __FILE__) {
    $pdo = notes_connect();
    $user = require_auth_or_redirect($pdo, 'login.php');
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        try {
            require_valid_csrf((string) ($_POST['csrf_token'] ?? ''));
            $action = (string) ($_POST['action'] ?? '');
            $noteId = filter_var($_POST['note_id'] ?? null, FILTER_VALIDATE_INT) ?: 0;
            if ($action === 'delete') {
                delete_user_note($pdo, $noteId, (int) $user['id']);
                set_auth_flash('success', 'Note deleted.');
            } elseif ($action === 'toggle_pin') {
                toggle_note_pin($pdo, $noteId, (int) $user['id']);
                set_auth_flash('success', 'Note pin updated.');
            }
        } catch (Throwable $err) {
            set_auth_flash('error', $err->getMessage());
        }
    }
    if (!headers_sent()) {
        header('Location: index.php');
    }
    exit;
}

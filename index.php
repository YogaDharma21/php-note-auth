<?php
declare(strict_types=1);

require_once __DIR__ . '/db.php';
require_once __DIR__ . '/auth.php';
require_once __DIR__ . '/csrf.php';
require_once __DIR__ . '/notes.php';

ensure_session_started();
$pdo = notes_connect();
$user = require_auth_or_redirect($pdo, 'login.php');
$userId = (int) $user['id'];
$errors = [];
$flash = take_auth_flash();
$formValues = ['id' => 0, 'title' => '', 'body' => '', 'tag' => 'general', 'pinned' => 0];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = (string) ($_POST['action'] ?? 'save');
    if (!csrf_verify((string) ($_POST['csrf_token'] ?? ''))) {
        http_response_code(403);
        $errors['form'] = 'Invalid security token. Please reload and try again.';
    } else {
        try {
            if ($action === 'save') {
                $noteId = filter_var($_POST['note_id'] ?? 0, FILTER_VALIDATE_INT) ?: 0;
                $rawTitle = (string) ($_POST['title'] ?? '');
                $rawBody = (string) ($_POST['body'] ?? '');
                $rawTag = (string) ($_POST['tag'] ?? 'general');
                $pinned = isset($_POST['pinned']) && $_POST['pinned'] === '1';
                $formValues = ['id' => $noteId, 'title' => $rawTitle, 'body' => $rawBody, 'tag' => $rawTag, 'pinned' => $pinned ? 1 : 0];
                $check = validate_note_input($rawTitle, $rawBody, $rawTag);
                if (!$check['valid']) {
                    $errors = $check['errors'];
                } elseif ($noteId > 0) {
                    update_user_note($pdo, $noteId, $userId, $rawTitle, $rawBody, $rawTag, $pinned);
                    set_auth_flash('success', 'Note updated.');
                    if (!headers_sent()) { header('Location: index.php'); }
                    exit;
                } else {
                    create_note($pdo, $userId, $rawTitle, $rawBody, $rawTag, $pinned);
                    set_auth_flash('success', 'Note created.');
                    if (!headers_sent()) { header('Location: index.php'); }
                    exit;
                }
            } elseif ($action === 'delete') {
                $noteId = filter_var($_POST['note_id'] ?? 0, FILTER_VALIDATE_INT) ?: 0;
                delete_user_note($pdo, $noteId, $userId);
                set_auth_flash('success', 'Note deleted.');
                if (!headers_sent()) { header('Location: index.php'); }
                exit;
            } elseif ($action === 'toggle_pin') {
                $noteId = filter_var($_POST['note_id'] ?? 0, FILTER_VALIDATE_INT) ?: 0;
                toggle_note_pin($pdo, $noteId, $userId);
                set_auth_flash('success', 'Pin status updated.');
                if (!headers_sent()) { header('Location: index.php'); }
                exit;
            }
        } catch (RuntimeException $err) {
            if (str_starts_with($err->getMessage(), 'Forbidden')) {
                http_response_code(403);
            }
            $errors['form'] = $err->getMessage();
        }
    }
}

$editId = filter_var($_GET['edit'] ?? 0, FILTER_VALIDATE_INT) ?: 0;
if ($editId > 0 && $_SERVER['REQUEST_METHOD'] !== 'POST') {
    try {
        $formValues = assert_note_owner($pdo, $editId, $userId);
    } catch (RuntimeException $err) {
        if (str_starts_with($err->getMessage(), 'Forbidden')) {
            http_response_code(403);
        }
        $errors['form'] = $err->getMessage();
    }
}

$searchQuery = trim((string) ($_GET['q'] ?? ''));
$activeTag = strtolower(trim((string) ($_GET['tag'] ?? '')));
$notes = list_user_notes($pdo, $userId, $searchQuery, $activeTag);
$allTags = list_user_tags($pdo, $userId);
$totalCount = count(list_user_notes($pdo, $userId));
$csrfInputHtml = csrf_input();
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Private Notes</title>
  <link rel="stylesheet" href="style.css">
</head>
<body>
  <main class="shell">
    <header class="topbar">
      <div>
        <h1>Private Notes</h1>
        <span class="count-meta"><?php echo e((string) count($notes)); ?> shown / <?php echo e((string) $totalCount); ?> total</span>
      </div>
      <div class="user-bar">
        <span class="muted">Signed in as <strong><?php echo e((string) $user['username']); ?></strong></span>
        <form method="post" action="logout.php" class="inline-form">
          <?php echo $csrfInputHtml; ?>
          <button type="submit" class="btn btn-ghost">Sign Out</button>
        </form>
      </div>
    </header>
    <?php if ($flash !== null): ?>
      <div class="alert <?php echo $flash['type'] === 'error' ? 'alert-error' : 'alert-success'; ?>"><?php echo e((string) $flash['text']); ?></div>
    <?php endif; ?>
    <?php if (isset($errors['form'])): ?>
      <div class="alert alert-error"><?php echo e($errors['form']); ?></div>
    <?php endif; ?>
    <div class="workspace">
      <section class="card">
        <h2><?php echo ((int) $formValues['id']) > 0 ? 'Edit Note' : 'New Note'; ?></h2>
        <form method="post" action="index.php" class="stack">
          <?php echo $csrfInputHtml; ?>
          <input type="hidden" name="action" value="save">
          <input type="hidden" name="note_id" value="<?php echo e((string) $formValues['id']); ?>">
          <div class="field">
            <label for="title">Title</label>
            <input id="title" type="text" name="title" maxlength="120" required value="<?php echo e((string) $formValues['title']); ?>">
            <?php if (isset($errors['title'])): ?>
              <div class="field-error"><?php echo e($errors['title']); ?></div>
            <?php endif; ?>
          </div>
          <div class="field">
            <label for="tag">Tag</label>
            <input id="tag" type="text" name="tag" maxlength="30" value="<?php echo e((string) $formValues['tag']); ?>">
          </div>
          <div class="field">
            <label for="body">Body</label>
            <textarea id="body" name="body" rows="6" maxlength="4000" required><?php echo e((string) $formValues['body']); ?></textarea>
            <?php if (isset($errors['body'])): ?>
              <div class="field-error"><?php echo e($errors['body']); ?></div>
            <?php endif; ?>
          </div>
          <label class="checkbox-row">
            <input type="checkbox" name="pinned" value="1" <?php echo ((int) $formValues['pinned']) === 1 ? 'checked' : ''; ?>>
            <span>Pin note to top</span>
          </label>
          <div class="note-actions">
            <button type="submit" class="btn btn-primary"><?php echo ((int) $formValues['id']) > 0 ? 'Update Note' : 'Save Note'; ?></button>
            <?php if (((int) $formValues['id']) > 0): ?>
              <a class="btn btn-ghost" href="index.php">Cancel</a>
            <?php endif; ?>
          </div>
        </form>
      </section>
      <section>
        <form method="get" action="index.php" class="search-row">
          <input type="search" name="q" value="<?php echo e($searchQuery); ?>" placeholder="Search note titles or content">
          <?php if ($activeTag !== ''): ?>
            <input type="hidden" name="tag" value="<?php echo e($activeTag); ?>">
          <?php endif; ?>
          <button type="submit" class="btn">Search</button>
          <?php if ($searchQuery !== '' || $activeTag !== ''): ?>
            <a class="btn btn-ghost" href="index.php">Reset</a>
          <?php endif; ?>
        </form>
        <?php if ($allTags !== []): ?>
          <div class="chip-row">
            <a class="chip<?php echo $activeTag === '' ? ' chip-active' : ''; ?>" href="index.php<?php echo $searchQuery !== '' ? '?q=' . urlencode($searchQuery) : ''; ?>">All</a>
            <?php foreach ($allTags as $tagItem): ?>
              <a class="chip<?php echo $activeTag === $tagItem ? ' chip-active' : ''; ?>" href="index.php?tag=<?php echo urlencode($tagItem); ?><?php echo $searchQuery !== '' ? '&q=' . urlencode($searchQuery) : ''; ?>"><?php echo e($tagItem); ?></a>
            <?php endforeach; ?>
          </div>
        <?php endif; ?>
        <?php if ($notes === []): ?>
          <div class="card"><p class="muted">No notes match this filter yet.</p></div>
        <?php else: ?>
          <div class="notes-grid">
            <?php foreach ($notes as $note): ?>
              <?php echo render_note_card($note, $csrfInputHtml); ?>
            <?php endforeach; ?>
          </div>
        <?php endif; ?>
      </section>
    </div>
  </main>
</body>
</html>

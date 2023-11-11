<?php
declare(strict_types=1);

require_once __DIR__ . '/db.php';
require_once __DIR__ . '/auth.php';
require_once __DIR__ . '/csrf.php';

ensure_session_started();
$pdo = notes_connect();
if (current_user_id() !== null) {
    if (!headers_sent()) {
        header('Location: index.php');
    }
    exit;
}
$error = null;
$identifier = '';
$flash = take_auth_flash();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $identifier = trim((string) ($_POST['identifier'] ?? ''));
    $password = (string) ($_POST['password'] ?? '');
    if (!csrf_verify((string) ($_POST['csrf_token'] ?? ''))) {
        http_response_code(403);
        $error = 'Invalid security token. Please try again.';
    } else {
        $user = authenticate_user($pdo, $identifier, $password);
        if ($user !== null) {
            login_session($user);
            if (!headers_sent()) {
                header('Location: index.php');
            }
            exit;
        }
        $error = 'Invalid username/email or password.';
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Sign In - Notes</title>
  <link rel="stylesheet" href="style.css">
</head>
<body>
  <main class="shell">
    <section class="card auth-card">
      <h1>Sign In</h1>
      <p class="muted">Access your private notes workspace.</p>
      <?php if ($flash !== null): ?>
        <div class="alert <?php echo $flash['type'] === 'error' ? 'alert-error' : 'alert-success'; ?>"><?php echo e((string) $flash['text']); ?></div>
      <?php endif; ?>
      <?php if ($error !== null): ?>
        <div class="alert alert-error"><?php echo e($error); ?></div>
      <?php endif; ?>
      <form method="post" action="login.php" class="stack">
        <?php echo csrf_input(); ?>
        <div class="field">
          <label for="identifier">Username or Email</label>
          <input id="identifier" type="text" name="identifier" required value="<?php echo e($identifier); ?>">
        </div>
        <div class="field">
          <label for="password">Password</label>
          <input id="password" type="password" name="password" required>
        </div>
        <button type="submit" class="btn btn-primary">Sign In</button>
      </form>
      <p class="muted">Need an account? <a href="register.php">Create one</a></p>
    </section>
  </main>
</body>
</html>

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
$errors = [];
$values = ['username' => '', 'email' => ''];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = trim((string) ($_POST['username'] ?? ''));
    $email = trim((string) ($_POST['email'] ?? ''));
    $password = (string) ($_POST['password'] ?? '');
    $confirm = (string) ($_POST['confirm_password'] ?? '');
    $values = ['username' => $username, 'email' => $email];

    if (!csrf_verify((string) ($_POST['csrf_token'] ?? ''))) {
        http_response_code(403);
        $errors['form'] = 'Invalid security token. Please try again.';
    } else {
        $result = register_user($pdo, $username, $email, $password, $confirm);
        if ($result['ok']) {
            $user = find_user_by_id($pdo, (int) $result['user_id']);
            if ($user !== null) {
                login_session($user);
            }
            set_auth_flash('success', 'Account created.');
            if (!headers_sent()) {
                header('Location: index.php');
            }
            exit;
        }
        $errors = $result['errors'];
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Register - Notes</title>
  <link rel="stylesheet" href="style.css">
</head>
<body>
  <main class="shell">
    <section class="card auth-card">
      <h1>Create Account</h1>
      <p class="muted">Register to save private searchable notes.</p>
      <?php if (isset($errors['form'])): ?>
        <div class="alert alert-error"><?php echo e($errors['form']); ?></div>
      <?php endif; ?>
      <form method="post" action="register.php" class="stack">
        <?php echo csrf_input(); ?>
        <div class="field">
          <label for="username">Username</label>
          <input id="username" type="text" name="username" required maxlength="30" value="<?php echo e($values['username']); ?>">
          <?php if (isset($errors['username'])): ?>
            <div class="field-error"><?php echo e($errors['username']); ?></div>
          <?php endif; ?>
        </div>
        <div class="field">
          <label for="email">Email</label>
          <input id="email" type="email" name="email" required value="<?php echo e($values['email']); ?>">
          <?php if (isset($errors['email'])): ?>
            <div class="field-error"><?php echo e($errors['email']); ?></div>
          <?php endif; ?>
        </div>
        <div class="field">
          <label for="password">Password</label>
          <input id="password" type="password" name="password" required minlength="8">
          <?php if (isset($errors['password'])): ?>
            <div class="field-error"><?php echo e($errors['password']); ?></div>
          <?php endif; ?>
        </div>
        <div class="field">
          <label for="confirm_password">Confirm Password</label>
          <input id="confirm_password" type="password" name="confirm_password" required minlength="8">
          <?php if (isset($errors['confirm_password'])): ?>
            <div class="field-error"><?php echo e($errors['confirm_password']); ?></div>
          <?php endif; ?>
        </div>
        <button type="submit" class="btn btn-primary">Register</button>
      </form>
      <p class="muted">Already have an account? <a href="login.php">Sign in</a></p>
    </section>
  </main>
</body>
</html>

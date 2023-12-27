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
    $regA = register_user($pdo, 'alice_dev', 'ALICE@Example.com', 'SecretPass123!', 'SecretPass123!', '2023-10-01T10:00:00Z');
    na_assert($regA['ok'] && $regA['user_id'] > 0, 'User A registered successfully');
    $aliceId = (int) $regA['user_id'];
    $rawUser = find_user_by_login($pdo, 'alice_dev');
    na_assert($rawUser !== null && $rawUser['password_hash'] !== 'SecretPass123!', 'Plaintext password not stored');
    na_assert(password_verify('SecretPass123!', $rawUser['password_hash']), 'Stored password_hash verifies with password_verify');
    $dupU = register_user($pdo, 'ALICE_DEV', 'other@example.com', 'SecretPass123!', 'SecretPass123!');
    na_assert(!$dupU['ok'] && isset($dupU['errors']['username']), 'Duplicate username rejected');
    $dupE = register_user($pdo, 'alice_two', 'alice@example.com', 'SecretPass123!', 'SecretPass123!');
    na_assert(!$dupE['ok'] && isset($dupE['errors']['email']), 'Duplicate email rejected');
    $regB = register_user($pdo, 'bob_dev', 'bob@example.com', 'BobSecret99!', 'BobSecret99!', '2023-10-01T10:05:00Z');
    $bobId = (int) $regB['user_id'];
    $loginByName = authenticate_user($pdo, 'alice_dev', 'SecretPass123!');
    na_assert($loginByName !== null && $loginByName['id'] === $aliceId, 'Authenticate by username works');
    $loginByEmail = authenticate_user($pdo, 'ALICE@example.com', 'SecretPass123!');
    na_assert($loginByEmail !== null && $loginByEmail['id'] === $aliceId, 'Authenticate by email works');
    na_assert(authenticate_user($pdo, 'alice_dev', 'WrongPass!') === null, 'Wrong password returns null');
    na_assert(authenticate_user($pdo, 'nobody', 'SecretPass123!') === null, 'Unknown user returns null');
    na_assert(!array_key_exists('password_hash', $loginByName), 'password_hash omitted from authenticated user');
    $sess = [];
    na_assert_throws(fn () => require_auth_user_id($sess), 'Authentication required', 'Unauthenticated guard throws');
    login_session($loginByName, $sess);
    na_assert_same($aliceId, require_auth_user_id($sess), 'Authenticated session passes guard');
    na_assert(current_user($pdo, $sess)['username'] === 'alice_dev', 'current_user resolves logged-in user');
    logout_session($sess);
    na_assert(current_user_id($sess) === null, 'logout_session clears user_id');
    $csrfSess = [];
    $tok = csrf_token($csrfSess);
    na_assert_same(64, strlen($tok), 'CSRF token is 64 hex chars');
    $inputHtml = csrf_input($csrfSess);
    na_assert(str_contains($inputHtml, 'name="csrf_token"') && str_contains($inputHtml, $tok), 'csrf_input renders hidden token');
    na_assert(csrf_verify($tok, $csrfSess), 'Valid CSRF token passes');
    na_assert(!csrf_verify('bad-token', $csrfSess), 'Wrong CSRF token fails');
    na_assert(!csrf_verify('', $csrfSess), 'Empty CSRF token fails');
    na_assert_throws(fn () => require_valid_csrf('tampered', $csrfSess), 'Invalid CSRF token', 'require_valid_csrf throws on mismatch');
    $badTitle = validate_note_input('', 'Body text');
    na_assert(!$badTitle['valid'] && isset($badTitle['errors']['title']), 'Empty note title rejected');
    $badBody = validate_note_input('Title', '');
    na_assert(!$badBody['valid'] && isset($badBody['errors']['body']), 'Empty note body rejected');
    $tagCheck = validate_note_input('Study', 'Content', 'PHP 8 / Auth!');
    na_assert_same('php-8-auth', $tagCheck['data']['tag'], 'Tag normalized safely');
    $emptyTag = validate_note_input('Study', 'Content', '   ');
    na_assert_same('general', $emptyTag['data']['tag'], 'Blank tag falls back to general');
    $n1 = create_note($pdo, $aliceId, 'PHP PDO Guide', 'Use prepared statements everywhere.', 'backend', false, '2023-10-02T08:00:00Z');
    $fetched = get_note_for_user($pdo, $n1, $aliceId);
    na_assert($fetched !== null && $fetched['title'] === 'PHP PDO Guide', 'Owner reads created note');
    na_assert(update_user_note($pdo, $n1, $aliceId, 'PHP PDO Guide v2', 'Use prepared statements and transactions.', 'security', false, '2023-10-02T09:00:00Z'), 'Owner updates note');
    na_assert_same('security', get_note_for_user($pdo, $n1, $aliceId)['tag'], 'Updated tag persisted');
    na_assert(get_note_for_user($pdo, $n1, $bobId) === null, 'Other user cannot read Alice note');
    na_assert_throws(fn () => assert_note_owner($pdo, $n1, $bobId), 'Forbidden', 'assert_note_owner blocks Bob');
    na_assert_throws(fn () => update_user_note($pdo, $n1, $bobId, 'Hacked', 'Overwrite'), 'Forbidden', 'Bob cannot update Alice note');
    na_assert_throws(fn () => toggle_note_pin($pdo, $n1, $bobId), 'Forbidden', 'Bob cannot pin Alice note');
    na_assert_throws(fn () => delete_user_note($pdo, $n1, $bobId), 'Forbidden', 'Bob cannot delete Alice note');
    na_assert_same('PHP PDO Guide v2', get_note_for_user($pdo, $n1, $aliceId)['title'], 'Alice note remained untouched after Bob attempts');
    $n2 = create_note($pdo, $aliceId, 'Newer Unpinned', 'Latest meeting notes', 'work', false, '2023-10-03T10:00:00Z');
    toggle_note_pin($pdo, $n1, $aliceId, '2023-10-02T10:00:00Z');
    $ordered = list_user_notes($pdo, $aliceId);
    na_assert_same((int) $n1, (int) $ordered[0]['id'], 'Pinned note sorts above newer unpinned note');
    na_assert_same((int) $n2, (int) $ordered[1]['id'], 'Unpinned note appears second');
    create_note($pdo, $bobId, 'Bob Prepared Note', 'Bob private PDO snippet', 'backend', false, '2023-10-04T10:00:00Z');
    $aliceMatches = list_user_notes($pdo, $aliceId, 'prepared');
    na_assert_same(1, count($aliceMatches), 'Search matches note body for Alice only');
    na_assert_same((int) $n1, (int) $aliceMatches[0]['id'], 'Search result excludes Bob note');
    $titleMatch = list_user_notes($pdo, $aliceId, 'Meeting');
    na_assert_same(1, count($titleMatch), 'Search matches body case-insensitively');
    $n3 = create_note($pdo, $aliceId, '100% Coverage', 'Check SQL_LIKE_escape', 'qa', false, '2023-10-05T10:00:00Z');
    na_assert_same(1, count(list_user_notes($pdo, $aliceId, '100%')), 'Percent wildcard escaped in search');
    na_assert_same(1, count(list_user_notes($pdo, $aliceId, 'SQL_LIKE')), 'Underscore wildcard escaped in search');
    na_assert_same(1, count(list_user_notes($pdo, $aliceId, '', 'qa')), 'Tag filter narrows notes to qa');
    na_assert(delete_user_note($pdo, $n3, $aliceId), 'Owner deletes own note');
    na_assert(get_note_for_user($pdo, $n3, $aliceId) === null, 'Deleted note removed');
    $tags = list_user_tags($pdo, $aliceId);
    na_assert_same(['security', 'work'], $tags, 'list_user_tags returns sorted distinct user tags');
    $xssNote = ['id' => 77, 'title' => '<script>x()</script>', 'body' => '"alert" & <b>bold</b>', 'tag' => 'sec', 'pinned' => 1, 'updated_at' => '2023-10-05T10:00:00Z'];
    $rendered = render_note_card($xssNote, csrf_input($csrfSess));
    na_assert(!str_contains($rendered, '<script>'), 'render_note_card escapes script tags');
    na_assert(str_contains($rendered, '&lt;script&gt;x()&lt;/script&gt;'), 'Escaped title present');
    na_assert(str_contains($rendered, '&quot;alert&quot; &amp; &lt;b&gt;bold&lt;/b&gt;'), 'Escaped body quotes and tags present');
    $sqli = "' OR '1'='1";
    na_assert(authenticate_user($pdo, $sqli, $sqli) === null, 'SQL injection rejected at login');
    $sqliId = create_note($pdo, $aliceId, $sqli, $sqli, 'general', false, '2023-10-06T10:00:00Z');
    na_assert_same($sqli, get_note_for_user($pdo, $sqliId, $aliceId)['title'], 'SQL payload stored safely as literal title');
    $tempReg = register_user($pdo, 'charlie_tmp', 'charlie@example.com', 'CharliePass1!', 'CharliePass1!');
    $charlieId = (int) $tempReg['user_id'];
    create_note($pdo, $charlieId, 'Temp Note', 'Should cascade on user delete');
    $delUser = $pdo->prepare('DELETE FROM users WHERE id = :id');
    $delUser->execute([':id' => $charlieId]);
    $delUser = null;
    na_assert_same([], list_user_notes($pdo, $charlieId), 'Cascade delete clears user notes');
    $fSess = [];
    set_auth_flash('success', 'Note saved', $fSess);
    na_assert_same('Note saved', take_auth_flash($fSess)['text'], 'Auth flash returned once');
    na_assert(take_auth_flash($fSess) === null, 'Auth flash cleared after read');
    $ghostSess = ['user_id' => $charlieId];
    na_assert(current_user($pdo, $ghostSess) === null, 'Deleted user id yields null current_user');
    $escapedText = e("'quoted' & <tag>");
    na_assert_same('&#039;quoted&#039; &amp; &lt;tag&gt;', $escapedText, 'e() escapes quotes, ampersand, and angle brackets');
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

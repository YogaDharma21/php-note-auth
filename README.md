# php-note-auth

PHP 8+ session-authenticated personal notes app backed by PDO SQLite with password hashing, CSRF checks, ownership guards, tags, and search.

## Database and CSRF
- `schema.sql`: Defines `users` (unique `username` and `email`, `password_hash`) and `notes` (`user_id` foreign key with `ON DELETE CASCADE`, `pinned`, `tag`, timestamps).
- `db.php`: PDO SQLite connector enabling `ERRMODE_EXCEPTION`, `FETCH_ASSOC`, disabled emulated prepares, `PRAGMA foreign_keys = ON`, and `NOTES_DB_PATH` override.
- `csrf.php`: Generates 32-byte random session tokens and verifies POST forms with `hash_equals`.

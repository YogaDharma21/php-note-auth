# php-note-auth

PHP 8+ session-authenticated personal notes app backed by PDO SQLite with password hashing, CSRF checks, ownership guards, tags, and search.

## Database and CSRF
- `schema.sql`: Defines `users` (unique `username` and `email`, `password_hash`) and `notes` (`user_id` foreign key with `ON DELETE CASCADE`, `pinned`, `tag`, timestamps).
- `db.php`: PDO SQLite connector enabling `ERRMODE_EXCEPTION`, `FETCH_ASSOC`, disabled emulated prepares, `PRAGMA foreign_keys = ON`, and `NOTES_DB_PATH` override.
- `csrf.php`: Generates 32-byte random session tokens and verifies POST forms with `hash_equals`.

## Authentication
- `register.php` & `auth.php`: Validates username (`[a-zA-Z0-9_]{3,30}`), email, and password (8-128 chars), hashing passwords with `password_hash(..., PASSWORD_DEFAULT)`.
- `login.php`: Verifies credentials with `password_verify`, supports transparent `password_needs_rehash`, regenerates active session IDs, and strips `password_hash` from session payloads.
- `logout.php`: Accepts CSRF-verified POST requests to clear session state without mutating on GET.

## Notes CRUD, Ownership, and Search
- `notes.php`: Enforces `user_id` ownership on every read, edit, pin toggle, and delete query.
- Supports pinned note priority sorting (`pinned DESC, updated_at DESC, id DESC`), tag filtering, and SQL LIKE wildcard-escaped title/body search.

## Run Locally and Test
```bash
php -S localhost:8000
php tests/note_auth_test.php
```

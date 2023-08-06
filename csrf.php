<?php
declare(strict_types=1);

function ensure_session_started(): void
{
    if (session_status() === PHP_SESSION_NONE && !headers_sent()) {
        session_start();
    }
}

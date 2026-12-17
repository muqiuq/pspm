<?php
// Loopback substitute for the nginx sync and challenge endpoints in the smoke suite.
if (file_exists('/tmp/sync-fail')) { http_response_code(503); exit; }
if (isset($_GET['lock'])) file_put_contents('/tmp/test-locks', $_GET['lock'] . "\n", FILE_APPEND);
echo '{"synced":{}}';

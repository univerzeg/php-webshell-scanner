<?php
/**
 * Standalone PHP Webshell Scanner
 *
 * A single-file, dependency-free webshell scanner for web document roots.
 * Compatible with PHP 5.3+ through PHP 8.x.
 *
 * WARNING: This script has NO authentication by design. Anyone who can reach
 * this file can view suspected files and quarantine them. Upload it
 * temporarily, run it, then delete it (or protect it at the web-server level)
 * as soon as you are done.
 *
 * Deploy: copy this file into the website doc root and open it in a browser.
 */

error_reporting(0);
@ini_set('display_errors', '0');
@ini_set('memory_limit', '512M');
@set_time_limit(0);

/* -------------------------------------------------------------------------
 * Configuration
 * ---------------------------------------------------------------------- */
$WS_DOCUMENT_ROOT = (isset($_SERVER['DOCUMENT_ROOT']) && $_SERVER['DOCUMENT_ROOT'] !== '')
    ? @realpath($_SERVER['DOCUMENT_ROOT'])
    : false;
$WS_ROOT = $WS_DOCUMENT_ROOT !== false ? $WS_DOCUMENT_ROOT : __DIR__;

$WS_CONFIG = array(
    'root' => $WS_ROOT,
    'quarantine_dir' => rtrim($WS_ROOT, '/') . '/.quarantine',
    'exclude_dirs' => array('.quarantine', '.git', 'node_modules'),
    'max_file_size' => 5 * 1024 * 1024,
    'min_score' => 5,
    'allow_quarantine' => true,
);

/* -------------------------------------------------------------------------
 * Bootstrap session (CSRF protection for the action forms)
 * ---------------------------------------------------------------------- */
if (session_id() === '') {
    @session_start();
}

if (empty($_SESSION['ws_csrf'])) {
    $_SESSION['ws_csrf'] = md5(uniqid(mt_rand(), true) . microtime(true));
}
$WS_TOKEN = $_SESSION['ws_csrf'];

if (!headers_sent()) {
    header('X-Frame-Options: DENY');
    header('X-Content-Type-Options: nosniff');
    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
}

/* -------------------------------------------------------------------------
 * Helpers
 * ---------------------------------------------------------------------- */
function ws_h($value)
{
    return htmlspecialchars((string) $value, ENT_QUOTES, 'UTF-8');
}

function ws_norm_path($path)
{
    return str_replace('\\', '/', $path);
}

function ws_rel_path($path, $root)
{
    $path = ws_norm_path($path);
    $root = rtrim(ws_norm_path($root), '/');
    if (strpos($path, $root . '/') === 0) {
        return substr($path, strlen($root) + 1);
    }

    return $path;
}

function ws_is_within($path, $root)
{
    $realRoot = realpath($root);
    $realPath = realpath($path);
    if ($realRoot === false || $realPath === false) {
        return false;
    }
    $realRoot = rtrim(ws_norm_path($realRoot), '/');
    $realPath = ws_norm_path($realPath);

    return $realPath === $realRoot || strpos($realPath, $realRoot . '/') === 0;
}

function ws_safe_scan_path($root, $relative)
{
    $relative = str_replace("\0", '', (string) $relative);
    $relative = str_replace('\\', '/', $relative);
    $relative = ltrim($relative, '/');
    if ($relative === '' || strpos($relative, '..') !== false) {
        return false;
    }
    $full = rtrim($root, '/') . '/' . $relative;
    if (!ws_is_within($full, $root) || !is_file($full)) {
        return false;
    }

    return realpath($full);
}

function ws_line_at($content, $offset)
{
    return substr_count(substr($content, 0, max(0, (int) $offset)), "\n") + 1;
}

function ws_snippet($content, $offset, $length)
{
    $start = strrpos(substr($content, 0, $offset), "\n");
    $start = $start === false ? 0 : $start + 1;
    $end = strpos($content, "\n", $offset);
    if ($end === false) {
        $end = strlen($content);
    }
    $line = trim(str_replace("\r", '', substr($content, $start, $end - $start)));
    if (strlen($line) > 180) {
        $line = substr($line, 0, 177) . '...';
    }

    return $line;
}

function ws_append_reason(&$result, $score, $reason, $content, $matchOffset)
{
    $result['score'] += (int) $score;
    $entry = array(
        'reason' => $reason,
        'score' => (int) $score,
        'line' => $content === null ? 0 : ws_line_at($content, $matchOffset),
        'snippet' => $content === null ? '' : ws_snippet($content, $matchOffset, 160),
    );
    $result['reasons'][] = $entry;
}

function ws_is_scannable_filename($name)
{
    $lower = strtolower($name);
    $ext = strtolower(pathinfo($lower, PATHINFO_EXTENSION));

    if (in_array($ext, array('php', 'phtml', 'pht', 'phps', 'phar', 'php3', 'php4', 'php5', 'php7', 'php8', 'inc'), true)) {
        return true;
    }
    if ($lower === '.htaccess' || $lower === '.user.ini') {
        return true;
    }
    if (strpos($lower, '.php.') !== false || strpos($lower, '.phtml.') !== false) {
        return true;
    }

    return false;
}

function ws_detect_frameworks($root)
{
    $frameworks = array();

    if (
        file_exists($root . '/wp-config.php')
        || (file_exists($root . '/wp-load.php') && is_dir($root . '/wp-includes'))
    ) {
        $frameworks[] = 'wordpress';
    }

    if (
        file_exists($root . '/configuration.php')
        && (is_dir($root . '/libraries') || is_dir($root . '/administrator'))
    ) {
        $frameworks[] = 'joomla';
    }

    if (
        file_exists($root . '/core/lib/Drupal.php')
        || (file_exists($root . '/sites/default/settings.php') && is_dir($root . '/core'))
    ) {
        $frameworks[] = 'drupal';
    }

    return $frameworks;
}

function ws_framework_root_allowlist($framework)
{
    $lists = array(
        'wordpress' => array(
            'index.php', 'wp-config.php', 'wp-load.php', 'wp-blog-header.php',
            'wp-settings.php', 'wp-login.php', 'wp-cron.php', 'wp-mail.php',
            'wp-comments-post.php', 'wp-trackback.php', 'wp-signup.php',
            'wp-activate.php', 'wp-links-opml.php', 'wp-config-sample.php',
            'xmlrpc.php', 'wp-sitemap.php', 'wp-sitemap-core.php',
        ),
        'joomla' => array(
            'index.php', 'configuration.php', 'cli.php', 'web.config.php',
        ),
        'drupal' => array(
            'index.php', 'update.php', 'install.php', 'authorize.php', 'cron.php',
            'xmlrpc.php', 'robots.php', 'web.config.php',
        ),
    );

    return isset($lists[$framework]) ? $lists[$framework] : array();
}

function ws_is_writable_dir($relative)
{
    $relative = strtolower(ws_norm_path($relative));
    $parts = explode('/', $relative);
    $dirs = array_slice($parts, 0, count($parts) - 1);
    $writable = array(
        'uploads', 'upload', 'upfiles', 'files', 'file', 'media', 'images',
        'image', 'img', 'assets', 'cache', 'tmp', 'temp', 'log', 'logs',
        'wp-content/uploads', 'wp-content/cache', 'wp-content/tmp',
        'sites/default/files', 'sites/default/files/private',
    );
    $dirPath = strtolower(implode('/', $dirs));
    foreach ($writable as $w) {
        if ($dirPath === $w || strpos($dirPath, $w . '/') === 0) {
            return true;
        }
    }

    return false;
}

function ws_filename_checks($relative, $basename, $frameworks, &$res)
{
    $lowerBase = strtolower($basename);
    $lowerRel = strtolower(ws_norm_path($relative));
    $ext = strtolower(pathinfo($lowerBase, PATHINFO_EXTENSION));

    $known = array(
        'wso.php', 'wso2.php', 'c99.php', 'r57.php', 'shell.php', 'cmd.php',
        'backdoor.php', 'uploader.php', 'b374k.php', 'filesman.php', 'indoxploit.php',
        'webshell.php', 'web-shell.php', 'phpspy.php', 'phpshell.php', 'spy.php',
        'ank.php', 'up.php', 'upload.php', 'adminer.php', 'mysql.php', 'eval.php',
        '1.php', '2.php', '3.php', '4.php', '5.php', 'x.php', 'a.php', 'b.php',
    );
    if (in_array($lowerBase, $known, true)) {
        ws_append_reason($res, 7, 'Known suspicious webshell/uploader filename', null, 0);
    }

    if (in_array($ext, array('php', 'phtml', 'pht', 'phar', 'php3', 'php4', 'php5', 'php7', 'php8', 'inc'), true)) {
        if (ws_is_writable_dir($relative)) {
            ws_append_reason($res, 6, 'PHP file inside a writable/upload directory (foreign file)', null, 0);
        }
    }

    if (preg_match('/\.(jpg|jpeg|png|gif|webp|bmp|ico|svg|txt|zip|rar|pdf)\.(php\d?|phtml|pht|phar)$/i', $lowerBase)) {
        ws_append_reason($res, 7, 'Double extension with executable PHP suffix', null, 0);
    }
    if (preg_match('/\.(php\d?|phtml|pht|phar)\.(jpg|jpeg|png|gif|webp|bmp|ico|svg|txt|zip|rar|pdf)$/i', $lowerBase)) {
        ws_append_reason($res, 5, 'PHP-looking file with image/archive suffix', null, 0);
    }

    if (substr($lowerBase, 0, 1) === '.' && in_array($ext, array('php', 'phtml', 'pht', 'phar', 'php3', 'php4', 'php5', 'php7', 'php8'), true)) {
        ws_append_reason($res, 6, 'Hidden PHP file (dot-prefixed)', null, 0);
    }

    if (in_array($ext, array('php', 'phtml', 'pht', 'phar'), true) && ws_is_writable_dir($relative)) {
        if (preg_match('/^[a-z0-9_-]{2,8}\.(php\d?|phtml|pht|phar)$/i', $lowerBase)) {
            ws_append_reason($res, 3, 'Short/random filename in writable directory', null, 0);
        }
    }

    foreach ($frameworks as $framework) {
        if ($framework === 'wordpress') {
            if (strpos($lowerRel, 'wp-content/uploads/') === 0 && in_array($ext, array('php', 'phtml', 'pht', 'phar', 'php3', 'php4', 'php5', 'php7', 'php8'), true)) {
                ws_append_reason($res, 8, 'PHP file under WordPress wp-content/uploads (foreign file)', null, 0);
            }
            if (strpos($lowerRel, '/') === false && in_array($ext, array('php', 'phtml', 'pht', 'phar'), true)) {
                $allow = ws_framework_root_allowlist('wordpress');
                if (!in_array($lowerBase, $allow, true)) {
                    ws_append_reason($res, 5, 'Unexpected PHP file in WordPress root (foreign file)', null, 0);
                }
            }
        } elseif ($framework === 'joomla') {
            if ((strpos($lowerRel, 'images/') === 0 || strpos($lowerRel, 'tmp/') === 0 || strpos($lowerRel, 'cache/') === 0 || strpos($lowerRel, 'uploads/') === 0) && in_array($ext, array('php', 'phtml', 'pht', 'phar'), true)) {
                ws_append_reason($res, 7, 'PHP file in Joomla writable directory (foreign file)', null, 0);
            }
            if (strpos($lowerRel, '/') === false && in_array($ext, array('php', 'phtml', 'pht', 'phar'), true)) {
                $allow = ws_framework_root_allowlist('joomla');
                if (!in_array($lowerBase, $allow, true)) {
                    ws_append_reason($res, 5, 'Unexpected PHP file in Joomla root (foreign file)', null, 0);
                }
            }
        } elseif ($framework === 'drupal') {
            if ((strpos($lowerRel, 'sites/default/files/') === 0 || strpos($lowerRel, 'sites/') === 0 && strpos($lowerRel, '/files/') !== false) && in_array($ext, array('php', 'phtml', 'pht', 'phar'), true)) {
                ws_append_reason($res, 8, 'PHP file in Drupal files directory (foreign file)', null, 0);
            }
            if (strpos($lowerRel, '/') === false && in_array($ext, array('php', 'phtml', 'pht', 'phar'), true)) {
                $allow = ws_framework_root_allowlist('drupal');
                if (!in_array($lowerBase, $allow, true)) {
                    ws_append_reason($res, 5, 'Unexpected PHP file in Drupal root (foreign file)', null, 0);
                }
            }
        }
    }
}

function ws_content_checks($content, $relative, $basename, &$res)
{
    $patterns = array(
        array('/\beval\s*\(/i', 7, 'PHP eval() usage'),
        array('/\bassert\s*\(/i', 4, 'PHP assert() usage'),
        array('/\bcreate_function\s*\(/i', 5, 'PHP create_function() usage'),
        array('/\b(shell_exec|system|passthru|popen|proc_open|pcntl_exec)\s*\(/i', 7, 'Dangerous command execution function'),
        array('/\bexec\s*\(/i', 6, 'PHP exec() usage'),
        array('/\bpreg_replace\s*\([^\n]{0,300}\/e[^a-z0-9]/i', 8, 'preg_replace() with /e evaluator'),
        array('/\b(?:include|require)(?:_once)?\s*\(?\s*\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\b/i', 9, 'Dynamic include/require of request data'),
        array('/\b(?:eval|assert)\s*\([^\n]{0,200}\$_(?:GET|POST|REQUEST|COOKIE|FILES)/i', 9, 'eval/assert directly on request data'),
        array('/\bcall_user_func(?:_array)?\s*\([^\n]{0,200}\$_(?:GET|POST|REQUEST|COOKIE)/i', 8, 'call_user_func on request data'),
        array('/\bmove_uploaded_file\s*\(/i', 4, 'File upload handling'),
        array('/\bfile_put_contents\s*\([^\n]{0,200}\$_(?:GET|POST|REQUEST|COOKIE)/i', 8, 'file_put_contents from request data'),
        array('/\bfwrite\s*\([^\n]{0,200}\$_(?:GET|POST|REQUEST|COOKIE)/i', 6, 'fwrite from request data'),
        array('/\bbase64_decode\s*\(/i', 3, 'base64_decode() usage'),
        array('/\b(?:gzinflate|gzuncompress|gzdecode|str_rot13|hex2bin)\s*\(/i', 4, 'Encoded payload helper function'),
        array('/\b(?:eval|assert)\s*\([^\n]{0,200}(?:base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin)\s*\(/i', 9, 'eval/assert on decoded payload'),
        array('/\b(unserialize|json_decode)\s*\([^\n]{0,200}\$_(?:GET|POST|REQUEST|COOKIE)/i', 5, 'Deserialization of request data'),
        array('/\bfsockopen\s*\(|\bstream_socket_client\s*\(/i', 3, 'Outbound socket call'),
        array('/\bcurl_exec\s*\(/i', 2, 'curl_exec() usage'),
        array('/\bmail\s*\([^\n]{0,200}\$_(?:GET|POST|REQUEST|COOKIE)/i', 4, 'mail() with request data'),
        array('/\b(?:system|exec|shell_exec|passthru|eval)\s*\(\s*\$_(?:POST|GET|REQUEST|COOKIE)/i', 9, 'Dangerous function invoked on request data'),
        array('/\b(?:WSO\s*shell|b374k|r57\s*shell|c99\s*shell|FilesMan|IndoXploit|PHPShell|WebShell\s*by|Shell\s*v[0-9])/i', 8, 'Known webshell signature'),
        array('/GIF89a/i', 4, 'GIF header inside PHP file'),
        array('/<script[^>]+language\s*=\s*["\']?php/i', 4, 'Legacy PHP script tag'),
        array('/\b(?:auto_prepend_file|auto_append_file)\s*=/i', 6, 'auto_prepend_file / auto_append_file directive'),
        array('/\bAddType\s+application\/x-httpd-php/i', 6, 'Apache PHP handler directive'),
    );

    foreach ($patterns as $pat) {
        if (preg_match($pat[0], $content, $m, PREG_OFFSET_CAPTURE)) {
            $offset = isset($m[0][1]) ? $m[0][1] : 0;
            $score = $pat[1];
            if ($pat[2] === 'PHP eval() usage' && preg_match('/eval\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)/i', $content)) {
                $score = 9;
            }
            ws_append_reason($res, $score, $pat[2], $content, $offset);
        }
    }

    if (preg_match('/[A-Za-z0-9+\/]{100,}={0,2}/', $content, $m, PREG_OFFSET_CAPTURE)) {
        ws_append_reason($res, 4, 'Long base64-like encoded blob', $content, $m[0][1]);
    }
    if (preg_match('/(?:\\x[0-9a-fA-F]{2}){8,}/', $content, $m, PREG_OFFSET_CAPTURE)) {
        ws_append_reason($res, 6, 'Long hex-encoded string', $content, $m[0][1]);
    }

    if (preg_match('/(?<!\x60)\x60[^\x60\n]{3,}\x60(?!\x60)/', $content, $m, PREG_OFFSET_CAPTURE)) {
        ws_append_reason($res, 4, 'Backtick execution operator', $content, $m[0][1]);
    }

    $lines = preg_split('/\r\n|\r|\n/', $content);
    foreach ($lines as $idx => $line) {
        if (strlen($line) > 1500 && preg_match('/eval|base64_decode|gzinflate|shell_exec|system|exec|assert|preg_replace/i', $line)) {
            ws_append_reason($res, 5, 'Very long obfuscated line with suspicious function (line ' . ($idx + 1) . ')', $content, 0);
            break;
        }
    }

    if (preg_match('/\$\$[a-zA-Z_]/', $content) && preg_match('/\$_(GET|POST|REQUEST|COOKIE)/', $content)) {
        ws_append_reason($res, 5, 'Variable variables combined with request data', $content, 0);
    }
}

function ws_scan_file($path, $relative, $frameworks, $config)
{
    $basename = basename($path);
    $res = array(
        'path' => $path,
        'relative' => ws_norm_path($relative),
        'size' => @filesize($path),
        'mtime' => @filemtime($path),
        'score' => 0,
        'reasons' => array(),
        'scannable' => ws_is_scannable_filename($basename),
    );

    if (!$res['scannable']) {
        return $res;
    }

    ws_filename_checks($relative, $basename, $frameworks, $res);

    $max = (int) $config['max_file_size'];
    $handle = @fopen($path, 'rb');
    if (!$handle) {
        return $res;
    }
    $content = @fread($handle, $max);
    @fclose($handle);
    if ($content === false) {
        $content = '';
    }

    if ($content !== '') {
        ws_content_checks($content, $relative, $basename, $res);
    }

    return $res;
}

function ws_permission_string($path)
{
    $perms = @fileperms($path);
    if ($perms === false) {
        return '????';
    }

    return substr(sprintf('%o', $perms), -4);
}

function ws_scan_tree($root, $config)
{
    $frameworks = ws_detect_frameworks($root);
    $exclude = array_flip($config['exclude_dirs']);
    $results = array();
    $unreadable = array();
    $stats = array(
        'files_scanned' => 0,
        'files_flagged' => 0,
        'unreadable' => 0,
        'bytes_scanned' => 0,
        'dirs_scanned' => 0,
        'frameworks' => $frameworks,
        'started_at' => microtime(true),
    );
    $self = __FILE__;

    $walk = function ($dir) use (&$walk, &$results, &$unreadable, &$stats, $root, $exclude, $frameworks, $config, $self) {
        if (@is_link($dir) || !@is_dir($dir)) {
            return;
        }
        $stats['dirs_scanned']++;
        $entries = @scandir($dir);
        if ($entries === false) {
            $unreadable[] = array(
                'relative' => ws_rel_path($dir, $root),
                'type' => 'directory',
                'perms' => ws_permission_string($dir),
                'reason' => 'Directory is not readable (permission denied or access restricted)',
            );
            $stats['unreadable']++;
            return;
        }
        foreach ($entries as $entry) {
            if ($entry === '.' || $entry === '..') {
                continue;
            }
            if (isset($exclude[$entry])) {
                continue;
            }
            $path = $dir . '/' . $entry;
            if (@is_link($path)) {
                continue;
            }
            if (@is_dir($path)) {
                $walk($path);
                continue;
            }
            if (!@is_file($path)) {
                continue;
            }
            if (realpath($path) === realpath($self)) {
                continue;
            }
            $stats['files_scanned']++;
            if (!@is_readable($path)) {
                $unreadable[] = array(
                    'relative' => ws_rel_path($path, $root),
                    'type' => 'file',
                    'perms' => ws_permission_string($path),
                    'reason' => 'File is not readable (permission denied)',
                );
                $stats['unreadable']++;
                continue;
            }
            if (!ws_is_scannable_filename($entry)) {
                continue;
            }
            $relative = ws_rel_path($path, $root);
            $result = ws_scan_file($path, $relative, $frameworks, $config);
            if (!$result['scannable']) {
                continue;
            }
            $stats['bytes_scanned'] += isset($result['size']) ? (int) $result['size'] : 0;
            if ($result['score'] >= $config['min_score']) {
                $stats['files_flagged']++;
                $result['severity'] = $result['score'] >= 15 ? 'high' : ($result['score'] >= 9 ? 'medium' : 'low');
                $results[] = $result;
            }
        }
    };

    $walk($root);

    usort($results, function ($a, $b) {
        if ($a['score'] === $b['score']) {
            return strcmp($a['relative'], $b['relative']);
        }

        return $b['score'] - $a['score'];
    });

    usort($unreadable, function ($a, $b) {
        return strcmp($a['relative'], $b['relative']);
    });

    $stats['duration'] = round(microtime(true) - $stats['started_at'], 2);

    return array($results, $stats, $unreadable);
}

function ws_quarantine_prepare($dir)
{
    if (!is_dir($dir)) {
        @mkdir($dir, 0755, true);
    }
    if (!is_dir($dir)) {
        return false;
    }
    $ht = $dir . '/.htaccess';
    if (!file_exists($ht)) {
        @file_put_contents($ht, "<IfModule mod_authz_core.c>\n    Require all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\n    Order allow,deny\n    Deny from all\n</IfModule>\n");
    }
    if (!file_exists($dir . '/index.html')) {
        @file_put_contents($dir . '/index.html', '');
    }

    return true;
}

function ws_quarantine_file($path, $root, $config, $reasons)
{
    if (!ws_is_within($path, $root)) {
        return array(false, 'Refusing to quarantine a path outside the scan root.');
    }
    $qReal = realpath($config['quarantine_dir']);
    if ($qReal !== false) {
        $pathReal = ws_norm_path(realpath($path));
        if (strpos($pathReal, rtrim(ws_norm_path($qReal), '/') . '/') === 0) {
            return array(false, 'File is already inside quarantine.');
        }
    }
    if (!ws_quarantine_prepare($config['quarantine_dir'])) {
        return array(false, 'Unable to create quarantine directory.');
    }

    $real = realpath($path);
    $realRoot = rtrim(ws_norm_path(realpath($root)), '/');
    $relative = ltrim(substr(ws_norm_path($real), strlen($realRoot)), '/');
    $dest = rtrim($config['quarantine_dir'], '/') . '/' . $relative . '.quarantine';
    $destDir = dirname($dest);
    if (!is_dir($destDir)) {
        @mkdir($destDir, 0755, true);
    }
    if (file_exists($dest)) {
        $dest .= '.' . date('YmdHis') . '.' . substr(md5(uniqid('', true)), 0, 6);
    }

    $size = @filesize($real);
    $hash = function_exists('hash_file') ? @hash_file('sha256', $real) : @sha1_file($real);
    $moved = @rename($real, $dest);
    if (!$moved) {
        $moved = @copy($real, $dest);
        if ($moved) {
            @unlink($real);
        }
    }
    if (!$moved) {
        return array(false, 'Failed to move file to quarantine.');
    }

    $meta = array(
        'quarantined_at' => date('c'),
        'original_relative_path' => $relative,
        'quarantine_path' => ws_rel_path($dest, $root),
        'size' => $size,
        'sha256' => $hash,
        'reasons' => is_array($reasons) ? $reasons : array(),
    );
    @file_put_contents($dest . '.meta.json', json_encode($meta));
    @file_put_contents($config['quarantine_dir'] . '/manifest.log', json_encode($meta) . "\n", FILE_APPEND | LOCK_EX);

    return array(true, 'Moved to quarantine: ' . $meta['quarantine_path']);
}

/* -------------------------------------------------------------------------
 * Actions
 * ---------------------------------------------------------------------- */
if (isset($_SERVER['REQUEST_METHOD']) && $_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action'])) {
    if (!isset($_POST['token']) || !is_string($_POST['token']) || $_POST['token'] !== $WS_TOKEN) {
        die('Invalid CSRF token. Reload the scanner and try again.');
    }
    if ($_POST['action'] === 'quarantine') {
        if (empty($WS_CONFIG['allow_quarantine'])) {
            die('Quarantine action is disabled in configuration.');
        }
        $path = ws_safe_scan_path($WS_CONFIG['root'], isset($_POST['file']) ? $_POST['file'] : '');
        if (!$path) {
            $_SESSION['ws_flash'] = 'Invalid or missing file path.';
            $_SESSION['ws_flash_ok'] = false;
        } else {
            $reasons = array();
            if (isset($_POST['reasons']) && is_string($_POST['reasons'])) {
                $reasons = json_decode($_POST['reasons'], true);
                if (!is_array($reasons)) {
                    $reasons = array($_POST['reasons']);
                }
            }
            $out = ws_quarantine_file($path, $WS_CONFIG['root'], $WS_CONFIG, $reasons);
            $_SESSION['ws_flash'] = $out[1];
            $_SESSION['ws_flash_ok'] = $out[0];
        }
        $selfUrl = basename(__FILE__);
        header('Location: ' . $selfUrl . '?done=1');
        exit;
    }
}

/* -------------------------------------------------------------------------
 * View mode
 * ---------------------------------------------------------------------- */
$viewError = '';
$viewRelative = '';
$viewAnalysis = null;
$viewContent = '';
if (isset($_GET['view'])) {
    $viewPath = ws_safe_scan_path($WS_CONFIG['root'], $_GET['view']);
    if (!$viewPath) {
        $viewError = 'File not found or path is invalid.';
    } else {
        $viewRelative = ws_rel_path($viewPath, $WS_CONFIG['root']);
        $frameworks = ws_detect_frameworks($WS_CONFIG['root']);
        $viewAnalysis = ws_scan_file($viewPath, $viewRelative, $frameworks, $WS_CONFIG);
        $max = (int) $WS_CONFIG['max_file_size'];
        $handle = @fopen($viewPath, 'rb');
        $viewContent = $handle ? @fread($handle, $max) : '';
        if ($handle) {
            @fclose($handle);
        }
        $viewContent = (string) $viewContent;
    }
}

/* -------------------------------------------------------------------------
 * Scan (dashboard)
 * ---------------------------------------------------------------------- */
$scan = null;
if (!isset($_GET['view'])) {
    $scan = ws_scan_tree($WS_CONFIG['root'], $WS_CONFIG);
}

$flash = isset($_SESSION['ws_flash']) ? $_SESSION['ws_flash'] : null;
$flashOk = isset($_SESSION['ws_flash_ok']) ? $_SESSION['ws_flash_ok'] : false;
unset($_SESSION['ws_flash'], $_SESSION['ws_flash_ok']);

?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>PHP Webshell Scanner</title>
    <style>
        :root { --bg:#0f172a; --panel:#111c33; --line:#243247; --text:#e5edf8; --muted:#93a4bc; --accent:#8b5cf6; --danger:#ef4444; --warn:#f59e0b; --ok:#22c55e; }
        * { box-sizing: border-box; }
        body { margin:0; background:var(--bg); color:var(--text); font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Arial,sans-serif; }
        a { color:#c4b5fd; }
        .wrap { max-width:1280px; margin:0 auto; padding:24px 18px 60px; }
        .banner { border:1px solid #7c2d12; background:#2a1511; color:#fed7aa; padding:12px 14px; border-radius:10px; margin-bottom:18px; }
        .banner strong { color:#fff; }
        .card { background:var(--panel); border:1px solid var(--line); border-radius:12px; padding:16px; margin-bottom:16px; }
        .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; }
        .stat { background:#0b1426; border:1px solid var(--line); border-radius:10px; padding:12px; }
        .stat .k { color:var(--muted); font-size:12px; } .stat .v { font-size:20px; font-weight:700; margin-top:4px; }
        h1 { margin:0 0 6px; font-size:22px; } h2 { font-size:16px; margin:0 0 12px; }
        .muted { color:var(--muted); } .flash { padding:10px 12px; border-radius:8px; margin-bottom:14px; border:1px solid var(--line); background:#1d2a42; }
        .flash.ok { border-color:#166534; background:#0f2417; color:#bbf7d0; }
        table { width:100%; border-collapse:collapse; font-size:13px; }
        th, td { text-align:left; padding:10px 8px; border-bottom:1px solid var(--line); vertical-align:top; }
        th { color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:.04em; }
        .path { font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; word-break:break-all; }
        .score { display:inline-block; min-width:30px; text-align:center; padding:2px 7px; border-radius:999px; font-weight:700; }
        .score.high { background:#7f1d1d; color:#fecaca; } .score.medium { background:#78350f; color:#fde68a; } .score.low { background:#1e3a5f; color:#bfdbfe; }
        .reasons { margin:0; padding-left:16px; color:#cbd5e1; } .reasons li { margin:2px 0; }
        .snippet { font-family:monospace; font-size:11px; color:#94a3b8; word-break:break-all; }
        .actions { display:flex; gap:6px; flex-wrap:wrap; }
        .btn { display:inline-block; border:1px solid var(--line); background:#18263f; color:var(--text); padding:5px 9px; border-radius:6px; text-decoration:none; font-size:12px; cursor:pointer; }
        .btn:hover { background:#243456; } .btn.danger { border-color:#7f1d1d; background:#3b1212; color:#fecaca; } .btn.danger:hover { background:#5b1919; }
        .toolbar { display:flex; justify-content:space-between; gap:10px; align-items:center; flex-wrap:wrap; margin-bottom:12px; }
        .code { background:#070d19; border:1px solid var(--line); border-radius:10px; padding:14px; overflow:auto; font:12px/1.55 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; white-space:pre; }
        .code .ln { color:#475569; user-select:none; display:inline-block; width:46px; text-align:right; padding-right:12px; }
        .code .line { display:block; }
        .empty { padding:28px; text-align:center; color:var(--muted); }
    </style>
</head>
<body>
<div class="wrap">
    <div class="banner">
        <strong>⚠ Security warning:</strong> this scanner has no authentication. Delete it from the server or restrict access at the web-server level immediately after use.
    </div>

    <?php if ($flash !== null): ?>
        <div class="flash <?php echo $flashOk ? 'ok' : ''; ?>"><?php echo ws_h($flash); ?></div>
    <?php endif; ?>

    <?php if (isset($_GET['view'])): ?>
        <div class="card">
            <h1>File inspection</h1>
            <?php if ($viewError !== ''): ?>
                <p><?php echo ws_h($viewError); ?></p>
            <?php else: ?>
                <p class="path"><?php echo ws_h($viewRelative); ?> <span class="muted">(<?php echo number_format((int) $viewAnalysis['size']); ?> bytes, modified <?php echo date('Y-m-d H:i:s', (int) $viewAnalysis['mtime']); ?>)</span></p>
                <?php if (!empty($viewAnalysis['reasons'])): ?>
                    <div class="card" style="margin-top:12px">
                        <h2>Detection score: <?php echo (int) $viewAnalysis['score']; ?></h2>
                        <ul class="reasons">
                            <?php foreach ($viewAnalysis['reasons'] as $reason): ?>
                                <li><strong>+<?php echo (int) $reason['score']; ?></strong> <?php echo ws_h($reason['reason']); ?><?php if (!empty($reason['line'])): ?> <span class="muted">(line <?php echo (int) $reason['line']; ?>)</span><?php endif; ?><?php if ($reason['snippet'] !== ''): ?><div class="snippet"><?php echo ws_h($reason['snippet']); ?></div><?php endif; ?></li>
                            <?php endforeach; ?>
                        </ul>
                    </div>
                <?php endif; ?>
                <div class="actions" style="margin:12px 0">
                    <a class="btn" href="<?php echo ws_h(basename(__FILE__)); ?>">Back to scan</a>
                    <?php if (!empty($WS_CONFIG['allow_quarantine'])): ?>
                        <form method="post" style="display:inline" onsubmit="return confirm('Move this file to .quarantine?');">
                            <input type="hidden" name="action" value="quarantine">
                            <input type="hidden" name="token" value="<?php echo ws_h($WS_TOKEN); ?>">
                            <input type="hidden" name="file" value="<?php echo ws_h($viewRelative); ?>">
                            <input type="hidden" name="reasons" value="<?php echo ws_h(json_encode($viewAnalysis['reasons'])); ?>">
                            <button class="btn danger" type="submit">Quarantine this file</button>
                        </form>
                    <?php endif; ?>
                </div>
                <div class="code"><?php
                    $lineNo = 1;
                    $lines = preg_split('/\r\n|\r|\n/', $viewContent);
                    foreach ($lines as $line) {
                        echo '<span class="line"><span class="ln">' . $lineNo . '</span>' . ws_h($line) . "</span>\n";
                        $lineNo++;
                    }
                ?></div>
            <?php endif; ?>
        </div>
    <?php else: ?>
        <?php list($results, $stats, $unreadable) = $scan; ?>
        <div class="card">
            <div class="toolbar">
                <div>
                    <h1>PHP Webshell Scanner</h1>
                    <div class="muted">Root: <span class="path"><?php echo ws_h($WS_CONFIG['root']); ?></span></div>
                </div>
                <div class="actions">
                    <a class="btn" href="<?php echo ws_h(basename(__FILE__)); ?>">Re-scan</a>
                </div>
            </div>
            <div class="grid">
                <div class="stat"><div class="k">Files scanned</div><div class="v"><?php echo number_format((int) $stats['files_scanned']); ?></div></div>
                <div class="stat"><div class="k">Suspected files</div><div class="v"><?php echo number_format((int) $stats['files_flagged']); ?></div></div>
                <div class="stat"><div class="k">Unreadable</div><div class="v"><?php echo number_format((int) $stats['unreadable']); ?></div></div>
                <div class="stat"><div class="k">Directories</div><div class="v"><?php echo number_format((int) $stats['dirs_scanned']); ?></div></div>
                <div class="stat"><div class="k">Duration</div><div class="v"><?php echo ws_h($stats['duration']); ?>s</div></div>
                <div class="stat"><div class="k">Frameworks detected</div><div class="v" style="font-size:14px"><?php echo $stats['frameworks'] ? ws_h(implode(', ', $stats['frameworks'])) : 'None'; ?></div></div>
            </div>
        </div>

        <div class="card">
            <h2>Suspected files <span class="muted">(score >= <?php echo (int) $WS_CONFIG['min_score']; ?>)</span></h2>
            <?php if (empty($results)): ?>
                <div class="empty">No suspected webshell files found at the current threshold.</div>
            <?php else: ?>
                <div style="overflow:auto">
                <table>
                    <thead><tr><th>File</th><th>Score</th><th>Detection reasons</th><th>Size / modified</th><th>Actions</th></tr></thead>
                    <tbody>
                    <?php foreach ($results as $item): ?>
                        <tr>
                            <td class="path"><?php echo ws_h($item['relative']); ?></td>
                            <td><span class="score <?php echo ws_h($item['severity']); ?>"><?php echo (int) $item['score']; ?></span></td>
                            <td>
                                <ul class="reasons">
                                <?php foreach ($item['reasons'] as $reason): ?>
                                    <li><strong>+<?php echo (int) $reason['score']; ?></strong> <?php echo ws_h($reason['reason']); ?><?php if (!empty($reason['line'])): ?> <span class="muted">(line <?php echo (int) $reason['line']; ?>)</span><?php endif; ?><?php if ($reason['snippet'] !== ''): ?><div class="snippet"><?php echo ws_h($reason['snippet']); ?></div><?php endif; ?></li>
                                <?php endforeach; ?>
                                </ul>
                            </td>
                            <td class="muted"><?php echo number_format((int) $item['size']); ?> B<br><?php echo date('Y-m-d H:i:s', (int) $item['mtime']); ?></td>
                            <td>
                                <div class="actions">
                                    <a class="btn" href="?view=<?php echo rawurlencode($item['relative']); ?>">View</a>
                                    <?php if (!empty($WS_CONFIG['allow_quarantine'])): ?>
                                        <form method="post" style="display:inline" onsubmit="return confirm('Move this file to .quarantine?');">
                                            <input type="hidden" name="action" value="quarantine">
                                            <input type="hidden" name="token" value="<?php echo ws_h($WS_TOKEN); ?>">
                                            <input type="hidden" name="file" value="<?php echo ws_h($item['relative']); ?>">
                                            <input type="hidden" name="reasons" value="<?php echo ws_h(json_encode($item['reasons'])); ?>">
                                            <button class="btn danger" type="submit">Quarantine</button>
                                        </form>
                                    <?php endif; ?>
                                </div>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
                </div>
            <?php endif; ?>
        </div>

        <div class="card">
            <h2>Unreadable files &amp; folders <span class="muted">(non-readable permissions)</span></h2>
            <?php if (empty($unreadable)): ?>
                <div class="empty">No unreadable files or folders found.</div>
            <?php else: ?>
                <div style="overflow:auto">
                <table>
                    <thead><tr><th>Path</th><th>Type</th><th>Permissions</th><th>Reason</th><th>Actions</th></tr></thead>
                    <tbody>
                    <?php foreach ($unreadable as $item): ?>
                        <tr>
                            <td class="path"><?php echo ws_h($item['relative']); ?></td>
                            <td><?php echo ws_h($item['type']); ?></td>
                            <td><span class="score low"><?php echo ws_h($item['perms']); ?></span></td>
                            <td class="muted"><?php echo ws_h($item['reason']); ?></td>
                            <td>
                                <?php if ($item['type'] === 'file' && !empty($WS_CONFIG['allow_quarantine'])): ?>
                                    <form method="post" style="display:inline" onsubmit="return confirm('Move this unreadable file to .quarantine?');">
                                        <input type="hidden" name="action" value="quarantine">
                                        <input type="hidden" name="token" value="<?php echo ws_h($WS_TOKEN); ?>">
                                        <input type="hidden" name="file" value="<?php echo ws_h($item['relative']); ?>">
                                        <input type="hidden" name="reasons" value="<?php echo ws_h(json_encode(array($item['reason']))); ?>">
                                        <button class="btn danger" type="submit">Quarantine</button>
                                    </form>
                                <?php else: ?>
                                    <span class="muted">—</span>
                                <?php endif; ?>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
                </div>
            <?php endif; ?>
        </div>

        <div class="card">
            <h2>Quarantine</h2>
            <p class="muted">Quarantined files are moved to <span class="path"><?php echo ws_h(ws_rel_path($WS_CONFIG['quarantine_dir'], $WS_CONFIG['root'])); ?>/</span> with a .quarantine suffix and metadata JSON. An .htaccess deny rule is written there when possible.</p>
        </div>
    <?php endif; ?>
</div>
</body>
</html>

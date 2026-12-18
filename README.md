# PHP Webshell Scanner

A single-file, dependency-free PHP webshell scanner for auditing a website document root. Upload `webshell-scanner.php` into the doc root and open it in a browser.

![PHP Webshell Scanner screenshot](docs/screenshot.png)

> **Security warning**: the scanner intentionally has **no authentication** (as requested for drop-in incident response). Anyone who can reach the URL can view suspected files and quarantine them. Delete the script or restrict it at the web-server level immediately after the investigation.

## Features

- Single file, zero dependencies.
- Compatible with PHP 5.3+ through PHP 8.x (tested on PHP 8.5).
- Recursive scan of a document root, with a browser UI.
- Mixed detection signals:
  - Dangerous PHP functions: `eval`, `assert`, `shell_exec`, `system`, `exec`, `passthru`, `popen`, `proc_open`, backticks, `preg_replace /e`, dynamic `include`/`require`, upload/move functions, request-driven file writes, etc.
  - Obfuscation / encoding: `base64_decode`, `gzinflate`, `gzuncompress`, `str_rot13`, `hex2bin`, long base64-like blobs, long hex strings, very long suspicious lines, variable variables, decoded payloads passed to `eval`.
  - Known webshell markers/filenames: WSO, b374k, r57, c99, FilesMan, IndoXploit, PHPShell, `shell.php`, `cmd.php`, `uploader.php`, etc.
  - Filename heuristics: double extensions (`image.jpg.php`), hidden PHP files, short/random names in writable directories.
  - Framework-aware checks: auto-detects **WordPress**, **Joomla**, and **Drupal**; flags PHP files in uploads/media/cache directories and unexpected PHP files in framework roots.
  - `.htaccess` / `.user.ini` directives such as `AddType application/x-httpd-php` and `auto_prepend_file`.
- Results table with score, severity, matched reasons, line numbers and snippets.
- **View** suspected file source in-browser.
- **Unreadable paths**: lists files and folders the scanner cannot read (permission denied / access restricted) with permission bits, and allows quarantining unreadable files.
- **Quarantine**: moves file into `.quarantine/` inside the doc root, preserves original relative path with a `.quarantine` suffix (non-executable), writes metadata JSON + `.quarantine/manifest.log`, and adds an Apache deny `.htaccess` when possible.
- CSRF token for the browser action forms.

## Usage

1. Copy `webshell-scanner.php` into the website document root (by default the scan root is taken from `$_SERVER['DOCUMENT_ROOT']`, falling back to `__DIR__`; you can override `root` in `$WS_CONFIG`).
2. Open `https://your-site.example/webshell-scanner.php`.
3. Review the suspected files list (sorted by score). Use **View** to inspect a file before acting.
4. Use **Quarantine** on confirmed malicious files. Inspect the content first; false positives are possible, especially custom code in writable folders.
5. Recommended after investigation:
   - Move `.quarantine/` outside the doc root or download it and archive it securely.
   - Delete `webshell-scanner.php`.
   - If you must keep it, restrict access by IP / HTTP auth / VPN (but note the script itself has no auth).

## Configuration

Edit `$WS_CONFIG` at the top of `webshell-scanner.php`:

```php
$WS_CONFIG = array(
    'root' => $WS_ROOT,                        // DOCUMENT_ROOT (fallback: __DIR__)
    'quarantine_dir' => rtrim($WS_ROOT, '/') . '/.quarantine',
    'exclude_dirs' => array('.quarantine', '.git', 'node_modules'),
    'max_file_size' => 5 * 1024 * 1024,        // bytes read per file
    'min_score' => 5,
    'allow_quarantine' => true,
);
```

## Detection methodology and research notes

There is no single reliable indicator for a webshell; effective scans combine heuristics and analyst review. This tool follows a practical layered approach used by incident-response scanners:

1. **Command/execution primitives** — PHP shells must ultimately execute commands, evaluate code, or read/write files using request-controlled data. Looking for the execution sink alone can be noisy because frameworks/plugins use these functions legitimately; correlation with request superglobals raises confidence.
2. **Obfuscation and encoding** — attackers commonly hide payloads with `base64_decode`, compression (`gzinflate`), rotation/hex encoding, concatenated strings, or long encoded blobs. The scanner flags both the decoder call and the suspicious encoded blob.
3. **Webshell signatures** — known families (WSO, b374k, c99, r57, China Chopper-style one-liners, uploaders) have distinctive markers and filenames.
4. **Foreign-file heuristics** — in known CMS installations (WordPress/Joomla/Drupal), executable PHP files inside upload/media/cache directories or unexpected root PHP files are high-signal anomalies. A real integrity baseline (core checksums) is stronger than filename heuristics; this tool is intentionally dependency-free and uses directory/allowlist rules instead.
5. **Analyst review** — every finding exposes its score, reason, matching line and snippet, and the file can be viewed in full before quarantine.

### References / further reading

- OWASP Web Security Testing Guide (WSTG) — file upload / malicious file and webshell testing.
- OWASP Community — Web Shell.
- SANS Institute Reading Room — detecting web shells and post-exploitation web backdoors.
- Neo23x0/signature-base — community YARA signatures including webshell rules.
- Elastic Security Labs / Sigma — public detection rules for webshell behavior.
- SpiderLabs / ModSecurity community rules — webshell and backdoor signatures.

## Limitations

- Heuristic scanners produce false positives and false negatives. Always review suspicious files before deleting/quarantining.
- Scans only the configured root; it does not verify core file integrity against official checksums.
- Very large doc roots may take time; PHP execution time limit is disabled for the scan.
- Source inspection is file-content based (does not execute the suspicious files).
- PHP 5.3+ is targeted for compatibility, but PHP 5.x is EOL and should not be used to host the scanner on the public internet.

## License

MIT

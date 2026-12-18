# Webshell Detection Research Notes

## What web shells are

A webshell is a script (commonly PHP, ASP/ASPX, JSP) uploaded or written to a web server that lets an attacker execute commands, evaluate code, read/write files, upload/download data, or pivot into the internal network through HTTP requests. PHP webshells often appear as:

- One-liner file managers / command shells (e.g. `<?php system($_GET['c']); ?>`).
- Obfuscated payloads (base64, gzinflate/gzuncompress, str_rot13, hex escaping, concatenated strings).
- Hidden files inside uploads/media/cache directories, or files with double extensions (`avatar.jpg.php`).
- Known families/tools (WSO, b374k, c99, r57, FilesMan, IndoXploit, China Chopper-style backdoors).
- Malicious `.htaccess` / `.user.ini` directives that map image files to PHP or auto-prepend an attacker file.

## Detection layers used by this scanner

1. **Dangerous sinks** — `eval`, `assert`, `shell_exec`, `system`, `exec`, `passthru`, `popen`, `proc_open`, `pcntl_exec`, backtick execution, `preg_replace /e`, `create_function`.
2. **Tainted input flow heuristics** — dangerous sinks combined with `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `$_FILES`, or `$_SERVER`; dynamic `include`/`require`; request-driven `file_put_contents`/`fwrite`; upload handling (`move_uploaded_file`).
3. **Encoded/obfuscated payloads** — decoder functions (`base64_decode`, `gzinflate`, `gzuncompress`, `gzdecode`, `str_rot13`, `hex2bin`), long base64-like blobs (100+ chars), long hex escape runs, very long suspicious single lines, variable variables combined with request data.
4. **Signatures** — known webshell family markers and filenames (WSO, b374k, r57, c99, FilesMan, IndoXploit, PHPShell, common uploader/shell names).
5. **Filename and location heuristics** — double extensions, hidden dot-prefixed PHP, short/random names in writable directories, PHP files under uploads/media/cache/tmp.
6. **Framework-aware foreign-file checks** — detect WordPress, Joomla, and Drupal markers; flag PHP in framework upload/files directories and unexpected PHP files in the web root of the CMS (compared against a small root allowlist).
7. **Server config abuse** — `AddType application/x-httpd-php`, `auto_prepend_file` / `auto_append_file`, `.user.ini`.
8. **Analyst review** — each match carries a score, reasons, line number and code snippet, and the browser UI can show the full file before action. Suspected files can be moved to `.quarantine/` with metadata for forensics.

## Why a layered approach

A single indicator is weak:

- Frameworks and plugins legitimately use `exec`, `file_put_contents`, `base64_decode`, etc.
- Many shells intentionally avoid literal function names using string concatenation, variable functions, or encoded payloads.
- Attackers often choose predictable names/locations, but legitimate custom scripts can also live in writable folders.

Scoring multiple weak indicators together (for example: PHP file in uploads + `eval` + request input) produces fewer false positives than any one check alone.

## Stronger follow-up checks

For production incident response, complement this scanner with:

- Core file integrity verification against official framework checksums (WordPress core checksums API, Drupal/Joomla manifests).
- File modification timeline correlation against access logs and web-server error logs.
- YARA rules (community webshell signatures) and WAF/EDR alert review.
- Review of recently modified files, file ownership/permissions, and `.htaccess` / `.user.ini` diffs.
- Quarantine + preserve metadata before deletion; take a full snapshot for forensics if compromise is confirmed.

## References

- OWASP Web Security Testing Guide (WSTG) — file upload and webshell testing guidance.
- OWASP Community — Web Shell.
- SANS Institute Reading Room — detecting webshells and web backdoors.
- Neo23x0/signature-base — community YARA rules including webshell signatures.
- SigmaHQ / Elastic Security — detection rules for webshell activity.
- ModSecurity / OWASP CRS — webshell and backdoor rule sets.

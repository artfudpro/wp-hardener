# wp-hardener

Audit a WordPress installation for security hardening issues — and apply
the safe fixes automatically. Pure Python standard library, no installs,
runs anywhere Python 3.8+ runs: Termux (Android), Linux, Windows, macOS.

Companion to [webshell-detector](https://github.com/artfudpro/webshell-detector):
that one hunts planted backdoors, this one closes the doors they came
through.

## Quick start

```bash
git clone https://github.com/artfudpro/wp-hardener
cd wp-hardener

# Audit only (read-only)
python3 wp_hardener.py audit /path/to/wordpress

# See what would be fixed (dry-run, changes nothing)
python3 wp_hardener.py audit /path/to/wordpress --fix

# Apply safe fixes (backups kept, nothing deleted)
python3 wp_hardener.py audit /path/to/wordpress --fix --yes

# Also force SSL for wp-admin (only if HTTPS already works)
python3 wp_hardener.py audit /path/to/wordpress --fix --yes --force-ssl

# Machine-readable report (cron/CI; exit code 2 = serious findings)
python3 wp_hardener.py audit /path/to/wordpress --json
```

On Termux: `pkg install python git`, then the same commands.

## What it checks

Score 0–100 with explained findings, worst first:

| Check | Severity | Auto-fix |
|---|---|---|
| PHP execution allowed in `wp-content/uploads` | critical | ✅ `.htaccess` deny rules |
| Executable files sitting in uploads | critical | report only |
| `wp-config.php` group/world readable | high | ✅ chmod 0600 (POSIX) |
| `WP_DEBUG` enabled in production | high | report only |
| Salts/keys default, missing, or short | high | report only* |
| World-writable files/dirs | high | report only |
| Backup/dump files left in webroot (`.sql`, `.zip`, `wp-config.php.bak`…) | high | report only |
| No index file in uploads (directory listing) | medium | ✅ silence `index.html` |
| File editor enabled (`DISALLOW_FILE_EDIT`) | medium | ✅ constant added |
| Core auto-updates not enabled | medium | ✅ constant added |
| Default table prefix `wp_` | low | report only |
| `readme.html` / `license.txt` version disclosure | low | report only |
| mu-plugins present (hidden auto-loaders) | low | report only |
| `xmlrpc.php` present, wp-admin extra protection | info | hints only |

\* Salt values are checked for presence/length only and **never printed**.
Regenerating salts logs everyone out, so wp-hardener reports them and
points you to the official generator instead of touching them.

## Fix safety rules

- **Dry-run by default.** `--fix` alone only prints the plan; `--yes`
  applies it.
- **Backups first.** Any file modified (`wp-config.php`, existing
  `.htaccess`) is copied to `.wp-hardener-backups/` with a deny-all
  `.htaccess` guard before changes.
- **Never deletes anything.** Risky leftovers (dumps, readme, shells in
  uploads) are reported for you to review and remove yourself.
- **Only safe, reversible fixes** are automated. Anything needing a DB
  migration, a logout, or a judgment call is report-only.
- `FORCE_SSL_ADMIN` is opt-in (`--force-ssl`) because enabling it on a
  site without working HTTPS locks you out of wp-admin.

**Always take a full site + database backup before running `--fix --yes`
on a production site.** That is your responsibility, not the tool's.

## Honest limits

- Heuristic, filesystem-level audit. It does not check user accounts,
  plugin/theme vulnerabilities, or server configuration beyond the files
  in the WordPress tree.
- The uploads `.htaccess` fix works on Apache/LiteSpeed. On nginx you
  need an equivalent server-block rule; the finding still tells you the
  risk exists.
- Permission checks are POSIX-only; on Windows they are skipped.
- A high score is not a guarantee. Keep WordPress core, themes, and
  plugins updated, use strong unique admin passwords + 2FA, and scan for
  existing backdoors with webshell-detector.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

18 tests with temporary WordPress fixture trees: clean vs vulnerable
installs, every check, dry-run safety, fix application with backups,
never-deletes guarantee, JSON output and exit codes.

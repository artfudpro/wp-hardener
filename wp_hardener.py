#!/usr/bin/env python3
"""wp-hardener — audit a WordPress install for security hardening issues.

Stdlib only, cross-platform (Termux/Linux/Windows/macOS). The audit is
read-only. Fix mode applies ONLY safe, reversible fixes, keeps backup
copies, never deletes anything, and is a dry-run unless --yes is given.

Usage:
  python3 wp_hardener.py audit /path/to/wordpress
  python3 wp_hardener.py audit /path/to/wordpress --json
  python3 wp_hardener.py audit /path/to/wordpress --fix          # dry-run
  python3 wp_hardener.py audit /path/to/wordpress --fix --yes    # apply
  python3 wp_hardener.py audit /path/to/wordpress --fix --yes --force-ssl
"""
import argparse
import json
import os
import re
import shutil
import stat
import sys
from datetime import datetime
from pathlib import Path

VERSION = "1.0.0"
SEVERITY_POINTS = {"critical": 20, "high": 12, "medium": 7, "low": 3, "info": 0}
SALT_CONSTANTS = [
    "AUTH_KEY", "SECURE_AUTH_KEY", "LOGGED_IN_KEY", "NONCE_KEY",
    "AUTH_SALT", "SECURE_AUTH_SALT", "LOGGED_IN_SALT", "NONCE_SALT",
]
BACKUP_SUFFIXES = (".sql", ".zip", ".tar", ".gz", ".bak", ".old", ".orig",
                   ".save", ".swp", "~")
EXECUTABLE_SUFFIXES = (".php", ".phtml", ".php5", ".php7", ".phar")
UPLOADS_HTACCESS = """# Added by wp-hardener: block PHP execution in uploads
<FilesMatch "\\.(php|phtml|php5|php7|phar)$">
  Require all denied
</FilesMatch>
php_flag engine off
Options -ExecCGI
"""
SILENCE_INDEX = "<!-- Silence is golden. -->\n"


class Finding:
    def __init__(self, check_id, severity, title, detail, fixable=False):
        self.id = check_id
        self.severity = severity
        self.title = title
        self.detail = detail
        self.fixable = fixable

    def to_dict(self):
        return {"id": self.id, "severity": self.severity, "title": self.title,
                "detail": self.detail, "fixable": self.fixable,
                "points": SEVERITY_POINTS[self.severity]}


def read_text(path):
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def parse_defines(config_text):
    """Return {CONSTANT: raw_value_string} from wp-config define() calls."""
    defines = {}
    pattern = re.compile(
        r"define\s*\(\s*['\"]([A-Z_]+)['\"]\s*,\s*"
        r"(true|false|'([^']*)'|\"([^\"]*)\"|([0-9]+))\s*\)", re.IGNORECASE)
    for m in pattern.finditer(config_text):
        value = m.group(2)
        if m.group(3) is not None:
            value = m.group(3)
        elif m.group(4) is not None:
            value = m.group(4)
        defines[m.group(1).upper()] = value
    return defines


def is_true(value):
    return str(value).strip().lower() in ("true", "1", "yes")


def audit(root):
    """Run all checks against a WordPress root. Returns list[Finding]."""
    root = Path(root)
    findings = []
    config_path = root / "wp-config.php"
    if not config_path.is_file():
        findings.append(Finding(
            "no_wp_config", "critical", "wp-config.php not found",
            f"No wp-config.php in {root} — is this a WordPress root?"))
        return findings
    config = read_text(config_path)
    defines = parse_defines(config)

    # wp-config permissions (POSIX only)
    if os.name == "posix":
        mode = stat.S_IMODE(config_path.stat().st_mode)
        if mode & 0o077:
            findings.append(Finding(
                "wp_config_permissions", "high",
                "wp-config.php is group/world accessible",
                f"Permissions {oct(mode)}; database credentials inside. "
                "Recommended 0600 (or 0640 with a trusted group).",
                fixable=True))

    if is_true(defines.get("WP_DEBUG", "false")):
        findings.append(Finding(
            "wp_debug_on", "high", "WP_DEBUG is enabled",
            "Debug output can leak paths, queries, and errors to visitors. "
            "Disable in production (or log to a non-public file)."))

    prefix_match = re.search(r"\$table_prefix\s*=\s*['\"]([^'\"]+)['\"]", config)
    if prefix_match and prefix_match.group(1) == "wp_":
        findings.append(Finding(
            "default_table_prefix", "low", "Default table prefix wp_",
            "Automated attacks assume wp_. Changing it requires a DB "
            "migration — reported only, never auto-fixed."))

    for name in ("readme.html", "license.txt"):
        if (root / name).is_file():
            findings.append(Finding(
                "version_disclosure", "low", f"{name} exposed",
                f"{name} reveals the WordPress version to anyone. "
                "Reported only — this tool never deletes files."))

    uploads = root / "wp-content" / "uploads"
    if uploads.is_dir():
        if not (uploads / "index.html").exists() and \
                not (uploads / "index.php").exists():
            findings.append(Finding(
                "uploads_no_index", "medium",
                "No index file in wp-content/uploads",
                "Directory listing may expose uploaded file names.",
                fixable=True))
        htaccess = uploads / ".htaccess"
        ht_text = read_text(htaccess) if htaccess.is_file() else ""
        if not re.search(r"(Require\s+all\s+denied|Deny\s+from\s+all|"
                         r"php_flag\s+engine\s+off)", ht_text, re.IGNORECASE):
            findings.append(Finding(
                "uploads_php_execution", "critical",
                "PHP execution not blocked in wp-content/uploads",
                "An uploaded shell in uploads could execute. Add an "
                ".htaccess denying PHP there (Apache; nginx needs a "
                "server-block rule instead).",
                fixable=True))
        php_in_uploads = [p for p in uploads.rglob("*")
                          if p.is_file() and p.suffix.lower() in EXECUTABLE_SUFFIXES]
        if php_in_uploads:
            findings.append(Finding(
                "php_in_uploads", "critical",
                f"{len(php_in_uploads)} executable file(s) in uploads",
                "Examples: " + ", ".join(
                    str(p.relative_to(root)) for p in php_in_uploads[:5]) +
                ". Verify each one — this is a classic webshell location."))

    if not is_true(defines.get("DISALLOW_FILE_EDIT", "false")):
        findings.append(Finding(
            "file_editor_enabled", "medium",
            "Theme/plugin file editor enabled",
            "DISALLOW_FILE_EDIT is not true; a compromised admin account "
            "can edit PHP from wp-admin.",
            fixable=True))

    if (root / "xmlrpc.php").is_file():
        findings.append(Finding(
            "xmlrpc_present", "info", "xmlrpc.php present",
            "XML-RPC is abused for credential brute-force amplification. "
            "Disable it if no app/plugin needs it (server rule or plugin)."))

    if (root / "wp-admin").is_dir() and not (root / "wp-admin" / ".htaccess").exists():
        findings.append(Finding(
            "wp_admin_unprotected", "info",
            "No extra protection on wp-admin",
            "Consider IP allowlisting, HTTP auth, or 2FA for admin accounts."))

    weak_salts = []
    for name in SALT_CONSTANTS:
        value = defines.get(name)
        if value is None or value == "put your unique phrase here" or len(value) < 32:
            weak_salts.append(name)
    if weak_salts:
        findings.append(Finding(
            "weak_salts", "high", "Salts/keys missing, default, or short",
            "Weak: " + ", ".join(weak_salts) +
            " (values never printed). Regenerate at "
            "https://api.wordpress.org/secret-key/1.1/salt/ — this logs "
            "everyone out, so it is reported only, never auto-fixed."))

    auto_update = defines.get("WP_AUTO_UPDATE_CORE")
    if auto_update is None or str(auto_update).lower() == "false":
        findings.append(Finding(
            "auto_updates_off", "medium",
            "Core auto-updates not explicitly enabled",
            "WP_AUTO_UPDATE_CORE is unset/false. Minor security releases "
            "should apply automatically.",
            fixable=True))

    mu_plugins = root / "wp-content" / "mu-plugins"
    if mu_plugins.is_dir():
        mu_php = [p for p in mu_plugins.rglob("*")
                  if p.is_file() and p.suffix.lower() in EXECUTABLE_SUFFIXES]
        if mu_php:
            findings.append(Finding(
                "mu_plugins_review", "low",
                f"{len(mu_php)} must-use plugin file(s) to review",
                "mu-plugins auto-load and hide from the plugins screen: " +
                ", ".join(str(p.relative_to(root)) for p in mu_php[:5])))

    if os.name == "posix":
        writable = []
        for path in root.rglob("*"):
            if ".wp-hardener-backups" in path.parts:
                continue
            try:
                if path.stat().st_mode & 0o002:
                    writable.append(str(path.relative_to(root)))
            except OSError:
                continue
            if len(writable) >= 10:
                break
        if writable:
            findings.append(Finding(
                "world_writable", "high", "World-writable files/dirs found",
                "Examples: " + ", ".join(writable[:5]) +
                ". Other users on shared hosting could modify these."))

    backups = []
    for path in root.rglob("*"):
        if ".wp-hardener-backups" in path.parts or not path.is_file():
            continue
        name = path.name.lower()
        if name.endswith(BACKUP_SUFFIXES) or name.startswith("wp-config.php."):
            backups.append(str(path.relative_to(root)))
    if backups:
        findings.append(Finding(
            "backup_files_in_webroot", "high",
            f"{len(backups)} backup/dump file(s) in webroot",
            "Examples: " + ", ".join(backups[:5]) +
            ". Database dumps and config backups may be downloadable. "
            "Move them outside the webroot (reported only, never deleted)."))

    return findings


def score(findings):
    return max(0, 100 - sum(SEVERITY_POINTS[f.severity] for f in findings))


def grade(value):
    if value >= 90:
        return "Excellent"
    if value >= 75:
        return "Good"
    if value >= 55:
        return "Fair"
    if value >= 35:
        return "Poor"
    return "Critical"


# ---------------------------------------------------------------- fixes

def backup_file(root, path):
    """Copy path into .wp-hardener-backups/ (deny-all protected)."""
    backup_dir = root / ".wp-hardener-backups"
    backup_dir.mkdir(exist_ok=True)
    guard = backup_dir / ".htaccess"
    if not guard.exists():
        guard.write_text("Require all denied\nDeny from all\n", encoding="utf-8")
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    dest = backup_dir / f"{path.name}.{stamp}.bak"
    shutil.copy2(path, dest)
    return dest


def plan_fixes(root, findings, force_ssl=False):
    """Return list of (description, callable) for fixable findings."""
    root = Path(root)
    ids = {f.id for f in findings if f.fixable}
    plans = []

    uploads = root / "wp-content" / "uploads"
    if "uploads_php_execution" in ids:
        def fix_uploads_htaccess():
            htaccess = uploads / ".htaccess"
            if htaccess.is_file():
                backup_file(root, htaccess)
                with htaccess.open("a", encoding="utf-8") as fh:
                    fh.write("\n" + UPLOADS_HTACCESS)
            else:
                htaccess.write_text(UPLOADS_HTACCESS, encoding="utf-8")
            return f"PHP deny rules in {htaccess.relative_to(root)}"
        plans.append(("Block PHP execution in wp-content/uploads (.htaccess)",
                      fix_uploads_htaccess))

    if "uploads_no_index" in ids:
        def fix_index():
            created = []
            for directory in (uploads, root / "wp-content"):
                index = directory / "index.html"
                if directory.is_dir() and not index.exists():
                    index.write_text(SILENCE_INDEX, encoding="utf-8")
                    created.append(str(index.relative_to(root)))
            return "Silence index created: " + ", ".join(created)
        plans.append(("Add silence index.html (uploads, wp-content)", fix_index))

    if "wp_config_permissions" in ids and os.name == "posix":
        def fix_perms():
            os.chmod(root / "wp-config.php", 0o600)
            return "wp-config.php permissions tightened to 0600"
        plans.append(("Tighten wp-config.php permissions to 0600", fix_perms))

    constants = []
    if "file_editor_enabled" in ids:
        constants.append(("DISALLOW_FILE_EDIT", "true"))
    if "auto_updates_off" in ids:
        constants.append(("WP_AUTO_UPDATE_CORE", "true"))
    if force_ssl:
        config = read_text(root / "wp-config.php")
        if "FORCE_SSL_ADMIN" not in parse_defines(config):
            constants.append(("FORCE_SSL_ADMIN", "true"))
    if constants:
        def fix_constants():
            config_path = root / "wp-config.php"
            backup = backup_file(root, config_path)
            text = read_text(config_path)
            block = "\n/* Added by wp-hardener */\n" + "".join(
                f"define( '{name}', {value} );\n" for name, value in constants)
            marker = "/* That's all, stop editing!"
            if marker in text:
                text = text.replace(marker, block + "\n" + marker, 1)
            elif "require_once" in text:
                idx = text.rindex("require_once")
                text = text[:idx] + block + "\n" + text[idx:]
            else:
                text = text.rstrip() + "\n" + block
            config_path.write_text(text, encoding="utf-8")
            names = ", ".join(name for name, _ in constants)
            return f"Constants added ({names}); backup: {backup.relative_to(root)}"
        plans.append(("Append hardening constants to wp-config.php "
                      f"({', '.join(n for n, _ in constants)})", fix_constants))

    return plans


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="wp_hardener.py",
        description="Audit (and safely fix) WordPress hardening issues")
    parser.add_argument("--version", action="version",
                        version=f"wp-hardener {VERSION}")
    sub = parser.add_subparsers(dest="cmd", required=True)
    aud = sub.add_parser("audit", help="audit a WordPress directory")
    aud.add_argument("path")
    aud.add_argument("--json", action="store_true")
    aud.add_argument("--fix", action="store_true",
                     help="plan safe fixes (dry-run unless --yes)")
    aud.add_argument("--yes", action="store_true",
                     help="actually apply fixes (backups are kept)")
    aud.add_argument("--force-ssl", action="store_true",
                     help="with --fix, also add FORCE_SSL_ADMIN "
                          "(only if the site has working HTTPS)")
    args = parser.parse_args(argv)

    root = Path(args.path)
    if not root.is_dir():
        sys.exit(f"Not a directory: {root}")

    findings = audit(root)
    value = score(findings)
    plans = plan_fixes(root, findings, force_ssl=args.force_ssl) if args.fix else []
    applied = []
    if args.fix and args.yes:
        for _desc, action in plans:
            applied.append(action())
        findings_after = audit(root)
    else:
        findings_after = None

    if args.json:
        report = {"tool": "wp-hardener", "version": VERSION,
                  "path": str(root), "score": value, "grade": grade(value),
                  "findings": [f.to_dict() for f in findings]}
        if args.fix:
            report["planned_fixes"] = [desc for desc, _ in plans]
            report["applied_fixes"] = applied
            if findings_after is not None:
                report["score_after"] = score(findings_after)
        print(json.dumps(report, indent=2))
    else:
        print(f"wp-hardener {VERSION} — {root}")
        print(f"Score: {value}/100 ({grade(value)}) — {len(findings)} finding(s)\n")
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        for f in sorted(findings, key=lambda x: order[x.severity]):
            tag = " [fixable]" if f.fixable else ""
            print(f"[{f.severity.upper()}] {f.title}{tag}\n    {f.detail}")
        if not findings:
            print("No findings. Keep WordPress, themes, and plugins updated.")
        if args.fix:
            print("\nFix plan:" if not args.yes else "\nApplied fixes:")
            for desc, _ in plans:
                print(f"  - {desc}")
            if not plans:
                print("  (nothing safely auto-fixable)")
            if args.yes:
                for line in applied:
                    print(f"  done: {line}")
                print(f"Score after fixes: {score(findings_after)}/100 "
                      f"({grade(score(findings_after))})")
            else:
                print("Dry-run only. Re-run with --fix --yes to apply "
                      "(backups kept in .wp-hardener-backups/).")

    # Exit 2 when serious findings remain, for cron/CI use.
    remaining = findings_after if findings_after is not None else findings
    if any(f.severity in ("critical", "high") for f in remaining):
        sys.exit(2)


if __name__ == "__main__":
    main()

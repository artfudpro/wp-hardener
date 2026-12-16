import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import wp_hardener as wh

GOOD_SALT = "x" * 64

CLEAN_CONFIG = f"""<?php
define( 'DB_NAME', 'wp' );
define( 'AUTH_KEY', '{GOOD_SALT}' );
define( 'SECURE_AUTH_KEY', '{GOOD_SALT}' );
define( 'LOGGED_IN_KEY', '{GOOD_SALT}' );
define( 'NONCE_KEY', '{GOOD_SALT}' );
define( 'AUTH_SALT', '{GOOD_SALT}' );
define( 'SECURE_AUTH_SALT', '{GOOD_SALT}' );
define( 'LOGGED_IN_SALT', '{GOOD_SALT}' );
define( 'NONCE_SALT', '{GOOD_SALT}' );
$table_prefix = 'site42_';
define( 'WP_DEBUG', false );
define( 'DISALLOW_FILE_EDIT', true );
define( 'WP_AUTO_UPDATE_CORE', true );
/* That's all, stop editing! Happy publishing. */
require_once ABSPATH . 'wp-settings.php';
"""

VULN_CONFIG = """<?php
define( 'DB_NAME', 'wp' );
define( 'AUTH_KEY', 'put your unique phrase here' );
define( 'AUTH_SALT', 'short' );
$table_prefix = 'wp_';
define( 'WP_DEBUG', true );
/* That's all, stop editing! Happy publishing. */
require_once ABSPATH . 'wp-settings.php';
"""


def make_wp(root, config=CLEAN_CONFIG, uploads_htaccess=True,
            uploads_index=True):
    root = Path(root)
    (root / "wp-content" / "uploads").mkdir(parents=True)
    (root / "wp-admin").mkdir()
    (root / "wp-config.php").write_text(config, encoding="utf-8")
    if os.name == "posix":
        os.chmod(root / "wp-config.php", 0o600)
    if uploads_htaccess:
        (root / "wp-content" / "uploads" / ".htaccess").write_text(
            "Require all denied\n", encoding="utf-8")
    if uploads_index:
        (root / "wp-content" / "uploads" / "index.html").write_text(
            "Silence is golden.\n", encoding="utf-8")
    return root


def finding_ids(findings):
    return {f.id for f in findings}


class AuditTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "wp"

    def tearDown(self):
        self.tmp.cleanup()

    def test_clean_install_scores_high(self):
        make_wp(self.root)
        findings = wh.audit(self.root)
        serious = [f for f in findings if f.severity in ("critical", "high")]
        self.assertEqual(serious, [])
        self.assertGreaterEqual(wh.score(findings), 90)

    def test_missing_wp_config(self):
        self.root.mkdir(parents=True)
        self.assertIn("no_wp_config", finding_ids(wh.audit(self.root)))

    def test_debug_and_default_prefix(self):
        make_wp(self.root, config=VULN_CONFIG)
        ids = finding_ids(wh.audit(self.root))
        self.assertIn("wp_debug_on", ids)
        self.assertIn("default_table_prefix", ids)

    def test_weak_salts_flagged_without_values(self):
        make_wp(self.root, config=VULN_CONFIG)
        findings = wh.audit(self.root)
        weak = [f for f in findings if f.id == "weak_salts"]
        self.assertEqual(len(weak), 1)
        self.assertNotIn("put your unique phrase", weak[0].detail)

    def test_uploads_php_execution_and_index(self):
        make_wp(self.root, uploads_htaccess=False, uploads_index=False)
        ids = finding_ids(wh.audit(self.root))
        self.assertIn("uploads_php_execution", ids)
        self.assertIn("uploads_no_index", ids)

    def test_php_file_in_uploads_is_critical(self):
        make_wp(self.root)
        (self.root / "wp-content" / "uploads" / "evil.php").write_text(
            "<?php echo 1;", encoding="utf-8")
        findings = wh.audit(self.root)
        hit = [f for f in findings if f.id == "php_in_uploads"]
        self.assertEqual(hit[0].severity, "critical")

    def test_file_editor_and_auto_updates(self):
        make_wp(self.root, config=VULN_CONFIG)
        ids = finding_ids(wh.audit(self.root))
        self.assertIn("file_editor_enabled", ids)
        self.assertIn("auto_updates_off", ids)

    def test_version_disclosure_and_xmlrpc(self):
        make_wp(self.root)
        (self.root / "readme.html").write_text("Version 6.5", encoding="utf-8")
        (self.root / "xmlrpc.php").write_text("<?php", encoding="utf-8")
        ids = finding_ids(wh.audit(self.root))
        self.assertIn("version_disclosure", ids)
        self.assertIn("xmlrpc_present", ids)

    def test_backup_files_in_webroot(self):
        make_wp(self.root)
        (self.root / "dump.sql").write_text("-- dump", encoding="utf-8")
        (self.root / "wp-config.php.bak").write_text("<?php", encoding="utf-8")
        self.assertIn("backup_files_in_webroot",
                      finding_ids(wh.audit(self.root)))

    @unittest.skipUnless(os.name == "posix", "POSIX permissions only")
    def test_wp_config_permissions_and_world_writable(self):
        make_wp(self.root)
        os.chmod(self.root / "wp-config.php", 0o644)
        loose = self.root / "wp-content" / "loose.php"
        loose.write_text("<?php", encoding="utf-8")
        os.chmod(loose, 0o666)
        ids = finding_ids(wh.audit(self.root))
        self.assertIn("wp_config_permissions", ids)
        self.assertIn("world_writable", ids)

    def test_mu_plugins_review(self):
        make_wp(self.root)
        mu = self.root / "wp-content" / "mu-plugins"
        mu.mkdir()
        (mu / "hidden.php").write_text("<?php", encoding="utf-8")
        self.assertIn("mu_plugins_review", finding_ids(wh.audit(self.root)))

    def test_score_and_grade(self):
        self.assertEqual(wh.score([]), 100)
        self.assertEqual(wh.grade(100), "Excellent")
        self.assertEqual(wh.grade(10), "Critical")


class FixTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "wp"
        make_wp(self.root, config=VULN_CONFIG,
                uploads_htaccess=False, uploads_index=False)

    def tearDown(self):
        self.tmp.cleanup()

    def run_cli(self, *argv):
        out = io.StringIO()
        code = 0
        with redirect_stdout(out):
            try:
                wh.main(list(argv))
            except SystemExit as exc:
                code = exc.code or 0
        return code, out.getvalue()

    def test_fix_dry_run_changes_nothing(self):
        code, out = self.run_cli("audit", str(self.root), "--fix")
        self.assertIn("Dry-run", out)
        self.assertFalse(
            (self.root / "wp-content" / "uploads" / ".htaccess").exists())
        self.assertNotIn("DISALLOW_FILE_EDIT",
                         (self.root / "wp-config.php").read_text())

    def test_fix_apply_uploads_and_constants_with_backup(self):
        code, out = self.run_cli("audit", str(self.root), "--fix", "--yes")
        htaccess = (self.root / "wp-content" / "uploads" / ".htaccess")
        self.assertTrue(htaccess.is_file())
        self.assertIn("Require all denied", htaccess.read_text())
        self.assertTrue(
            (self.root / "wp-content" / "uploads" / "index.html").is_file())
        config = (self.root / "wp-config.php").read_text()
        self.assertIn("DISALLOW_FILE_EDIT", config)
        self.assertIn("WP_AUTO_UPDATE_CORE", config)
        # constants inserted before the stop-editing marker
        self.assertLess(config.index("DISALLOW_FILE_EDIT"),
                        config.index("That's all, stop editing"))
        backups = list((self.root / ".wp-hardener-backups").glob("*.bak"))
        self.assertEqual(len(backups), 1)
        # re-audit: fixed issues gone
        ids = finding_ids(wh.audit(self.root))
        self.assertNotIn("uploads_php_execution", ids)
        self.assertNotIn("file_editor_enabled", ids)

    def test_fix_force_ssl_opt_in_only(self):
        self.run_cli("audit", str(self.root), "--fix", "--yes")
        self.assertNotIn("FORCE_SSL_ADMIN",
                         (self.root / "wp-config.php").read_text())
        self.run_cli("audit", str(self.root), "--fix", "--yes", "--force-ssl")
        self.assertIn("FORCE_SSL_ADMIN",
                      (self.root / "wp-config.php").read_text())

    def test_fix_never_deletes(self):
        (self.root / "readme.html").write_text("Version 6.5", encoding="utf-8")
        (self.root / "dump.sql").write_text("-- dump", encoding="utf-8")
        self.run_cli("audit", str(self.root), "--fix", "--yes")
        self.assertTrue((self.root / "readme.html").is_file())
        self.assertTrue((self.root / "dump.sql").is_file())

    @unittest.skipUnless(os.name == "posix", "POSIX permissions only")
    def test_fix_tightens_wp_config_permissions(self):
        os.chmod(self.root / "wp-config.php", 0o644)
        self.run_cli("audit", str(self.root), "--fix", "--yes")
        mode = (self.root / "wp-config.php").stat().st_mode & 0o777
        self.assertEqual(mode, 0o600)

    def test_json_output_and_exit_code(self):
        code, out = self.run_cli("audit", str(self.root), "--json")
        report = json.loads(out)
        self.assertEqual(report["tool"], "wp-hardener")
        self.assertLess(report["score"], 100)
        self.assertEqual(code, 2)  # critical/high findings remain


if __name__ == "__main__":
    unittest.main()

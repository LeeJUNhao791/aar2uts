"""Comprehensive unit and CLI tests for `aar2uts bridge-audit` (BR101-BR302, AAR bytecode, redaction, CSP HTML, exit 0/1/2)."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import xml.etree.ElementTree as ET

from aar2uts import __version__, audit_bridge_security, run_bridge_audit_to_dir
from aar2uts.bridge_audit import (
    BRIDGE_HTML_CSP,
    render_bridge_audit_html,
    render_bridge_audit_markdown,
    render_bridge_audit_svg,
    render_bridge_audit_text,
)
from tests.fixtures_builder import build_aar_bytes, build_bridge_class_bytes, build_jar_bytes

ROOT = Path(__file__).resolve().parents[1]


def _run_cli(*args: str, cwd: Path = ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", "-m", "aar2uts", *args],
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
    )


def _dir_snapshot(root: Path) -> dict[str, str]:
    return {
        p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


class BridgeAuditTest(unittest.TestCase):
    def test_version_is_0_6_1(self) -> None:
        self.assertEqual(__version__, "0.6.1")
        proc = _run_cli("--version")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("0.6.1", proc.stdout)
        self.assertNotIn("preview", proc.stdout)

    def test_bundled_fixtures_leaky_and_hardened_and_readonly(self) -> None:
        leaky_dir = ROOT / "examples" / "leaky-uts-bridge"
        clean_dir = ROOT / "examples" / "hardened-uts-bridge"
        self.assertTrue(leaky_dir.is_dir())
        self.assertTrue(clean_dir.is_dir())

        leaky_before = _dir_snapshot(leaky_dir)
        clean_before = _dir_snapshot(clean_dir)

        with tempfile.TemporaryDirectory(prefix="aar2uts-br-fixtures-") as tmp:
            out_dir = Path(tmp) / "bridge-out"
            proc_leaky = _run_cli(
                "bridge-audit",
                str(leaky_dir),
                "--format",
                "json",
                "--out",
                str(out_dir),
            )
            self.assertEqual(proc_leaky.returncode, 1, proc_leaky.stderr)
            self.assertEqual(proc_leaky.stderr, "")
            rep_leaky = json.loads(proc_leaky.stdout)
            self.assertEqual(rep_leaky["tool"], "aar2uts")
            self.assertEqual(rep_leaky["tool_version"], "0.6.1")
            self.assertEqual(rep_leaky["command"], "bridge-audit")
            self.assertEqual(rep_leaky["status"], "fail")
            self.assertEqual(rep_leaky["exit_code"], 1)
            for rule in ("BR101", "BR102", "BR201", "BR202", "BR301", "BR302"):
                self.assertGreater(
                    rep_leaky["summary"]["by_rule"][rule],
                    0,
                    f"Expected {rule} in leaky-uts-bridge fixture",
                )
            self.assertEqual(rep_leaky["inputs"]["archive_count"], 1)
            self.assertEqual(rep_leaky["inputs"]["bytecode_classes_scanned"], 1)

            for fname in ("report.json", "report.md", "report.html", "bridge-audit.svg"):
                self.assertTrue((out_dir / fname).is_file(), f"Missing {fname}")
            html_content = (out_dir / "report.html").read_text(encoding="utf-8")
            self.assertIn(BRIDGE_HTML_CSP, html_content)
            self.assertNotIn("<script", html_content.lower())
            self.assertIn("<svg", html_content)
            svg_content = (out_dir / "bridge-audit.svg").read_text(encoding="utf-8")
            svg_root = ET.fromstring(svg_content)
            self.assertTrue(svg_root.tag.endswith("svg"))

            # Create-only refusal when --out already exists -> exit 2
            proc_dup = _run_cli("bridge-audit", str(leaky_dir), "--out", str(out_dir))
            self.assertEqual(proc_dup.returncode, 2)
            self.assertEqual(proc_dup.stdout, "")
            err_payload = json.loads(proc_dup.stderr)
            self.assertEqual(err_payload["error"]["code"], "E_OUTPUT_EXISTS")

        proc_clean = _run_cli("bridge-audit", str(clean_dir), "--format", "json")
        self.assertEqual(proc_clean.returncode, 0, proc_clean.stderr)
        self.assertEqual(proc_clean.stderr, "")
        rep_clean = json.loads(proc_clean.stdout)
        self.assertEqual(rep_clean["status"], "pass")
        self.assertEqual(rep_clean["exit_code"], 0)
        self.assertEqual(rep_clean["findings"], [])
        self.assertEqual(rep_clean["inputs"]["archive_count"], 1)
        self.assertEqual(rep_clean["inputs"]["bytecode_classes_scanned"], 1)

        self.assertEqual(leaky_before, _dir_snapshot(leaky_dir))
        self.assertEqual(clean_before, _dir_snapshot(clean_dir))

    def test_br101_webview_and_ssl_rules_plus_false_positive_guards(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-br101-") as tmp:
            bad = Path(tmp) / "bad"
            bad.mkdir()
            (bad / "Web.kt").write_text(
                "fun setup(wv: WebView) {\n"
                "  // comment setAllowFileAccessFromFileURLs(true)\n"
                "  wv.settings.setAllowFileAccessFromFileURLs(true)\n"
                "  wv.settings.allowUniversalAccessFromFileURLs = true\n"
                "  wv.settings.setMixedContentMode(WebSettings.MIXED_CONTENT_ALWAYS_ALLOW)\n"
                "  override fun onReceivedSslError(v: WebView, handler: SslErrorHandler, e: SslError) {\n"
                "    handler.proceed()\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            rep_bad = audit_bridge_security(bad)
            self.assertEqual(rep_bad["exit_code"], 1)
            self.assertEqual(rep_bad["summary"]["by_rule"]["BR101"], 4)

            good = Path(tmp) / "good"
            good.mkdir()
            (good / "Web.kt").write_text(
                "fun setup(wv: WebView) {\n"
                "  wv.settings.setAllowFileAccessFromFileURLs(false)\n"
                "  wv.settings.setAllowUniversalAccessFromFileURLs(false)\n"
                "  wv.settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW)\n"
                "  override fun onReceivedSslError(v: WebView, handler: SslErrorHandler, e: SslError) {\n"
                "    handler.cancel()\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            rep_good = audit_bridge_security(good)
            self.assertEqual(rep_good["exit_code"], 0)
            self.assertEqual(rep_good["findings"], [])

    def test_br102_javascript_interface_and_origin_guard(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-br102-") as tmp:
            bad = Path(tmp) / "bad"
            bad.mkdir()
            (bad / "Js.java").write_text(
                "class Js {\n"
                "  @JavascriptInterface\n"
                "  public String execCmd(String c) { return Runtime.getRuntime().exec(c).toString(); }\n"
                "  @JavascriptInterface\n"
                "  public String prefs(String k) { return getSharedPreferences(\"p\", 0).getString(k, \"\"); }\n"
                "  @JavascriptInterface\n"
                "  public String clip() { return ((ClipboardManager) getSystemService(CLIPBOARD_SERVICE)).toString(); }\n"
                "}\n",
                encoding="utf-8",
            )
            rep_bad = audit_bridge_security(bad)
            self.assertEqual(rep_bad["exit_code"], 1)
            self.assertEqual(rep_bad["summary"]["by_rule"]["BR102"], 3)

            good = Path(tmp) / "good"
            good.mkdir()
            (good / "Js.java").write_text(
                "class Js {\n"
                "  @JavascriptInterface\n"
                "  public String prefs(String origin, String k) {\n"
                "    if (!isAllowedOrigin(origin)) return \"\";\n"
                "    return getSharedPreferences(\"p\", 0).getString(k, \"\");\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            rep_good = audit_bridge_security(good)
            self.assertEqual(rep_good["exit_code"], 0)

    def test_br201_intent_redirection_and_sanitization_guard(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-br201-") as tmp:
            bad = Path(tmp) / "bad"
            bad.mkdir()
            (bad / "Router.kt").write_text(
                "fun handleUri(raw: String) {\n"
                "  val i = Intent.parseUri(raw, Intent.URI_INTENT_SCHEME)\n"
                "  startActivity(i)\n"
                "}\n"
                "fun handleExtra() {\n"
                "  val next = getIntent().getParcelableExtra<Intent>(\"next\")\n"
                "  sendBroadcast(next)\n"
                "}\n",
                encoding="utf-8",
            )
            rep_bad = audit_bridge_security(bad)
            self.assertEqual(rep_bad["exit_code"], 1)
            self.assertEqual(rep_bad["summary"]["by_rule"]["BR201"], 2)

            good = Path(tmp) / "good"
            good.mkdir()
            (good / "Router.kt").write_text(
                "fun handleUri(raw: String) {\n"
                "  val i = Intent.parseUri(raw, Intent.URI_INTENT_SCHEME)\n"
                "  i.setComponent(null)\n"
                "  i.setSelector(null)\n"
                "  startActivity(i)\n"
                "}\n"
                "fun handleExtra() {\n"
                "  val next = getIntent().getParcelableExtra<Intent>(\"next\")\n"
                "  val ri = next.resolveActivity(packageManager)\n"
                "  if (ri != null && isAllowedPackage(ri.packageName)) {\n"
                "    startActivity(next)\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            rep_good = audit_bridge_security(good)
            self.assertEqual(rep_good["exit_code"], 0)

    def test_br202_deeplink_and_exported_component_guards(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-br202-") as tmp:
            bad = Path(tmp) / "bad"
            bad.mkdir()
            (bad / "AndroidManifest.xml").write_text(
                '<?xml version="1.0" encoding="utf-8"?>'
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.invalid.app">'
                '<application android:usesCleartextTraffic="false">'
                '<activity android:name=".LinkActivity" android:exported="true">'
                '<intent-filter>'
                '<action android:name="android.intent.action.VIEW"/>'
                '<data android:scheme="http" android:host="open.example.invalid"/>'
                '</intent-filter></activity>'
                '<receiver android:name=".PushReceiver" android:exported="true"/>'
                '<service android:name=".SyncService" android:exported="true"/>'
                '</application></manifest>',
                encoding="utf-8",
            )
            rep_bad = audit_bridge_security(bad)
            self.assertEqual(rep_bad["exit_code"], 1)
            self.assertEqual(rep_bad["summary"]["by_rule"]["BR202"], 4)

            good = Path(tmp) / "good"
            good.mkdir()
            (good / "AndroidManifest.xml").write_text(
                '<?xml version="1.0" encoding="utf-8"?>'
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.invalid.app">'
                '<application android:usesCleartextTraffic="false">'
                '<activity android:name=".MainActivity" android:exported="true">'
                '<intent-filter>'
                '<action android:name="android.intent.action.MAIN"/>'
                '<category android:name="android.intent.category.LAUNCHER"/>'
                '</intent-filter></activity>'
                '<activity android:name=".LinkActivity" android:exported="true">'
                '<intent-filter android:autoVerify="true">'
                '<action android:name="android.intent.action.VIEW"/>'
                '<data android:scheme="https" android:host="open.example.invalid"/>'
                '</intent-filter></activity>'
                '<receiver android:name=".PushReceiver" android:exported="true" android:permission="com.example.invalid.PERM_SIG"/>'
                '<service android:name=".SyncService" android:exported="false"/>'
                '</application></manifest>',
                encoding="utf-8",
            )
            rep_good = audit_bridge_security(good)
            self.assertEqual(rep_good["exit_code"], 0)

    def test_br301_uts_data_traversal_reflection_and_guards(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-br301-") as tmp:
            bad = Path(tmp) / "bad" / "utssdk" / "app-android"
            bad.mkdir(parents=True)
            (bad / "index.uts").write_text(
                "export function getIds(): string {\n"
                "  return getMacAddress() + ':' + ContactsContract.toString()\n"
                "}\n"
                "export function loadDoc(filePath: string): string {\n"
                "  return readFile(filePath)\n"
                "}\n"
                "export function runReflect(name: string): string {\n"
                "  return Class.forName(name).toString()\n"
                "}\n",
                encoding="utf-8",
            )
            rep_bad = audit_bridge_security(bad.parents[1])
            self.assertEqual(rep_bad["exit_code"], 1)
            self.assertEqual(rep_bad["summary"]["by_rule"]["BR301"], 3)

            good = Path(tmp) / "good" / "utssdk" / "app-android"
            good.mkdir(parents=True)
            (good / "index.uts").write_text(
                "const ALLOWED_CLASSES = ['SafeHandler']\n"
                "export function getIds(): string {\n"
                "  if (!hasPrivacyConsent()) return ''\n"
                "  return getMacAddress()\n"
                "}\n"
                "export function loadDoc(filePath: string): string {\n"
                "  const p = resolveSafePath(filePath)\n"
                "  return readFile(p)\n"
                "}\n"
                "export function runReflect(name: string): string {\n"
                "  if (!ALLOWED_CLASSES.includes(name)) return ''\n"
                "  return Class.forName(name).toString()\n"
                "}\n",
                encoding="utf-8",
            )
            rep_good = audit_bridge_security(good.parents[1])
            self.assertEqual(rep_good["exit_code"], 0)

    def test_br302_permissions_cleartext_and_justification_guard(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-br302-") as tmp:
            bad = Path(tmp) / "bad" / "utssdk" / "app-android"
            bad.mkdir(parents=True)
            (bad / "config.json").write_text(
                json.dumps({
                    "usesCleartextTraffic": True,
                    "permissions": [
                        "android.permission.MANAGE_EXTERNAL_STORAGE",
                        "android.permission.READ_PHONE_STATE",
                        "android.permission.REQUEST_INSTALL_PACKAGES",
                    ],
                }),
                encoding="utf-8",
            )
            rep_bad = audit_bridge_security(bad.parents[1])
            self.assertEqual(rep_bad["exit_code"], 1)
            self.assertEqual(rep_bad["summary"]["by_rule"]["BR302"], 4)

            good = Path(tmp) / "good" / "utssdk" / "app-android"
            good.mkdir(parents=True)
            (good / "config.json").write_text(
                json.dumps({
                    "usesCleartextTraffic": False,
                    "permissions": ["android.permission.READ_PHONE_STATE"],
                    "permissionJustifications": {
                        "android.permission.READ_PHONE_STATE": "Optional carrier status check after user consent."
                    },
                }),
                encoding="utf-8",
            )
            rep_good = audit_bridge_security(good.parents[1])
            self.assertEqual(rep_good["exit_code"], 0)

    def test_aar_and_jar_bytecode_javascript_interface_scan(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-br-jar-") as tmp:
            proj = Path(tmp) / "proj"
            proj.mkdir()
            risky_cls = build_bridge_class_bytes(
                "com/example/invalid/sdk/NativeBridge",
                method_name="readSecret",
                annotations=["Landroid/webkit/JavascriptInterface;"],
                extra_class_refs=["java/lang/ProcessBuilder"],
                invoke_target=("android/webkit/WebSettings", "setMixedContentMode", "(I)V", 0),
            )
            (proj / "risky.jar").write_bytes(
                build_jar_bytes({"com/example/invalid/sdk/NativeBridge.class": risky_cls})
            )
            rep = audit_bridge_security(proj)
            self.assertEqual(rep["exit_code"], 1)
            self.assertEqual(rep["summary"]["by_rule"]["BR101"], 1)
            self.assertEqual(rep["summary"]["by_rule"]["BR102"], 1)
            self.assertIn("ProcessBuilder", rep["findings"][1]["message"])

            clean_proj = Path(tmp) / "clean"
            clean_proj.mkdir()
            clean_cls = build_bridge_class_bytes(
                "com/example/invalid/sdk/CleanHelper",
                method_name="init",
                method_descriptor="()V",
                invoke_target=("android/webkit/WebSettings", "setMixedContentMode", "(I)V", 1),
            )
            (clean_proj / "clean.aar").write_bytes(
                build_aar_bytes(
                    manifest_bytes=(
                        b'<?xml version="1.0" encoding="utf-8"?>'
                        b'<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.invalid.sdk">'
                        b"</manifest>"
                    ),
                    classes={"com/example/invalid/sdk/CleanHelper.class": clean_cls},
                )
            )
            rep_clean = audit_bridge_security(clean_proj)
            self.assertEqual(rep_clean["exit_code"], 0)

    def test_redaction_xss_escaping_csp_and_formats(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-br-sec-") as tmp:
            proj = Path(tmp) / "sec-proj"
            proj.mkdir()
            fake_secret = "sk-synthetic1234567890"
            fake_home = r"C:\Users\SyntheticAlice\project"
            (proj / "Bridge.kt").write_text(
                f"val leak = \"{fake_home} {fake_secret}\"\n"
                "fun setup(wv: WebView) {\n"
                "  wv.settings.setAllowFileAccessFromFileURLs(true)\n"
                "}\n",
                encoding="utf-8",
            )
            (proj / "AndroidManifest.xml").write_text(
                '<?xml version="1.0" encoding="utf-8"?>'
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.invalid.sec">'
                '<application android:usesCleartextTraffic="false">'
                '<receiver android:name="com.example.invalid.&lt;script&gt;alert(1)&lt;/script&gt;" android:exported="true"/>'
                '</application></manifest>',
                encoding="utf-8",
            )
            report = audit_bridge_security(proj)
            report["inputs"]["target_dir_name"] = "<script>alert(1)</script>-proj"
            html_out = render_bridge_audit_html(report)
            md_out = render_bridge_audit_markdown(report)
            text_out = render_bridge_audit_text(report)
            svg_out = render_bridge_audit_svg(report)

            for rendered in (html_out, md_out, text_out, svg_out):
                self.assertNotIn("SyntheticAlice", rendered)
                self.assertNotIn("sk-synthetic", rendered)
            self.assertNotIn("<script>alert(1)</script>", html_out)
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_out)
            self.assertIn(BRIDGE_HTML_CSP, html_out)
            self.assertIn("<svg", html_out)
            self.assertNotIn("<script", svg_out.lower())

            # CLI format modes
            for fmt in ("text", "json", "markdown", "html"):
                proc = _run_cli("bridge-audit", str(proj), "--format", fmt)
                self.assertEqual(proc.returncode, 1, proc.stderr)
                if fmt == "json":
                    parsed = json.loads(proc.stdout)
                    self.assertEqual(parsed["exit_code"], 1)
                elif fmt == "html":
                    self.assertIn(BRIDGE_HTML_CSP, proc.stdout)

    def test_error_exit_2_missing_out_inside_input_and_symlink_refusal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-br-err-") as tmp:
            root = Path(tmp)
            missing = root / "does-not-exist"
            proc_missing = _run_cli("bridge-audit", str(missing))
            self.assertEqual(proc_missing.returncode, 2)
            self.assertEqual(json.loads(proc_missing.stderr)["error"]["code"], "E_NOT_FOUND")

            proj = root / "proj"
            proj.mkdir()
            (proj / "Safe.kt").write_text("fun noop() {}\n", encoding="utf-8")
            proc_inside = _run_cli("bridge-audit", str(proj), "--out", str(proj / "sub-out"))
            self.assertEqual(proc_inside.returncode, 2)
            self.assertEqual(json.loads(proc_inside.stderr)["error"]["code"], "E_ARGUMENT")

            # Test symlink refusal deterministically (mock is_symlink to stay portable on Windows without admin)
            target_file = proj / "Safe.kt"
            orig_is_symlink = Path.is_symlink

            def _fake_is_symlink(self: Path) -> bool:
                if self == target_file:
                    return True
                return orig_is_symlink(self)

            with mock.patch.object(Path, "is_symlink", _fake_is_symlink):
                with self.assertRaises(Exception) as ctx:
                    run_bridge_audit_to_dir(proj)
            self.assertEqual(getattr(ctx.exception, "exit_code", None), 2)


if __name__ == "__main__":
    unittest.main()

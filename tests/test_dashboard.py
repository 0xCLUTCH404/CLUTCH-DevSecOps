"""Offline regression tests for the V2 engine and export boundaries."""
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.error import HTTPError

from audit_report import export, snapshot, to_html, to_pdf, pdf_width, pdf_wrap, PdfLayout
from dashboard_core import (ServiceError, get_alerts, get_repository, osv_audit,
                            posture, request_json, workflow_stats)
from local_audit import credential_coordinates, inspect_local, parse_dependencies


def metadata():
    return {"full_name":"demo/project","default_branch":"main","private":False,
            "stargazers_count":3,"forks_count":1,"open_issues_count":0}


def runs():
    return [{"name":"CI","status":"completed","conclusion":"success"},
            {"name":"CI","status":"completed","conclusion":"failure"},
            {"name":"CI","status":"queued"},
            {"name":"CI","status":"completed","conclusion":"cancelled"}]


class GitHubTests(unittest.TestCase):
    def test_metadata_and_ci(self):
        fetch=Mock(side_effect=[metadata(),{"workflow_runs":runs()}])
        repo=get_repository("demo/project",fetch=fetch)
        self.assertEqual(repo["stars"],3)
        self.assertEqual(workflow_stats(repo),{"success":1,"failure":1,"other":1,"pending":1,"rate":50})
        self.assertIn("branch=main",fetch.call_args.args[1])
        self.assertIn("per_page=30",fetch.call_args.args[1])

    def test_ci_failure_does_not_erase_metadata(self):
        repo=get_repository("demo/project",fetch=Mock(side_effect=[metadata(),ServiceError("Unavailable")]))
        self.assertEqual(repo["workflows"]["state"],"unavailable")
        self.assertIsNone(workflow_stats(repo)["rate"])
        self.assertEqual(repo["stars"],3)

    def test_no_runs_not_passing_ci(self):
        repo=get_repository("demo/project",fetch=Mock(side_effect=[metadata(),{"workflow_runs":[]}]))
        self.assertIsNone(workflow_stats(repo)["rate"])
        self.assertIsNone(posture(repo)["score"])

    def test_invalid_repo_does_not_request(self):
        fetch=Mock()
        with self.assertRaises(ValueError):
            get_repository("../bad/route",fetch=fetch)
        fetch.assert_not_called()

    def test_private_requires_token(self):
        with self.assertRaises(ServiceError):
            get_repository("demo/project",fetch=Mock(return_value=metadata()|{"private":True}))

    def test_alerts_are_partial_and_redacted(self):
        raw_secret="fixture-"+"X"*40
        result=get_alerts("demo/project","synthetic_token",fetch=Mock(side_effect=[
            [{"number":1,"security_advisory":{"cve_id":"CVE-2000-0001","summary":"Fixture","severity":"high"}}],
            ServiceError("Unavailable"),
            [{"number":3,"secret":raw_secret,"secret_type":"fixture"}]*100]))
        self.assertEqual(result["sources"]["Secret scanning"]["state"],"partial")
        self.assertEqual(result["sources"]["Code scanning"]["state"],"unavailable")
        self.assertEqual(result["findings"][0]["severity"],"high")
        self.assertNotIn(raw_secret,json.dumps(result))

    def test_remote_credential_alerts_never_retain_free_form_labels(self):
        marker = "SYNTHETIC-" + "Z" * 32
        result = get_alerts("demo/project", "fixture_token", fetch=Mock(side_effect=[
            [{"number":1,"security_advisory":{"summary":"Normal advisory","severity":"high"}}],
            [{"number":2,"rule":{"id":"fixture-rule","description":"Normal rule"}}],
            [{"number":3,"secret":marker,"secret_type_display_name":marker,
              "secret_type":marker,"locations_url":marker},
             {"number":4,"secret_type":{"nested":marker}},
             {"number":5,"secret_type":"github_personal_access_token"}],
        ]))
        self.assertEqual(result["sources"]["Secret scanning"], {"state":"complete","count":3})
        self.assertEqual([row["number"] for row in result["findings"]], [1,2,3,4,5])
        self.assertEqual(result["findings"][0]["title"],"Normal advisory")
        self.assertEqual(result["findings"][1]["title"],"Normal rule")
        for row in result["findings"][2:]:
            self.assertEqual(row["title"],"Credential alert (details withheld)")
            self.assertEqual(set(row), {"source","number","severity","id","title"})
        self.assertNotIn(marker,json.dumps(result))

    def test_alerts_require_authorization(self):
        with self.assertRaises(ValueError):
            get_alerts("demo/project","")

    def test_malformed_alert_list_is_unavailable(self):
        result=get_alerts("demo/project","synthetic_token",fetch=Mock(side_effect=[
            [{"number":1},{"security_advisory":"bad"}],[],[]]))
        self.assertEqual(result["sources"]["Dependabot"]["state"],"unavailable")
        self.assertEqual(result["findings"],[])

    def test_transport_boundaries(self):
        opener=Mock()
        opener.open.return_value=io.BytesIO(b'{}')
        request_json("github","/repos/demo/project",token="synthetic_token",opener=opener)
        req=opener.open.call_args.args[0]
        self.assertEqual(req.full_url,"https://api.github.com/repos/demo/project")
        self.assertEqual(req.get_header("Authorization"),"Bearer synthetic_token")
        self.assertEqual(req.get_method(),"GET")
        with self.assertRaises(ValueError):
            request_json("osv","/v1/querybatch",token="synthetic_token",payload={},opener=opener)
        with self.assertRaises(ValueError):
            request_json("github","/repos/demo/project",payload={},opener=opener)
        with self.assertRaises(ValueError):
            request_json("github","/repos/demo/project",token="bad\nheader",opener=opener)

    def test_opaque_bearer_format_and_header_safety(self):
        opener = Mock()
        opener.open.return_value = io.BytesIO(b'{}')
        candidate = "fixture_" + "a" * 800 + "." + "b" * 200
        request_json("github", "/repos/demo/project", token=candidate, opener=opener)
        self.assertEqual(opener.open.call_args.args[0].get_header("Authorization"), "Bearer " + candidate)
        for token in ("bad token", "bad\r\nheader", "é", "a" * 8193, "a=b", "a:header"):
            with self.subTest(token_length=len(token)):
                opener.reset_mock()
                with self.assertRaisesRegex(ValueError, "Invalid token format"):
                    request_json("github", "/repos/demo/project", token=token, opener=opener)
                opener.open.assert_not_called()

    def test_http_errors_do_not_read_body(self):
        opener=Mock()
        opener.open.side_effect=HTTPError("https://api.github.com",403,"private content",{},None)
        with self.assertRaisesRegex(ServiceError,"HTTP 403"):
            request_json("github","/repos/demo/project",opener=opener)

    def test_invalid_json_and_size(self):
        opener=Mock()
        opener.open.return_value=io.BytesIO(b'bad')
        with self.assertRaisesRegex(ServiceError,"invalid JSON"):
            request_json("github","/repos/demo/project",opener=opener)
        with patch("dashboard_core.MAX_RESPONSE",2):
            opener.open.return_value=io.BytesIO(b'{} ')
            with self.assertRaisesRegex(ServiceError,"too large"):
                request_json("github","/repos/demo/project",opener=opener)


class DependencyTests(unittest.TestCase):
    def setUp(self):
        self.package={"ecosystem":"PyPI","name":"demo-package","version":"1.0","source":"requirements.txt"}

    def test_exact_inventory(self):
        rows,skipped=parse_dependencies("requirements.txt",b"Demo_Package==1.0\nother>=2\n# comment\n")
        self.assertEqual(rows,[self.package])
        self.assertEqual(skipped,1)

    def test_scoped_npm_inventory(self):
        data={"packages":{"":{},"node_modules/@demo/test":{"version":"1.2.3"},
                          "node_modules/local":{"link":True,"version":"1.0.0"}}}
        rows,skipped=parse_dependencies("package-lock.json",json.dumps(data).encode())
        self.assertEqual(rows[0]["name"],"@demo/test")
        self.assertEqual(skipped,1)

    @unittest.skipUnless(__import__("sys").version_info >= (3, 11), "stdlib TOML parser requires Python 3.11+")
    def test_cargo_inventory_accepts_only_public_registry_versions(self):
        data = b"""version = 4
[[package]]
name = "demo-crate"
version = "1.2.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
[[package]]
name = "private-crate"
version = "1.0.0"
source = "git+https://PRIVATE_MARKER.example/repo#abcdef"
[[package]]
name = "local-crate"
version = "0.1.0"
[[package]]
name = "invalid-version"
version = "latest"
source = "registry+https://github.com/rust-lang/crates.io-index"
"""
        rows, skipped = parse_dependencies("Cargo.lock", data)
        self.assertEqual(rows, [{"ecosystem":"crates.io", "name":"demo-crate", "version":"1.2.3", "source":"Cargo.lock"}])
        self.assertEqual(skipped, 3)
        self.assertNotIn("PRIVATE_MARKER", json.dumps(rows))
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "Cargo.lock").write_bytes(data)
            (root / "Cargo.toml").write_text("[package]\nname = 'fixture'\n")
            result = inspect_local(root)
            self.assertEqual(result["packages"], rows)
            self.assertEqual(result["dependency_skips"], 3)
            fetch = Mock(return_value={"results":[{}]})
            osv = osv_audit(result["packages"], fetch=fetch)
            self.assertEqual(fetch.call_args.kwargs["payload"], {"queries":[{"package":{"ecosystem":"crates.io", "name":"demo-crate"}, "version":"1.2.3"}]})
            self.assertEqual(osv["checked"], 1)
            self.assertFalse(any(item["state"] == "observed" for item in posture(local=result, osv=osv)["signals"] if item["name"] == "OSV known vulnerabilities"))

    @unittest.skipUnless(__import__("sys").version_info >= (3, 11), "stdlib TOML parser requires Python 3.11+")
    def test_cargo_lock_versions_and_inventory_limits(self):
        entry = '[[package]]\nname="demo-crate"\nversion="1.2.3-beta.1+build"\nsource="registry+https://github.com/rust-lang/crates.io-index"\n'
        for version in (2, 3, 4):
            rows, skipped = parse_dependencies("Cargo.lock", (f"version={version}\n" + entry).encode())
            self.assertEqual((len(rows), skipped), (1, 0))
        self.assertEqual(parse_dependencies("Cargo.lock", ("version=4\n" + entry.replace("github.com/rust-lang", "private.example/rust-lang")).encode()), ([], 1))
        self.assertEqual(parse_dependencies("Cargo.lock", ("version=4\n" + entry.replace("1.2.3-beta.1+build", "01.2.3")).encode()), ([], 1))
        self.assertEqual(parse_dependencies("Cargo.lock", ("version=4\n" + entry.replace("1.2.3-beta.1+build", "1.2.3-01")).encode()), ([], 1))
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root/"Cargo.lock").write_text("version=4\n" + entry + entry.replace("1.2.3-beta.1+build", "2.0.0"))
            with patch("local_audit.PACKAGE_LIMIT", 1):
                result = inspect_local(root)
            self.assertEqual((len(result["packages"]), result["dependency_skips"]), (1, 1))
            with patch("local_audit.FILE_BYTES", 20):
                result = inspect_local(root)
            self.assertEqual((result["state"], result["packages"], result["dependency_skips"]), ("partial", [], 1))

    def test_cargo_unknown_or_malformed_lock_and_missing_parser(self):
        for data in (b"version=99\n", b"[[package]", b"version=4\npackage=42", b"version=4\npackage=[]"):
            self.assertEqual(parse_dependencies("Cargo.lock", data), ([], 1))
        with patch("local_audit.tomllib", None):
            self.assertEqual(parse_dependencies("Cargo.lock", b"version=4\n"), ([], 1))
        with tempfile.TemporaryDirectory() as d:
            (Path(d)/"Cargo.toml").write_text("[package]\nname='fixture'\n")
            self.assertEqual(inspect_local(d)["dependency_skips"], 1)

    def test_osv_queries_do_not_include_path(self):
        fetch=Mock(side_effect=[{"results":[{"vulns":[{"id":"GHSA-fixture"}]}]},
                               {"aliases":["CVE-2000-0002"],"database_specific":{"severity":"HIGH"},"summary":"Fixture"}])
        result=osv_audit([self.package],fetch=fetch)
        query=fetch.call_args_list[0].kwargs["payload"]["queries"][0]
        self.assertEqual(query,{"package":{"ecosystem":"PyPI","name":"demo-package"},"version":"1.0"})
        self.assertEqual(result["findings"][0]["aliases"],["CVE-2000-0002"])
        self.assertEqual(result["findings"][0]["severity"],"high")
        self.assertEqual(result["state"],"complete")

    def test_pagination_not_complete(self):
        result=osv_audit([self.package],fetch=Mock(return_value={"results":[{"next_page_token":"next"}]}))
        self.assertEqual(result["state"],"partial")

    def test_bad_response_not_success(self):
        with self.assertRaises(ServiceError):
            osv_audit([self.package],fetch=Mock(return_value={"results":[]}))

    def test_empty_inventory_no_request(self):
        fetch=Mock()
        self.assertEqual(osv_audit([],fetch=fetch)["state"],"not_checked")
        fetch.assert_not_called()


class LocalAndReports(unittest.TestCase):
    def test_coordinate_scan_preserves_line_numbers_and_order(self):
        marker = b"-----BEGIN " + b"PRIVATE KEY-----"
        # Synthetic, non-working fixture: adjacent matches and empty lines.
        fixture = marker + b" " + marker + b"\n\n" + marker + b"\n" + marker
        self.assertEqual(list(credential_coordinates(fixture)), [
            (1, "private-key-marker", "high"),
            (1, "private-key-marker", "high"),
            (3, "private-key-marker", "high"),
            (4, "private-key-marker", "high"),
        ])

    def test_coordinate_scan_does_not_rescan_preceding_bytes(self):
        class MeasuredBytes(bytes):
            scanned = 0

            def count(self, sub, start=0, end=None):
                if end is None:
                    end = len(self)
                self.scanned += end - start
                return super().count(sub, start, end)

        marker = b"-----BEGIN " + b"PRIVATE KEY-----"
        fixture = MeasuredBytes((b"x" * 1000 + b"\n" + marker + b"\n") * 500)
        findings = list(credential_coordinates(fixture))
        self.assertEqual(len(findings), 500)
        self.assertEqual(findings[-1][0], 1000)
        self.assertLessEqual(fixture.scanned, len(fixture))

    def test_scan_redaction_and_ast(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            token="ghp_"+"A"*36
            (root/"config.txt").write_text("first\n"+token,encoding="utf-8")
            (root/"script.py").write_text("eval(input())\n",encoding="utf-8")
            (root/"requirements.txt").write_text("demo-package==1.0\n",encoding="utf-8")
            (root/"ignored").mkdir()
            (root/"ignored"/"config.txt").write_text(token)
            result=inspect_local(d,["ignored"])
        self.assertEqual(result["state"],"complete")
        self.assertEqual(result["coverage"]["python_files"],1)
        self.assertEqual(len(result["credential_evidence"]),1)
        self.assertEqual(result["credential_evidence"][0]["line"],2)
        self.assertEqual(result["code"][0]["rule"],"dynamic-code-execution")
        self.assertNotIn(token,json.dumps(snapshot(local=result)))

    def test_utf16_marker(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d)/"key.txt").write_bytes(("-----BEGIN "+"PRIVATE KEY-----").encode("utf-16"))
            self.assertEqual(inspect_local(d)["credential_evidence"][0]["rule"],"private-key-marker")

    def test_limits_and_parse_failure_never_score_clean(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d)/"x.py").write_text("not valid python code!")
            result=inspect_local(d)
            self.assertEqual(result["state"],"partial")
            self.assertIsNone(posture(local=result)["score"])
            with patch("local_audit.FILE_BYTES",4):
                result=inspect_local(d)
                self.assertEqual(result["state"],"partial")
                self.assertEqual(result["coverage"]["truncated"],1)

    def test_unsupported_manifest(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d)/"pyproject.toml").write_text("[project]\n")
            self.assertEqual(inspect_local(d)["dependency_skips"],1)

    def test_symlink_not_read(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as outside:
            path=Path(outside)/"key.txt"
            path.write_text("-----BEGIN "+"PRIVATE KEY-----")
            try:
                (Path(d)/"link.txt").symlink_to(path)
            except OSError:
                self.skipTest("Symlinks not available")
            self.assertEqual(inspect_local(d)["credential_evidence"],[])

    def test_score_coverage(self):
        self.assertIsNone(posture()["score"])
        repo={"workflows":{"state":"complete","runs":runs()}}
        score=posture(repo)
        self.assertEqual((score["score"],score["observed"],score["total"]),(0,1,7))

    def test_pdf_wrap_bounds_long_unbroken_paths(self):
        value="W"*400+" "+ "é"*180
        lines=pdf_wrap(value,491,9.5)
        self.assertTrue(all(pdf_width(line,9.5)<=491 for line in lines))
        self.assertEqual("".join(lines),value.replace(" ",""))

    def test_pdf_summary_and_paginated_evidence(self):
        report=snapshot(activity=[{"time":"now","action":"W"*900,"status":"fixture"}]*4)
        pdf=to_pdf(report)
        self.assertIn(b"/Helvetica-Bold",pdf)
        self.assertIn(b"Security assessment",pdf)
        self.assertIn(b"Not measured",pdf)
        self.assertIn(b"Not checked",pdf)
        self.assertIn(b"2 /",pdf)
        self.assertGreater(pdf.count(b"/Type /Page "),1)

    def test_pdf_small_sections_stay_with_their_rows(self):
        layout = PdfLayout()
        layout.y = 110
        rows = ["First limitation", "Second limitation", "Third limitation"]
        layout.section("Scope and limitations", rows)
        for value in rows:
            layout.row(value)
        pages = layout.finish()
        self.assertEqual(len(pages), 2)
        self.assertNotIn(b"Scope and limitations", b"\n".join(pages[0]))
        page = b"\n".join(pages[1])
        for value in ["Scope and limitations", *rows]:
            self.assertIn(value.encode(), page)

    def test_pdf_compact_acceptance_fixture_is_two_pages(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "example.txt").write_text("-----BEGIN " + "PRIVATE KEY-----\n")
            (root / "config.txt").write_text('api_key = "fixture-' + "X" * 40 + '"\n')
            (root / "example.py").write_text("eval(input())\n")
            (root / "requirements.txt").write_text("PyYAML==5.3.1\n")
            local = inspect_local(root)
        local["scope"] = "synthetic-project"
        alerts = get_alerts("demo/project", "fixture_token", fetch=Mock(side_effect=[
            [{"number": 1, "security_advisory": {"summary": "Example advisory", "severity": "high"}}],
            [{"number": 2, "rule": {"id": "fixture-rule", "security_severity_level": "medium"}}],
            [{"number": 3, "secret_type": "fixture"}],
        ]))
        osv = osv_audit(local["packages"], fetch=Mock(side_effect=[
            {"results": [{"vulns": [{"id": "GHSA-fixture"}]}]},
            {"summary": "Synthetic advisory, not a real CVE", "database_specific": {"severity": "HIGH"}},
        ]))
        report = snapshot(local=local, alerts=alerts, osv=osv, activity=[{
            "time": "Acceptance test", "action": "Synthetic local and GitHub alert fixtures",
            "status": "Demonstration only - not a real repository assessment",
        }])
        pdf = to_pdf(report)
        self.assertEqual(pdf.count(b"/Type /Page "), 2)
        self.assertIn(b"1 / 2", pdf)
        self.assertIn(b"2 / 2", pdf)
        self.assertIn(b"Review the report before sharing.", pdf)
        self.assertIn(b"GHSA-fixture", pdf)

    def test_report_secret_metadata_projection_in_all_formats(self):
        marker = "SYNTHETIC-" + "Y" * 32
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root/"config.txt").write_text('api_key = "'+marker+'"')
            local = inspect_local(root)
            self.assertEqual(len(local["credential_evidence"]),1)
            local["credential_evidence"][0].update({"secret":marker,"title":marker,"raw_match":{"value":marker}})
            alerts = get_alerts("demo/project","fixture_token",fetch=Mock(side_effect=[
                [], [], [{"number":9,"secret":marker,"secret_type_display_name":marker,
                          "secret_type":{"nested":marker}}]]))
            alerts["findings"][0].update({"secret":marker,"title":marker,"id":marker})
            report = snapshot(local=local,alerts=alerts)
            self.assertNotIn(marker,json.dumps(report))
            self.assertEqual(report["local_audit"]["credential_evidence"][0]["path"],"config.txt")
            self.assertEqual(report["local_audit"]["credential_evidence"][0]["line"],1)
            self.assertEqual(report["local_audit"]["credential_evidence"][0]["rule"],"generic-credential-assignment")
            # Exercise the disk boundary directly as well: extra fields inserted
            # after snapshot creation must not reintroduce raw match data.
            report["github_alerts"]["findings"][0].update({"secret":marker,"title":marker})
            report["local_audit"]["credential_evidence"][0].update({"raw_match":marker,"title":marker})
            report["unexpected_credential"] = marker
            for ext in ("json","html","pdf"):
                path=root/("audit."+ext)
                export(report,path)
                data=path.read_bytes()
                self.assertNotIn(marker.encode(),data)
                self.assertIn(b"config.txt",data)
                self.assertIn(b"generic-credential-assignment",data)
                self.assertIn(b"Credential alert",data)
            saved=json.loads((root/"audit.json").read_text())
            self.assertEqual(saved["local_audit"]["secrets"][0]["path"], "config.txt")
            self.assertNotIn("credential_evidence", saved["local_audit"])
            self.assertEqual(saved["github_alerts"]["findings"][0]["number"],9)
            self.assertEqual(saved["github_alerts"]["sources"]["Secret scanning"]["count"],1)

    def test_credential_patterns_in_location_metadata_are_redacted(self):
        marker = "ghp_" + "Z" * 36
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / marker
            root.mkdir()
            (root / ("config-" + marker + ".txt")).write_text(marker)
            (root / ("script-" + marker + ".py")).write_text("eval(input())")
            (root / ("requirements-" + marker + ".txt")).write_text("demo-package==1.0")
            local = inspect_local(root)
            self.assertNotIn(marker, json.dumps(local))
            self.assertEqual(local["credential_evidence"][0]["path"], "config-[credential-redacted].txt")
            self.assertEqual(local["credential_evidence"][0]["line"], 1)
            self.assertEqual(local["code"][0]["path"], "script-[credential-redacted].py")
            self.assertEqual(local["packages"][0]["source"], "requirements-[credential-redacted].txt")
            report = snapshot(local=local)
            report["local_audit"]["credential_evidence"][0]["path"] = marker + ".txt"
            for ext in ("json", "html", "pdf"):
                path = Path(d) / ("report." + ext)
                export(report, path)
                self.assertNotIn(marker.encode(), path.read_bytes())
                self.assertIn(b"[credential-redacted]", path.read_bytes())

    def test_missing_coordinate_evidence_requires_a_rescan(self):
        local = {"state": "complete", "coverage": {"text_files": 1}}
        self.assertIsNone(posture(local=local)["score"])
        with self.assertRaisesRegex(ValueError, "rescan"):
            snapshot(local=local)

    def test_export_formats_escape_untrusted_text(self):
        report=snapshot(activity=[{"time":"now","action":"<script>alert(1)</script>","status":"fixture"}]*100)
        self.assertIn("&lt;script&gt;",to_html(report))
        self.assertNotIn("<script>",to_html(report))
        pdf=to_pdf(report)
        self.assertTrue(pdf.startswith(b"%PDF-1.4"))
        self.assertIn(b"startxref",pdf)
        self.assertGreater(pdf.count(b"/Type /Page "),1)
        with tempfile.TemporaryDirectory() as d:
            for ext in ("json","html","pdf"):
                path=Path(d)/("audit."+ext)
                export(report,path)
                self.assertGreater(path.stat().st_size,100)
            self.assertEqual(json.loads((Path(d)/"audit.json").read_text())["schema_version"],2)
            with self.assertRaises(ValueError):
                export(report,Path(d)/"invalid.txt")


if __name__=="__main__":
    unittest.main()

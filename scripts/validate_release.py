"""Acceptance checks for the exact published V2 source, with synthetic fixtures.

Run offline with --source .; --live explicitly queries GitHub metadata/alerts
and OSV for the synthetic package only. Nothing here installs or runs fixtures.
"""
import argparse
import json
import os
from pathlib import Path
import sys
import subprocess
import tempfile
from unittest.mock import Mock


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--live", action="store_true")
    parser.add_argument("--require-native", action="store_true", help="Reject the legacy CLI fallback.")
    args = parser.parse_args()
    sys.path.insert(0, str(args.source.resolve() / "src"))
    from dashboard_core import get_repository, get_alerts, osv_audit, workflow_stats, ServiceError
    from local_audit import inspect_local
    from audit_report import snapshot, export

    args.output.mkdir(parents=True, exist_ok=True)
    test_secret = "fixture-" + "X" * 40
    with tempfile.TemporaryDirectory(prefix="acceptance-") as temp:
        fixture = Path(temp) / "synthetic-project"
        fixture.mkdir()
        (fixture / "example.txt").write_text("-----BEGIN " + "PRIVATE KEY-----\n", encoding="utf-8")
        (fixture / "config.txt").write_text('api_key = "' + test_secret + '"\n', encoding="utf-8")
        (fixture / "example.py").write_text("eval(input())\n", encoding="utf-8")
        # Intentionally outdated dependency; inventory and advisory lookup only.
        (fixture / "requirements.txt").write_text("PyYAML==5.3.1\n", encoding="utf-8")
        local = inspect_local(fixture)
    assert local["state"] == "complete", local["state"]
    assert {f["rule"] for f in local["credential_evidence"]} >= {"private-key-marker", "generic-credential-assignment"}
    assert any(f["rule"] == "dynamic-code-execution" for f in local["code"])
    assert len(local["packages"]) == 1
    assert local["packages"][0]["version"] == "5.3.1"

    # No real private alert details are exported: exercise alert parsing with fixtures.
    alerts = get_alerts("demo/project", "fixture_token", fetch=Mock(side_effect=[
        [{"number": 1, "security_advisory": {"summary": "Example advisory", "severity": "high"}}],
        [{"number": 2, "rule": {"id": "fixture-rule", "security_severity_level": "medium"}}],
        [{"number": 3, "secret_type": "fixture", "secret": test_secret}],
    ]))
    assert len(alerts["findings"]) == 3
    assert all(v["state"] == "complete" for v in alerts["sources"].values())

    summary = {"fixture_local": "passed", "fixture_alerts": "passed",
               "public_repositories": [], "authenticated_alert_sources": {}, "live_osv": "not requested"}
    errors = []
    osv = osv_audit(local["packages"], fetch=Mock(side_effect=[
        {"results": [{"vulns": [{"id": "GHSA-fixture"}]}]},
        {"summary": "Synthetic advisory, not a real CVE", "database_specific": {"severity": "HIGH"}},
    ]))
    assert osv["state"] == "complete" and len(osv["findings"]) == 1
    if args.live:
        # The Actions token is repository-scoped and read-only; never use it for other repos.
        token = os.environ.get("GH_TOKEN", "")
        repo_name = os.environ["GITHUB_REPOSITORY"]
        if not token:
            errors.append("Missing read-only workflow token")
        else:
            # New workflow installation token formats may not match the V2 PAT
            # validator. In that case explicitly distinguish a CLI transport test
            # from a native token connection; do not weaken the published client.
            def cli_fetch(service, path, *, token="", payload=None):
                allowed = "/repos/" + repo_name
                if service != "github" or payload is not None or not (
                        path == allowed or path.startswith(allowed + "/")):
                    raise ServiceError("Unexpected authenticated route")
                try:
                    result = subprocess.run(
                        ["gh", "api", "--method", "GET", path],
                        capture_output=True, check=False, timeout=25,
                    )
                    if result.returncode:
                        raise ServiceError("GitHub CLI: source unavailable")
                    return json.loads(result.stdout)
                except (OSError, subprocess.TimeoutExpired, ValueError):
                    raise ServiceError("GitHub CLI: request unavailable") from None

            try:
                fetch_options = {}
                try:
                    own = get_repository(repo_name, token=token)
                    summary["authenticated_transport"] = "native"
                except ValueError as exc:
                    # Only the known local token format check is eligible.
                    if str(exc) != "Invalid token format":
                        raise
                    if args.require_native:
                        raise ServiceError("Native authenticated token format rejected") from None
                    summary["native_workflow_token"] = "unsupported token format"
                    summary["authenticated_transport"] = "GitHub CLI fallback, not native PAT"
                    fetch_options = {"fetch": cli_fetch}
                    own = get_repository(repo_name, token=token, **fetch_options)
                assert not own["private"], "The public acceptance workflow does not audit private repos"
                summary["authenticated_metadata"] = "passed"
                summary["authenticated_workflows"] = own["workflows"]["state"]
                if own["workflows"]["state"] != "complete":
                    errors.append("Authenticated workflow metadata unavailable")
                actual = get_alerts(repo_name, token, **fetch_options)
                # Record endpoint availability only, never real alert details or counts.
                summary["authenticated_alert_sources"] = {k: v["state"] for k, v in actual["sources"].items()}
            except ServiceError:
                summary["authenticated_metadata"] = "unavailable"
                errors.append("Authenticated repository metadata unavailable")

        public = ("CLUTCH-AI-Pentest", "CLUTCH-CTFLab", "CLUTCH-DevSecOps",
                  "CLUTCH-HashLab", "CLUTCH-LogAnalyzer", "CLUTCH-NetMapper",
                  "CLUTCH-SecureVault", "CLUTCH-WebAudit", "CLUTCH-Workbench",
                  "guardihack-rssi")
        for name in public:
            full = "0xCLUTCH404/" + name
            try:
                repo = get_repository(full)
                summary["public_repositories"].append({
                    "repository": full, "metadata": "available",
                    "workflows": repo["workflows"]["state"], **workflow_stats(repo)})
            except ServiceError:
                summary["public_repositories"].append({"repository": full, "metadata": "unavailable"})
        if any(r["metadata"] != "available" or r.get("workflows") != "complete"
               for r in summary["public_repositories"]):
            errors.append("One or more public repository views unavailable")

        try:
            actual_osv = osv_audit(local["packages"])
            summary["live_osv"] = actual_osv["state"]
            summary["live_osv_findings"] = len(actual_osv["findings"])
            if actual_osv["findings"]:
                osv = actual_osv
            else:
                errors.append("OSV returned no advisories for the known-outdated fixture")
        except ServiceError:
            summary["live_osv"] = "unavailable"
            errors.append("OSV service unavailable")

    # The sample is synthetic, irrespective of connectivity. Never export actual alerts.
    report = snapshot(local=local, alerts=alerts, osv=osv, activity=[{
        "time": "Acceptance test", "action": "Synthetic local and GitHub alert fixtures",
        "status": "Demonstration only - not a real repository assessment",
    }])
    for ext in ("json", "html", "pdf"):
        path = args.output / ("synthetic-audit." + ext)
        export(report, path)
        data = path.read_bytes()
        assert len(data) > 100 and test_secret.encode() not in data
        assert ("-----BEGIN " + "PRIVATE KEY-----").encode() not in data
        if ext == "pdf":
            assert data.startswith(b"%PDF-1.4") and data.endswith(b"%%EOF\n")
            xref = int(data.rsplit(b"startxref\n", 1)[1].splitlines()[0])
            assert data[xref:].startswith(b"xref\n")
        elif ext == "json":
            assert json.loads(data)["schema_version"] == 2
    summary["exports"] = "passed"
    summary["errors"] = errors
    (args.output / "validation.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))
    if errors:
        raise SystemExit(1)


if __name__ == "__main__":
    main()

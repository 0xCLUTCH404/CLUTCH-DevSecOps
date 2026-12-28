import io
import json
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError, URLError

import github_status as status


class RepositoryPathTests(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(status.repo_path("0xCLUTCH404/CLUTCH-DevSecOps"),
                         "/repos/0xCLUTCH404/CLUTCH-DevSecOps")

    def test_invalid_or_url_like(self):
        for value in ("", "owner", "owner/..", "owner/.", "owner/x/y", "owner/x?x=y",
                      "https://github.com/x/y", "owner/%2f", "owner/x#y", "owner/é", "owner/x\n"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                status.repo_path(value)


class ApiTests(unittest.TestCase):
    def opener(self, data):
        opener = Mock()
        opener.open.return_value = io.BytesIO(data)
        return opener

    def test_json_request(self):
        opener = self.opener(b'{"ok": true}')
        self.assertEqual(status.request_json("/repos/a/b", opener=opener), {"ok": True})
        req = opener.open.call_args.args[0]
        self.assertEqual(req.full_url, "https://api.github.com/repos/a/b")
        self.assertEqual(req.get_method(), "GET")
        self.assertNotIn("Authorization", req.headers)
        self.assertEqual(opener.open.call_args.kwargs["timeout"], 10)

    def test_bad_json_and_type(self):
        for raw in (b"{broken", b"[]", b"\xff"):
            with self.subTest(raw=raw), self.assertRaises(status.GitHubError):
                status.request_json("/repos/a/b", opener=self.opener(raw))

    def test_response_limit(self):
        with patch.object(status, "MAX_RESPONSE", 8), self.assertRaisesRegex(status.GitHubError, "size limit"):
            status.request_json("/repos/a/b", opener=self.opener(b'{"long": true}'))

    def test_http_errors(self):
        for code, expected in ((301, "redirected"), (403, "rate limited"), (404, "not found"),
                               (429, "rate limited"), (500, "HTTP 500")):
            opener = Mock()
            opener.open.side_effect = HTTPError("https://api.github.com/repos/a/b", code, "error", {}, None)
            with self.subTest(code=code), self.assertRaisesRegex(status.GitHubError, expected):
                status.request_json("/repos/a/b", opener=opener)

    def test_network_error(self):
        opener = Mock()
        opener.open.side_effect = URLError("offline")
        with self.assertRaisesRegex(status.GitHubError, "Could not reach"):
            status.request_json("/repos/a/b", opener=opener)

    def test_invalid_path(self):
        with self.assertRaises(ValueError):
            status.request_json("https://example.com", opener=Mock())


class ReportTests(unittest.TestCase):
    def metadata(self):
        return {"private": False, "default_branch": "release/next&test", "full_name": "a/b",
                "license": {"spdx_id": "MIT"}, "archived": False, "stargazers_count": 5,
                "open_issues_count": 8, "pushed_at": "2026-01-01T00:00:00Z"}

    def test_report_and_encoded_branch(self):
        fetch = Mock(side_effect=[self.metadata(), {"workflow_runs": [
            {"name": "CI", "status": "completed", "conclusion": "failure", "head_sha": "abc"},
            {"name": "Build", "status": "in_progress", "conclusion": None},
        ]}])
        report = status.inspect_repository("a/b", fetch=fetch)
        self.assertEqual(report["license"], "MIT")
        self.assertEqual(report["open_issues_and_prs"], 8)
        self.assertEqual(report["recent_workflow_runs"][0]["conclusion"], "failure")
        self.assertIsNone(report["recent_workflow_runs"][1]["conclusion"])
        self.assertEqual(fetch.call_args_list[1].args[0],
                         "/repos/a/b/actions/runs?branch=release%2Fnext%26test&per_page=5")

    def test_no_runs_is_not_a_pass(self):
        fetch = Mock(side_effect=[self.metadata(), {"workflow_runs": []}])
        self.assertEqual(status.inspect_repository("a/b", fetch=fetch)["recent_workflow_runs"], [])

    def test_private_or_invalid_metadata(self):
        for meta in ({"private": True, "default_branch": "main"}, {"private": False}, {}):
            fetch = Mock(return_value=meta)
            with self.subTest(meta=meta), self.assertRaises(status.GitHubError):
                status.inspect_repository("a/b", fetch=fetch)
            fetch.assert_called_once()

    def test_bad_workflow_response(self):
        for runs in ({}, {"workflow_runs": [1]}, {"workflow_runs": None}):
            fetch = Mock(side_effect=[self.metadata(), runs])
            with self.subTest(runs=runs), self.assertRaises(status.GitHubError):
                status.inspect_repository("a/b", fetch=fetch)

    def test_error_exit_and_no_extra_request(self):
        output = io.StringIO()
        with patch("sys.stderr", output), self.assertRaises(SystemExit) as exc:
            status.main(["not-a-repo"])
        self.assertEqual(exc.exception.code, 2)
        self.assertIn("OWNER/REPO", output.getvalue())


if __name__ == "__main__":
    unittest.main()

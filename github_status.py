"""Read public GitHub repository metadata and recent default-branch Actions runs."""

import argparse
import json
import re
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

API = "https://api.github.com"
MAX_RESPONSE = 2 * 1024 * 1024
OWNER = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}\Z", re.ASCII)
REPO = re.compile(r"[A-Za-z0-9_.-]{1,100}\Z", re.ASCII)


class GitHubError(Exception):
    """An API request failed or returned unexpected data."""


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Never follow a redirect outside the explicit API requests.
        return None


def repo_path(value):
    parts = value.split("/")
    if (len(parts) != 2 or not OWNER.fullmatch(parts[0])
            or not REPO.fullmatch(parts[1]) or parts[1] in {".", ".."}):
        raise ValueError("Expected a public repository in OWNER/REPO format (not a URL).")
    return "/repos/" + "/".join(quote(part, safe="") for part in parts)


def request_json(path, *, opener=None):
    if not path.startswith("/repos/"):
        raise ValueError("Expected a GitHub repository API path.")
    if opener is None:
        opener = build_opener(NoRedirect())
    req = Request(API + path, headers={
        "Accept": "application/vnd.github+json",
        "User-Agent": "CLUTCH-DevSecOps",
        "X-GitHub-Api-Version": "2022-11-28",
    })
    try:
        with opener.open(req, timeout=10) as response:
            raw = response.read(MAX_RESPONSE + 1)
    except HTTPError as exc:
        if exc.code in (403, 429):
            message = "GitHub denied the request or rate limited this connection. Retry later."
        elif exc.code == 404:
            message = "Repository or Actions metadata not found or not public."
        elif 300 <= exc.code < 400:
            message = "GitHub redirected the request. Use the repository's current owner/name."
        else:
            message = f"GitHub API returned HTTP {exc.code}."
        raise GitHubError(message) from exc
    except (URLError, OSError) as exc:
        raise GitHubError("Could not reach the GitHub API (network or timeout).") from exc
    if len(raw) > MAX_RESPONSE:
        raise GitHubError("GitHub API response exceeded the size limit.")
    try:
        data = json.loads(raw)
    except (ValueError, UnicodeError) as exc:
        raise GitHubError("GitHub returned invalid JSON.") from exc
    if not isinstance(data, dict):
        raise GitHubError("GitHub returned an unexpected response type.")
    return data


def inspect_repository(repository, *, fetch=request_json):
    path = repo_path(repository)
    metadata = fetch(path)
    branch = metadata.get("default_branch")
    if metadata.get("private") is not False or not isinstance(branch, str) or not branch:
        raise GitHubError("Expected metadata for a public repository with a default branch.")
    query = urlencode({"branch": branch, "per_page": 5})
    actions = fetch(path + "/actions/runs?" + query)
    runs = actions.get("workflow_runs")
    if not isinstance(runs, list) or any(not isinstance(run, dict) for run in runs):
        raise GitHubError("GitHub returned unexpected workflow run data.")
    license_info = metadata.get("license")
    return {
        "schema_version": 1,
        "repository": metadata.get("full_name", repository),
        "default_branch": branch,
        "archived": metadata.get("archived"),
        "license": license_info.get("spdx_id") if isinstance(license_info, dict) else None,
        "stars": metadata.get("stargazers_count"),
        "open_issues_and_prs": metadata.get("open_issues_count"),
        "last_push": metadata.get("pushed_at"),
        "recent_workflow_runs": [
            {key: run.get(key) for key in (
                "name", "event", "status", "conclusion", "created_at", "html_url", "head_sha",
            )}
            for run in runs[:5]
        ],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=(
        "Inspect a public GitHub repository and up to five recent default-branch Actions runs. "
        "Sends the repository name to api.github.com; no token or local file upload."
    ))
    parser.add_argument("repository", metavar="OWNER/REPO")
    args = parser.parse_args(argv)
    try:
        report = inspect_repository(args.repository)
    except (ValueError, GitHubError) as exc:
        parser.exit(2, f"{exc}\n")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())

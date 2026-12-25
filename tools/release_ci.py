"""Which release gate suites already passed on the tagged code.

The Release workflow runs the Tests workflow before it builds. When CI already
ran it on exactly the tagged files and it passed, running it again proves
nothing new, so the release reuses that result.

A run counts only with proof that it tested the tagged files:
- a push run whose commit is the tagged commit;
- a pull request run on the merged head (the merge commit's second parent)
  whose checked-out test merge has the tagged commit's tree. GitHub records
  only the head on the run, so the test merge comes from the job log
  (actions/checkout fetches it as `+<sha>:refs/remotes/pull/<n>/merge`), and
  its tree from the API. Any missing piece: the run does not count.

For each suite, the newest finished run that counts decides: success reuses
it; anything else runs the suite again. Cancelled and skipped runs decide
nothing. If the lookup itself fails, every suite runs.

Usage: python tools/release_ci.py SHA  (GITHUB_REPOSITORY, GITHUB_TOKEN set)
Prints one line per suite and, with GITHUB_OUTPUT, writes `<key>=true|false`.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import urllib.request

SUITES = {
    'tests': '.github/workflows/tests.yml',
}
UNDECIDED = {'cancelled', 'skipped'}
TEST_MERGE = re.compile(r'\+([0-9a-f]{40}):refs/remotes/pull/\d+/merge')


def git(*args: str) -> str:
    done = subprocess.run(['git', *args], capture_output=True, text=True, check=False)
    return done.stdout.strip() if done.returncode == 0 else ''


def tagged(sha: str) -> tuple[str, str, str | None]:
    """The tagged commit, its tree, and the merged pull request head (second parent) if any."""
    commit = git('rev-parse', '--verify', f'{sha}^{{commit}}')
    if not commit:
        raise SystemExit('the tagged commit is not in this checkout')
    parents = git('rev-list', '--parents', '-n', '1', commit).split()[1:]
    return commit, git('rev-parse', f'{commit}^{{tree}}'), parents[1] if len(parents) == 2 else None


def counts(run: dict, commit: str, tree: str, head: str | None, tested_tree) -> bool:
    """True only with proof that the run tested the tagged files."""
    if run.get('event') == 'push':
        return run.get('head_sha') == commit
    if run.get('event') == 'pull_request' and head and run.get('head_sha') == head:
        return tested_tree(run) == tree
    return False


def decide(runs: list[dict], commit: str, tree: str, head: str | None, tested_tree) -> dict[str, dict | None]:
    """For each suite, the passed run to reuse, or None to run it again."""
    result: dict[str, dict | None] = {}
    for key, path in SUITES.items():
        finished = sorted((run for run in runs if run.get('path') == path and run.get('status') == 'completed'
                           and run.get('conclusion') not in UNDECIDED),
                          key=lambda run: run.get('updated_at') or '', reverse=True)
        newest = next((run for run in finished if counts(run, commit, tree, head, tested_tree)), None)
        result[key] = newest if newest and newest.get('conclusion') == 'success' else None
    return result


class _NoTokenOnRedirect(urllib.request.HTTPRedirectHandler):
    """Job logs redirect to signed blob storage, which refuses (401) a request that also carries the token."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None:
            new.remove_header('Authorization')
        return new


class GitHub:
    def __init__(self, repo: str, token: str):
        self.repo, self.token = repo, token
        self.opener = urllib.request.build_opener(_NoTokenOnRedirect)

    def get(self, path: str, raw: bool = False):
        request = urllib.request.Request(
            f'https://api.github.com/repos/{self.repo}/{path}',
            headers={'Authorization': f'Bearer {self.token}', 'Accept': 'application/vnd.github+json',
                     'X-GitHub-Api-Version': '2022-11-28'})
        with self.opener.open(request, timeout=60) as response:
            return response.read().decode('utf-8', 'replace') if raw else json.load(response)

    def runs(self, sha: str) -> list[dict]:
        return self.get(f'actions/runs?head_sha={sha}&per_page=100')['workflow_runs']

    def tested_tree(self, run: dict) -> str | None:
        jobs = self.get(f'actions/runs/{run["id"]}/jobs?per_page=100')['jobs']
        for job in jobs:
            if job.get('conclusion') in (None, 'skipped'):
                continue
            match = TEST_MERGE.search(self.get(f'actions/jobs/{job["id"]}/logs', raw=True))
            if match:
                return self.get(f'git/commits/{match.group(1)}')['tree']['sha']
        return None


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        raise SystemExit(__doc__)
    commit, tree, head = tagged(argv[0])
    github = GitHub(os.environ['GITHUB_REPOSITORY'], os.environ['GITHUB_TOKEN'])
    try:
        runs = [run for sha in (commit, head) if sha for run in github.runs(sha)]
        decided = decide(runs, commit, tree, head, github.tested_tree)
    except Exception as error:  # noqa: BLE001 - any lookup failure means: run every suite.
        print(f'::warning::could not read earlier CI results ({error!r}); the release runs every suite')
        decided = dict.fromkeys(SUITES)
    lines = []
    for key, run in decided.items():
        lines.append(f'{key}={"true" if run else "false"}')
        print(f'{key}: ' + (f'passed in {run["html_url"]} ({run["event"]}, {run["head_sha"][:12]}); not run again'
                            if run else 'no passed run on this code; the release runs it'))
    if os.environ.get('GITHUB_OUTPUT'):
        with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as output:
            output.write(''.join(line + '\n' for line in lines))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

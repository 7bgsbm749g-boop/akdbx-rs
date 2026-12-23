"""tools/release_ci.py: a release reuses a suite's result only for runs on exactly the tagged code."""
import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

import release_ci  # noqa: E402

TESTS = release_ci.SUITES['tests']
MORNING, LATER, LAST = (f'2030-01-02T{hour}:00:00Z' for hour in ('09', '10', '11'))


class TaggedCommit(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        self.folder = Path(folder.name)
        os.chdir(folder.name)
        names = {f'GIT_{who}_{what}': 'test@example.invalid' for who in ('AUTHOR', 'COMMITTER') for what in ('NAME', 'EMAIL')}
        patch = mock.patch.dict(os.environ, names | {'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_CONFIG_NOSYSTEM': '1'})
        patch.start()
        self.addCleanup(patch.stop)
        self.git('init', '-q', '-b', 'main')

    def git(self, *words):
        return subprocess.run(['git', *words], check=True, capture_output=True, text=True).stdout.strip()

    def commit(self, name):
        Path(name).write_text(name, encoding='utf-8')
        self.git('add', name)
        self.git('commit', '-q', '-m', name)
        return self.git('rev-parse', 'HEAD')

    def test_a_merge_commit_gives_its_tree_and_the_merged_head(self):
        self.commit('base')
        self.git('switch', '-q', '-c', 'pr')
        head = self.commit('fix')
        self.git('switch', '-q', 'main')
        self.git('merge', '-q', '--no-ff', '-m', 'merge', 'pr')
        merge = self.git('rev-parse', 'HEAD')
        self.assertEqual(release_ci.tagged(merge), (merge, self.git('rev-parse', 'HEAD^{tree}'), head))
        self.assertIsNone(release_ci.tagged(self.commit('plain'))[2])

    def test_an_unknown_commit_stops_the_release(self):
        self.commit('base')
        with self.assertRaises(SystemExit):
            release_ci.tagged('0' * 40)

    def test_a_failed_lookup_runs_every_suite(self):
        commit, output = self.commit('base'), self.folder / 'out'
        settings = {'GITHUB_REPOSITORY': 'o/r', 'GITHUB_TOKEN': 't', 'GITHUB_OUTPUT': str(output)}
        printed = io.StringIO()
        with (mock.patch.dict(os.environ, settings), contextlib.redirect_stdout(printed),
              mock.patch.object(release_ci.GitHub, 'runs', side_effect=OSError('HTTP Error 502'))):
            self.assertEqual(release_ci.main([commit]), 0)
        self.assertEqual(output.read_text(), ''.join(f'{key}=false\n' for key in release_ci.SUITES))
        self.assertIn('runs every suite', printed.getvalue())


def run(sha, conclusion='success', updated=MORNING, path=TESTS, status='completed', event='pull_request', tested='tree'):
    return {'path': path, 'head_sha': sha, 'status': status, 'conclusion': conclusion, 'updated_at': updated,
            'event': event, 'tested': tested}


def decide(*runs, head='head'):
    return release_ci.decide(list(runs), 'merge', 'tree', head, lambda one: one['tested'])['tests']


class Decision(unittest.TestCase):
    def test_a_pull_request_run_counts_only_when_its_test_merge_had_the_tagged_tree(self):
        passed = run('head')
        self.assertIs(decide(passed), passed)
        self.assertIsNone(decide())
        # The run tested the head merged into another base: other files.
        self.assertIsNone(decide(run('head', tested='other')))
        self.assertIsNone(decide(run('head', tested=None)))
        self.assertIsNone(decide(passed, head=None))
        # A push run counts only for the tagged commit itself, and other events never.
        pushed = run('merge', event='push', tested=None)
        self.assertIs(decide(pushed), pushed)
        self.assertIsNone(decide(run('head', event='push')))
        self.assertIsNone(decide(run('merge', event='workflow_dispatch')))

    def test_the_newest_finished_run_on_the_same_code_decides(self):
        passed = run('head')
        # A newer failure on the same code wins over the older pass.
        self.assertIsNone(decide(passed, run('merge', 'failure', LATER, event='push')))
        for other in (run('merge', None, LAST, status='in_progress', event='push'),
                      run('merge', 'cancelled', LAST, event='push'),
                      run('merge', 'skipped', LAST, event='push'),
                      run('head', 'failure', LAST, tested='other'),
                      run('merge', 'failure', LAST, path='.github/workflows/tests-copy.yml', event='push')):
            self.assertIs(decide(passed, other), passed)

    def test_the_test_merge_is_read_from_the_checkout_log(self):
        merge, calls = '46094bacaf6cbcebc759b3f33da2825f9cd0cb95', []

        class Fake(release_ci.GitHub):
            def get(self, path, raw=False):
                calls.append(path)
                return {
                    'actions/runs/7/jobs?per_page=100': {'jobs': [
                        {'id': 1, 'conclusion': 'skipped'}, {'id': 2, 'conclusion': 'failure'},
                        {'id': 3, 'conclusion': 'success'}]},
                    'actions/jobs/2/logs': 'the job failed before its checkout\n',
                    'actions/jobs/3/logs': f'fetch --depth=1 origin +{merge}:refs/remotes/pull/132/merge\n',
                    f'git/commits/{merge}': {'tree': {'sha': 'its-tree'}},
                }[path]

        self.assertEqual(Fake('o/r', 't').tested_tree({'id': 7}), 'its-tree')
        self.assertNotIn('actions/jobs/1/logs', calls)

    def test_the_token_is_not_sent_to_the_log_storage(self):
        request = urllib.request.Request('https://api.github.com/repos/o/r/actions/jobs/1/logs',
                                         headers={'Authorization': 'Bearer t'})
        new = release_ci._NoTokenOnRedirect().redirect_request(
            request, None, 302, 'Found', {}, 'https://storage.example.test/log?sig=x')
        self.assertEqual(new.full_url, 'https://storage.example.test/log?sig=x')
        self.assertFalse(new.has_header('Authorization'))


if __name__ == '__main__':
    unittest.main()

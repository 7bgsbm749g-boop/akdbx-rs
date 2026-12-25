"""The rules of the Release workflow that protect a published version and its keys."""
import json
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

import build_npm_package  # noqa: E402
import build_wheel  # noqa: E402
import release_ci  # noqa: E402

TEXT = (ROOT / '.github' / 'workflows' / 'release.yml').read_text(encoding='utf-8')
PROGRAMS = (ROOT / '.github' / 'workflows' / 'programs.yml').read_text(encoding='utf-8')


def job(name):
    body = TEXT[TEXT.index(f'\n  {name}:\n') + 1:]
    end = re.search(r'\n  [a-z-]+:\n', body)
    return body[:end.start()] if end else body


class Gates(unittest.TestCase):
    def test_only_a_suite_that_passed_on_this_code_is_skipped(self):
        self.assertIn('python tools/release_ci.py "$GITHUB_SHA"', job('verify'))
        self.assertIn('actions: read', job('verify'))
        self.assertIn('git merge-base --is-ancestor "$GITHUB_SHA" origin/main', job('verify'))
        for key, path in release_ci.SUITES.items():
            self.assertTrue((ROOT / path).is_file())
            self.assertIn(f"if: needs.verify.outputs.{key} != 'true'", job(key))
            self.assertIn(f'uses: ./{path}', job(key))
            self.assertIn(f'{key}: ${{{{ steps.reuse.outputs.{key} }}}}', job('verify'))

    def test_every_job_needs_the_success_of_the_jobs_before_it(self):
        self.assertIn("if: ${{ !cancelled() && needs.verify.result == 'success' && !contains(needs.*.result, 'failure') "
                      "&& !contains(needs.*.result, 'cancelled') }}", job('programs'))
        self.assertIn(f'needs: [verify, {", ".join(release_ci.SUITES)}]', job('programs'))
        for name, needed in (('build', ['programs']), ('install', ['build']), ('extension', ['build']),
                             ('publish', ['build', 'install', 'extension']), ('npm', ['build', 'install', 'publish'])):
            with self.subTest(name):
                condition = re.search(r'\n    if: (.*)\n', job(name)).group(1)
                self.assertTrue(condition.startswith('${{ !cancelled() && '))
                self.assertEqual(re.findall(r"needs\.([a-z]+)\.result == 'success'", condition), needed)
                self.assertIn(f'needs: [verify, {", ".join(needed)}]', job(name))

    def test_every_platform_is_built_and_installed(self):
        platforms = json.loads(re.search(r"platforms: '(.*)'", job('programs')).group(1))
        self.assertEqual(platforms, list(build_wheel.RELEASE_PLATFORMS))
        self.assertEqual(re.findall(r'platform: (\w+)}', job('install')), platforms)
        self.assertEqual({tags[0] for tags in build_npm_package.PLATFORMS.values()}, set(platforms))
        for platform in platforms:
            self.assertRegex(PROGRAMS, rf'\n +{platform}\) +target=')


class Signature(unittest.TestCase):
    late = job('firefox-signature')

    def test_only_the_two_signing_steps_get_the_key(self):
        early = job('extension')
        for part, timeout in ((early, 1200), (self.late, 19800)):
            self.assertEqual(part.count('secrets.AMO_JWT'), 2)
            self.assertIn('AMO_JWT_ISSUER: ${{ secrets.AMO_JWT_ISSUER }}', part)
            self.assertIn('AMO_JWT_SECRET: ${{ secrets.AMO_JWT_SECRET }}', part)
            self.assertIn(f'clean/bin/akdbx firefox-signing-program --output ext --timeout {timeout}', part)
            # The program that gets the key comes from this run's build, never from the release, which can change.
            self.assertLess(part.index('name: dist'), part.index('pip install'))
            self.assertLess(part.index('pip install'), part.index('secrets.AMO_JWT_ISSUER'))
            self.assertNotIn('gh release download', part)
        self.assertEqual(TEXT.count('secrets.AMO_JWT'), 4)

    def test_a_missing_or_late_signature_does_not_stop_the_release(self):
        early = job('extension')
        for status, state in ((0, 'true'), (3, 'false'), (4, 'pending')):
            self.assertRegex(early, rf'"\$status" -eq {status} \]; then\n +echo signed={state} ')
        self.assertIn('exit 1', early)
        self.assertIn("needs.extension.outputs.signed == 'pending'", self.late)
        self.assertIn("needs.publish.result == 'success'", self.late)
        minutes = int(re.search(r'timeout-minutes: (\d+)', self.late).group(1))
        self.assertTrue(19800 / 60 < minutes <= 360)

    def test_the_late_job_adds_files_and_never_rewrites_the_checksums(self):
        self.assertIn('gh release upload "$TAG" "$1" "$1.sha256" --clobber', self.late)
        self.assertIn('subject-path: ext/akdbx-extension-firefox-*.xpi', self.late)
        self.assertNotIn('SHA256SUMS >', self.late)

    def test_every_published_file_has_a_checksum_and_an_attestation(self):
        publish = job('publish')
        self.assertLess(publish.index('sha256sum akdbx-* > SHA256SUMS'), publish.index('attest-build-provenance'))
        self.assertIn('subject-path: dist/akdbx-*', publish)

    def test_the_late_job_changes_the_notes_once(self):
        """The announcement becomes the line of the attached or the refused add-on, and a second run accepts it."""
        scripts = [textwrap.dedent(part[:part.index('\n          PY\n')]) for part in self.late.split("<<'PY'\n")[1:]]
        attached, refused = scripts
        marked = re.search(r"printf '(\\n<!-- akdbx-firefox-signature.*?)' \"", job('publish')).group(1)
        pending = 'Notes.\n' + marked.replace('\\n', '\n').replace('%s', '1.2.3.4') + '\nGenerated notes.\n'
        self.assertIn('not available yet', pending)
        name = 'akdbx-extension-firefox-1.2.3.4.xpi'
        with tempfile.TemporaryDirectory() as folder:
            notes = Path(folder, 'notes.md')

            def run(script, *words):
                done = subprocess.run([sys.executable, '-c', script, str(notes), *words], capture_output=True, check=False)
                return done.returncode, notes.read_text(encoding='utf-8')

            notes.write_text(pending, encoding='utf-8')
            status, text = run(attached, name)
            self.assertEqual(status, 0)
            self.assertIn(f'now attached** ({name}', text)
            self.assertIn('Generated notes.', text)
            self.assertNotIn('not available yet', text)
            self.assertEqual(run(attached, name), (0, text))
            notes.write_text('Notes without the announcement.\n', encoding='utf-8')
            self.assertNotEqual(run(attached, name)[0], 0)
            notes.write_text(pending, encoding='utf-8')
            status, text = run(refused)
            self.assertEqual(status, 0)
            self.assertIn('no Mozilla-signed Firefox add-on', text)
            self.assertNotIn('not available yet', text)


if __name__ == '__main__':
    unittest.main()

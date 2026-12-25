"""tools/processor_submission.py: the checks and the version change of a card processor submission."""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

import processor_submission as tool  # noqa: E402


def line(mode, blob, kind='blob'):
    return f'{mode} {kind} {blob * 40}\t{tool.LIST}'


class Submission(unittest.TestCase):
    def test_a_branch_changes_only_the_list_and_the_list_of_the_base_did_not_move(self):
        only = {'files': [{'filename': tool.LIST, 'status': 'modified'}]}
        old, new = line('100644', 'a'), line('100644', 'b')
        tool.branch(only, old, old, new)
        added = {'filename': 'x.py', 'status': 'added'}
        renamed = {'filename': tool.LIST, 'status': 'renamed', 'previous_filename': 'old.json'}
        for name, case in {
            'another file': ({'files': [*only['files'], added]}, old, old, new),
            'a renamed file': ({'files': [renamed]}, old, old, new),
            'the list changed on the base': (only, old, line('100644', 'c'), new),
            'the same list with another mode': (only, old, line('100755', 'a'), new),
            'a link': (only, old, old, line('120000', 'b')),
            'no list on the base': (only, old, '', new),
        }.items():
            with self.subTest(name), self.assertRaises(tool.Refused):
                tool.branch(*case)

    def test_the_paths_of_the_workflow_and_the_tool_agree(self):
        workflow = (ROOT / '.github' / 'workflows' / 'processor-submission.yml').read_text(encoding='utf-8')
        self.assertIn(f"paths: ['{tool.LIST}']", workflow)
        self.assertTrue((ROOT / tool.LIST).is_file())
        self.assertTrue((ROOT / tool.LIST).with_name('card_processor_submitters').is_file())

    def test_a_bump_changes_only_the_packages_of_the_workspace(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name in ('Cargo.toml', 'Cargo.lock'):
                (root / name).write_bytes((ROOT / name).read_bytes())
            before = (root / 'Cargo.lock').read_text(encoding='utf-8')
            old = tool.re.search(r'^version = "(.*)"$', (root / 'Cargo.toml').read_text(encoding='utf-8'), tool.re.M)[1]
            before += f'\n[[package]]\nname = "akdbx-other"\nversion = "{old}"\nsource = "registry"\n'
            (root / 'Cargo.lock').write_text(before, encoding='utf-8')
            new = tool.bump(root)
            major, minor, patch = old.split('.')
            self.assertEqual(new, f'{major}.{minor}.{int(patch) + 1}')
            self.assertIn(f'version = "{new}"', (root / 'Cargo.toml').read_text(encoding='utf-8'))
            after = (root / 'Cargo.lock').read_text(encoding='utf-8')
            changed = [pair for pair in zip(before.splitlines(), after.splitlines(), strict=True) if pair[0] != pair[1]]
            self.assertEqual(changed, [(f'version = "{old}"', f'version = "{new}"')] * 3)


if __name__ == '__main__':
    unittest.main()

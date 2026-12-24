"""Which release evidence a run may use, and what it says about a wrong one."""
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import authorize
import oci_registry as registry

SOURCE, RUN = 'a' * 40, '1000'


def archive():
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, 'w') as output:
        output.writestr('release.json', '{}')
    return raw.getvalue()


class RetrieveTest(unittest.TestCase):
    def retrieve(self, attempt, *names):
        raw = archive()
        artifacts = [{'name': name, 'id': 7 + index, 'expired': False, 'size_in_bytes': len(raw),
                      'digest': registry.digest(raw)} for index, name in enumerate(names)]
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(authorize.submission, 'transport', return_value=raw) as transport:
            try:
                authorize.retrieve('example/fixture', SOURCE, RUN, attempt, Path(directory) / 'evidence',
                                   lambda _: {'total_count': len(artifacts), 'artifacts': artifacts},
                                   prefix='komizo-publication', members={'release.json'})
            finally:
                self.downloads = [call.args[0][-1] for call in transport.call_args_list]

    def name(self, attempt, *, prefix='komizo-publication', run=RUN):
        return f'{prefix}-{SOURCE}-{run}-{attempt}'

    def test_only_the_artifact_of_this_attempt_is_read(self):
        self.retrieve('2', self.name(1), self.name(2))
        self.assertEqual(self.downloads, ['repos/example/fixture/actions/artifacts/8/zip'])

    def test_a_run_of_only_the_failed_jobs_says_what_to_do(self):
        for attempt, names in [('2', [self.name(1)]), ('3', [self.name(1), self.name(2)])]:
            with self.assertRaises(ValueError) as refused:
                self.retrieve(attempt, *names)
            text = str(refused.exception)
            self.assertIn('Run all jobs of this workflow again. A run of only the failed jobs has no packet of its own', text)
            self.assertIn('In GitHub, choose "Re-run all jobs".', text)
            self.assertIn(f'Attempt {attempt} has no komizo-publication artifact', text)
            self.assertEqual(self.downloads, [])

    def test_another_cause_keeps_its_own_text(self):
        for attempt, names in [('1', []), ('2', []), ('1', [self.name(2)]), ('2', [self.name(1, run='999')]),
                               ('2', [self.name(1, prefix='activation')]), ('2', [self.name(2), self.name(2)])]:
            with self.assertRaisesRegex(ValueError, 'requires one exact immutable source/run/attempt artifact'):
                self.retrieve(attempt, *names)
            self.assertEqual(self.downloads, [])


if __name__ == '__main__':
    unittest.main()

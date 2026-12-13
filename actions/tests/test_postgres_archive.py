"""Exercise the PostgreSQL capture boundary without starting a server."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tarfile
import tempfile
import unittest


HELPER = Path(__file__).resolve().parents[2] / 'scripts/backup/helpers/postgres-recovery.py'
spec = importlib.util.spec_from_file_location('postgres_recovery', HELPER)
recovery = importlib.util.module_from_spec(spec)
spec.loader.exec_module(recovery)


class ArchiveVersions(unittest.TestCase):
    def package(self, root, major, reported):
        staging = root / 'capture'
        staging.mkdir()
        dump = b'PGDMPfixture'
        (staging / 'database.dump').write_bytes(dump)
        (staging / 'capture.json').write_text(json.dumps({
            'database': 'postgres', 'major': reported, 'snapshot_id': '0-1-1',
            'reclamation_fenced': True, 'completed_at': '2026-01-01T00:00:00Z',
            'files': {'database.dump': {'size': len(dump), 'sha256': hashlib.sha256(dump).hexdigest()}},
        }))
        return recovery.package_capture(staging, root / 'output', {
            'project': 'example', 'revision': 'a' * 40, 'roles': ['example'], 'images': {},
            'engine': {'major': major, 'reference': 'docker.io/library/postgres@sha256:' + 'b' * 64,
                       'image_id': 'sha256:' + 'c' * 64},
        })

    def test_archive_preserves_each_supported_major(self):
        for major in (17, 18):
            with self.subTest(major=major), tempfile.TemporaryDirectory() as tmp:
                dest = self.package(Path(tmp), major, major)
                with tarfile.open(dest / 'data.tar.gz') as archive:
                    manifest = json.load(archive.extractfile(recovery.MANIFEST))
                self.assertEqual(manifest['engine']['major'], major)

    def test_unsupported_and_non_integer_majors_are_rejected(self):
        for major in (16, 19, '17', 17.0, True, None):
            with self.subTest(major=major), tempfile.TemporaryDirectory() as tmp:
                with self.assertRaisesRegex(ValueError, 'unsupported PostgreSQL recovery major'):
                    self.package(Path(tmp), major, major)

    def test_report_must_match_the_engine_as_an_integer(self):
        for major, reported in ((17, 18), (18, 17), (17, 17.0), (18, 18.0)):
            with self.subTest(major=major, reported=reported), tempfile.TemporaryDirectory() as tmp:
                with self.assertRaisesRegex(ValueError, 'capture and recovery engine major differ'):
                    self.package(Path(tmp), major, reported)

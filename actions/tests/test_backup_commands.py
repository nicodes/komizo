"""Native backup declaration, runner-only storage authority and receipt timestamps."""
from contextlib import chdir
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('native_backup', Path(__file__).resolve().parents[1] / 'scripts/backup.py')
backup = importlib.util.module_from_spec(spec); spec.loader.exec_module(backup)


class NativeBackupCommands(unittest.TestCase):
    def test_storage_authority_refuses_before_host_or_local_stage_effects(self):
        with patch.object(backup.transport, 'capture') as capture, self.assertRaises(ValueError):
            backup.capture_encrypted('mailroom', Path('.artifacts/backup'), {'BACKUP_S3_SECRET_KEY': 'fixture'})
        capture.assert_not_called()

    def test_typed_capture_receives_no_s3_credentials_and_keeps_absence_receipt(self):
        with tempfile.TemporaryDirectory() as temp, chdir(temp):
            root = Path(temp); output = root / 'outputs'
            def produce(project, stage, environment, **options):
                self.assertEqual(project, 'mailroom'); self.assertNotIn('BACKUP_S3_SECRET_KEY', environment)
                path = stage / 'first-deployment.json'; path.write_text('{"backup":{"status":"absent"}}'); path.chmod(0o600)
                return 'first-deployment.json'
            import sys
            sys.path.insert(0, str(Path(backup.__file__).parent))
            import backup_submission
            with patch.object(backup_submission, 'capture', produce):
                backup.capture_encrypted('mailroom', root / '.artifacts/backup', {'GITHUB_OUTPUT': str(output)})
            self.assertEqual(output.read_text(), 'has-export=false\ncapture-status=absent\n')
            self.assertEqual((root / '.artifacts/backup/first-deployment.json').stat().st_mode & 0o777, 0o600)

    def test_timestamp_uses_the_verified_receipt_time(self):
        self.assertEqual(backup.stamp({'verified_at': '2026-11-08T10:11:12Z'}), '20261108T101112Z')
        with self.assertRaises(ValueError):
            backup.stamp({'verified_at': 'not a timestamp'})


if __name__ == '__main__': unittest.main()

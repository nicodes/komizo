"""Exercise Core replacement with fixed temporary paths and command stubs."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[2] / 'scripts/replace-core.sh'


class ReplaceCore(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='replace-core-test-')
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.commands = self.root / 'commands'
        self.commands.mkdir()
        self.installed = self.root / 'bin/komizo-box'
        self.installed.parent.mkdir()
        self.log = self.root / 'restarts'
        self.env = {'RESTART_LOG': str(self.log)}
        for directory in ('state/operations', 'state/instances', 'apps', 'proc'):
            (self.root / directory).mkdir(parents=True)
        (self.root / 'apps/example.json').write_text('{}\n')
        (self.root / 'state/instances/example.json').write_text('{}\n')
        self.workers = {}
        for pid, (service, leaf) in enumerate([
            ('komizo-dns', 'control/dns'),
            ('komizo-expiry', 'control/watchdogs'),
            ('komizo-controller', 'control/controller'),
            ('komizo-proxy', 'proxy/server'),
        ], start=10):
            group = self.root / 'groups' / leaf
            group.mkdir(parents=True)
            (group / 'cgroup.procs').write_text(f'{pid}\n')
            exe = self.root / f'proc/{pid}/exe'
            exe.parent.mkdir()
            exe.symlink_to(self.installed if service != 'komizo-proxy' else '/usr/local/bin/caddy')
            self.workers[service] = exe
        script = SCRIPT.read_text()
        for original, replacement in {
            'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin':
                f'PATH={self.commands}:{os.defpath}',
            '/usr/local/bin': str(self.installed.parent),
            '/etc/komizo/apps': str(self.root / 'apps'),
            '/var/lib/komizo': str(self.root / 'state'),
            '/sys/fs/cgroup/komizo': str(self.root / 'groups'),
            'proc=/proc': f'proc={self.root / "proc"}',
        }.items():
            self.assertIn(original, script)
            script = script.replace(original, replacement)
        self.script = self.root / SCRIPT.name
        self.script.write_text(script)
        self.program(self.installed, 'test "$1" != version || echo before\n')
        self.candidate = self.root / 'candidate'
        self.program(self.candidate, 'test "$1" != version || echo after\n')
        self.program(self.commands / 'id', 'echo 0\n')
        self.program(self.commands / 'df', 'echo "disk 400000 100000 300000 25% /"\n')
        self.program(self.commands / 'setsid', 'exec "$@"\n')
        self.program(self.commands / 'podman', '''
case "$*" in
  'ps --no-trunc --format '*) echo 'demo-id demo-container 2026-01-01' ;;
  'ps --format '*) echo 'demo-container' ;;
  'inspect --format '*) echo '2999-01-01T00:00:00Z' ;;
  *) exit 1 ;;
esac
''')
        self.program(self.commands / 'rc-service', '''
if [ "$2" = status ]; then
  echo 'status: started'
  exit 0
fi
printf '%s %s\\n' "$1" "$2" >> "$RESTART_LOG"
test "$1" != "${FAIL_SERVICE-}"
''')
        # macOS uses shasum. The test does not validate release provenance.
        self.program(self.commands / 'sha256sum', 'echo "test-checksum $1"\n')

    def program(self, path, body):
        path.write_text('#!/bin/sh\n' + body)
        path.chmod(0o755)

    def invoke(self, *arguments, success=True):
        result = subprocess.run(['/bin/sh', self.script, *arguments], env=self.env,
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0 if success else 1, result.stdout + result.stderr)
        return result.stdout

    def test_check_swap_after_and_rollback(self):
        original = self.installed.read_bytes()
        self.assertIn('result: passed', self.invoke('check', self.candidate))
        rollback = self.root / 'komizo-box-before'
        self.assertEqual(rollback.read_bytes(), original)
        for candidate in (self.candidate, rollback):
            self.log.write_text('')
            self.assertIn('result: passed', self.invoke('swap', candidate))
            self.assertEqual(self.log.read_text().splitlines(), [
                'komizo-dns restart', 'komizo-expiry restart', 'komizo-controller restart',
            ])
            self.assertEqual(self.installed.read_bytes(), candidate.read_bytes())
            self.assertIn('result: passed', self.invoke('after'))

    def test_swap_stops_if_a_restart_fails(self):
        restarts = ['komizo-dns restart', 'komizo-expiry restart', 'komizo-controller restart']
        for count, service, message in [
            (2, 'komizo-expiry', 'did not restart'),
            (3, 'komizo-controller', 'did not start'),
        ]:
            with self.subTest(service=service):
                self.log.write_text('')
                self.env['FAIL_SERVICE'] = service
                self.assertIn(f'result: STOP, {service} {message}',
                              self.invoke('swap', self.candidate, success=False))
                self.assertEqual(self.log.read_text().splitlines(), restarts[:count])

    def test_after_stops_if_a_service_still_runs_a_deleted_program(self):
        self.invoke('check', self.candidate)
        self.invoke('swap', self.candidate)
        for service, exe in self.workers.items():
            with self.subTest(service=service):
                target = exe.readlink()
                exe.unlink()
                exe.symlink_to(str(target) + ' (deleted)')
                self.assertIn(f'result: STOP, {service} runs a deleted program',
                              self.invoke('after', success=False))
                exe.unlink()
                exe.symlink_to(target)


if __name__ == '__main__':
    unittest.main()

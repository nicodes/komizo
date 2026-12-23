"""Exercise the client of the packaged owner archive without a server or developer tooling."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from native_release import cli_binary  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
RELEASE = ROOT / 'tests/fixtures/deployment/release.json'
HOST = 'host.example.test'
# Hosted macOS Intel runners are several times slower than the local baseline.
TIMEOUT = 60 if os.environ.get('CI') else 10
STATUS = {'kind': 'komizo.status', 'version': 1, 'instances': []}

archives = sorted(Path(sys.argv[1]).resolve().glob('komizo_*.tar.gz'))
assert len(archives) == 1, f'expected one owner archive, found {[path.name for path in archives]}'

with tempfile.TemporaryDirectory(prefix='komizo-client-smoke-', dir=Path(tempfile.gettempdir()).resolve()) as scratch:
    root = Path(scratch)
    programs, home, temporary = root / 'bin', root / 'home', root / 'tmp'
    for directory in (programs, home, temporary):
        directory.mkdir(mode=0o700)
    client = programs / 'komizo'
    client.write_bytes(cli_binary(archives[0]))
    client.chmod(0o755)
    calls = root / 'calls'
    refuse = root / 'refuse'
    ssh = programs / 'ssh'
    ssh.write_text(f'#!{sys.executable}\nimport json,sys\nfrom pathlib import Path\n'
                   f"with Path({str(calls)!r}).open('a') as stream:stream.write(json.dumps(sys.argv[1:])+'\\n')\n"
                   f'if Path({str(refuse)!r}).exists():sys.exit(255)\n'
                   f'print({json.dumps(STATUS)!r})\n')
    ssh.chmod(0o700)
    env = {'PATH': f'{programs}:/usr/bin:/bin', 'HOME': str(home), 'TMPDIR': str(temporary)}

    def run(*arguments, succeeds=True):
        calls.unlink(missing_ok=True)
        result = subprocess.run([client, *arguments], env=env, cwd=home, stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=TIMEOUT, check=False)
        assert (result.returncode == 0) == succeeds, (arguments, result.returncode, result.stdout, result.stderr)
        return result

    def transports():
        return [json.loads(line) for line in calls.read_text().splitlines()] if calls.exists() else []

    assert re.fullmatch(r'komizo [A-Za-z0-9.+_-]{1,128}\n', run('version').stdout)
    capabilities = json.loads(run('capabilities').stdout)
    assert capabilities['kind'] == 'komizo.capabilities' and capabilities['version'] == 1
    help_text = run('--help').stdout
    for command in capabilities['commands']:
        assert command in help_text, f'help does not name {command}'

    run('release', 'validate', str(RELEASE))
    broken = root / 'broken.json'
    broken.write_text(json.dumps(json.loads(RELEASE.read_text()) | {'version': 2}))
    assert run('release', 'validate', str(broken), succeeds=False).stderr
    assert not transports(), 'a local command used the owner transport'

    assert json.loads(run('status', '--host', HOST).stdout) == STATUS
    [call] = transports()
    assert call[-2:] == [f'root@{HOST}', 'komizo-box status']
    for option in ('BatchMode=yes', 'StrictHostKeyChecking=yes', 'ForwardAgent=no', 'ClearAllForwardings=yes'):
        assert call[call.index(option) - 1] == '-o', option

    refuse.touch()
    refused = run('status', '--host', HOST, succeeds=False)
    assert refused.stdout == '' and 'owner transport did not confirm admission' in refused.stderr
    assert len(transports()) == 1, 'the client repeated a failed transport'

    unknown = run('ui', '--host', HOST, succeeds=False)
    assert unknown.stdout == '' and 'unsupported native owner command "ui"' in unknown.stderr
    assert not transports(), 'an unknown command reached the owner transport'
    assert not list(home.iterdir()) and not list(temporary.iterdir()), 'the client left files behind'

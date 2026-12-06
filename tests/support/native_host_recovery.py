"""Select exact source providers for the disposable capture and owner restore."""
import hashlib
import importlib.util
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys

HELPERS = ('snapshot.py', 'postgres-recovery.py')
BACKUP = Path('scripts/backup')


def git(root, *arguments):
    return subprocess.check_output(['/usr/bin/git', '--no-replace-objects', '-c', 'core.hooksPath=/dev/null',
        '-c', 'core.fsmonitor=false', '-C', str(root), *arguments],
        env={'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'GIT_OPTIONAL_LOCKS': '0'}, timeout=30)


def selected(root, repository, revision):
    root = Path(root).absolute()
    if (not re.fullmatch('[a-f0-9]{40}', revision)
            or any(path.is_symlink() for path in [root, *root.parents]) or not root.is_dir()):
        raise ValueError('native recovery requires immutable source directories without links')
    origins = {prefix + repository + suffix for prefix in
        ['https://github.com/', 'git@github.com:', 'ssh://git@github.com/'] for suffix in ['', '.git']}
    if (git(root, 'rev-parse', 'HEAD').decode().strip() != revision
            or git(root, 'remote', 'get-url', 'origin').decode().strip() not in origins):
        raise ValueError('native recovery source identity differs from its selected repository and revision')
    git(root, 'diff', '--quiet', 'HEAD', '--')
    return root


def source_file(root, revision, relative):
    if (not isinstance(relative, str) or not 0 < len(relative) <= 256 or '\0' in relative
            or PurePosixPath(relative).is_absolute() or '..' in PurePosixPath(relative).parts
            or str(PurePosixPath(relative)) != relative):
        raise ValueError('native recovery source must stay inside its selected repository')
    path = root / relative
    if any(item.is_symlink() for item in [path, *path.parents]) or not path.is_file() or not 0 < path.stat().st_size <= 4 << 20:
        raise ValueError('native recovery helper must be bounded regular source')
    body = git(root, 'show', revision + ':' + relative)
    if path.read_bytes() != body:
        raise ValueError('native recovery helper differs from its immutable Git source')
    return body


class Sources:
    def __init__(self, root, *, source, repository_id):
        self.root = selected(root, 'nicodes/komizo', source)
        if not isinstance(repository_id, str) or not re.fullmatch('[1-9][0-9]{0,19}', repository_id):
            raise ValueError('native capture requires its actual source repository identity')
        self.revision = source
        self.source = {'repository': 'nicodes/komizo', 'repository_id': repository_id, 'revision': source}
        self.helpers = {name: self.helper(name) for name in HELPERS}
        self.hashes = {name: hashlib.sha256(body).hexdigest() for name, body in self.helpers.items()}

    def helper(self, name):
        return source_file(self.root, self.revision, (BACKUP / 'helpers' / name).as_posix())

    def bundle(self, directory, recipient):
        program = directory / 'capture-pgbox.bundle'
        home = directory / 'bundle-home'; home.mkdir(mode=0o700)
        script = BACKUP / 'backup_bundle.py'
        source_file(self.root, self.revision, script.as_posix())
        subprocess.run([sys.executable, '-I', '-B', str(self.root / script), '--root', str(self.root),
            '--application', 'pgbox', '--capture', 'tests/fixtures/native_host/pg-capture.py',
            '--recipient', str(recipient), '--output', str(program)], check=True, timeout=60,
            env={'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'HOME': str(home), 'GIT_OPTIONAL_LOCKS': '0'})
        return program

    def snapshot(self):
        for name, original in self.helpers.items():
            if self.helper(name) != original:
                raise ValueError('native owner recovery source changed after capture preparation')
        for name in ('container_runtime.py', 'image_user.py'):
            self.helper(name)
        spec = importlib.util.spec_from_file_location('native_owner_snapshot', self.root / BACKUP / 'helpers/snapshot.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def profile(self, name):
        return {'profile': name, 'source': self.source, 'backup_helpers': self.hashes}

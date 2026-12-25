#!/usr/bin/env python3
"""Capture or transfer one encrypted backup in a protected delivery scope."""
import argparse
from datetime import datetime
import json
import os
from pathlib import Path
import re
import sys
import subprocess
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import backup
from release_packet import COMMIT, NAME, document
import submission


BACKUP = Path('.artifacts/backup')


def artifact_copy(environment, files):
    artifact = environment.get('BACKUP_ARTIFACT_ID', '')
    if not re.fullmatch(r'[1-9][0-9]{0,19}', artifact):
        return None
    repository = environment['GITHUB_REPOSITORY']
    run, attempt = environment['GITHUB_RUN_ID'], environment['GITHUB_RUN_ATTEMPT']
    try:
        value = json.loads(subprocess.check_output(
            ['gh', 'api', f'repos/{repository}/actions/artifacts/{artifact}'],
            timeout=20, stderr=subprocess.DEVNULL))
        if (str(value['id']) != artifact or value['name'] != f'backup-{run}-{attempt}'
                or value['expired'] is not False or str(value['workflow_run']['id']) != run
                or value['size_in_bytes'] <= 0):
            return None
        expiry = datetime.fromisoformat(value['expires_at'])
        if expiry.tzinfo is None:
            return None
        return {'location': f'https://github.com/{repository}/actions/runs/{run}/artifacts/{artifact}',
                'expires_at': int(expiry.timestamp()), 'files': files}
    except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError):
        return None


def confirm(application, environment):
    files = json.loads(environment['BACKUP_FILES'])
    object_copy = json.loads(environment.get('BACKUP_OBJECT_COPY') or 'null')
    copies = [artifact_copy(environment, files)]
    if object_copy and sorted(object_copy['files'], key=lambda file: file['name']) == sorted(
            files, key=lambda file: file['name']):
        copies.append(object_copy)
    copy = max((copy for copy in copies if copy and copy['expires_at'] > time.time()),
               key=lambda copy: copy['expires_at'], default=None)
    if copy is None:
        raise ValueError('no verified copy has a known future expiry')
    request = submission.request(
        application, 'production', 'backup-confirm', environment,
        release_digest=environment['BACKUP_RELEASE'], operation=environment['BACKUP_OPERATION'],
        backup_copy=copy, timeout_seconds=120)
    result = submission.submit(environment['KOMIZO_SSH_CONFIG'], request, timeout=120)
    print(f"Confirmed the stored backup. Removed {len(result['removed'])} older local snapshots.")


def require_scope(environment):
    submission.workflow(environment)
    repository = environment['GITHUB_REPOSITORY']
    caller = environment.get('GITHUB_WORKFLOW_REF')
    deploy = f'{repository}/.github/workflows/deploy.yml@refs/heads/main'
    operations = f'{repository}/.github/workflows/ops.yml@refs/heads/main'
    event = environment.get('GITHUB_EVENT_NAME')
    if (environment.get('GITHUB_REF') != 'refs/heads/main'
            or not COMMIT.fullmatch(environment.get('GITHUB_SHA', ''))
            or environment.get('GITHUB_WORKFLOW_SHA') != environment['GITHUB_SHA']
            or (caller, event) not in {(deploy, 'push'), (deploy, 'workflow_dispatch'),
                                      (operations, 'schedule'), (operations, 'workflow_dispatch')}):
        raise ValueError('backup requires its protected deploy or operations scope')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('capture', 'upload', 'confirm'))
    parser.add_argument('application')
    args = parser.parse_args()
    require_scope(os.environ)
    if not NAME.fullmatch(args.application):
        raise ValueError('backup requires a native application identifier')
    if args.action == 'capture':
        backup.capture_encrypted(args.application, BACKUP, os.environ)
    elif args.action == 'confirm':
        confirm(args.application, os.environ)
    else:
        ciphertext = BACKUP / 'export/snapshot.cms'
        receipt = BACKUP / 'export/receipt.json'
        taken_at = backup.stamp(document(receipt, 64 << 10))
        subprocess.run([sys.executable, '-I', '-B', str(Path(__file__).with_name('backup_upload.py')),
                        '--slug', args.application, '--cms', str(ciphertext), '--receipt', str(receipt),
                        '--taken-at', taken_at], check=True, timeout=605)


if __name__ == '__main__':
    try:
        main()
    except (OSError, KeyError, TypeError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        raise SystemExit(f'Packet backup refused: {error}') from None

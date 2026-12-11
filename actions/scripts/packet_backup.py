#!/usr/bin/env python3
"""Capture or transfer one encrypted backup in a protected delivery scope."""
import argparse
import os
from pathlib import Path
import sys
import subprocess

sys.path.insert(0, str(Path(__file__).resolve().parent))
import backup
from release_packet import COMMIT, NAME, document
import submission


BACKUP = Path('.artifacts/backup')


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
    parser.add_argument('action', choices=('capture', 'upload'))
    parser.add_argument('application')
    args = parser.parse_args()
    require_scope(os.environ)
    if not NAME.fullmatch(args.application):
        raise ValueError('backup requires a native application identifier')
    if args.action == 'capture':
        backup.capture_encrypted(args.application, BACKUP, os.environ)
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

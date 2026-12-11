#!/usr/bin/env python3
"""Retain the protected host's encrypted backup or its typed status."""
from datetime import datetime, timezone
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import backup_submission
import backup_transport as transport


def stamp(receipt, now=None):
    value = receipt.get('verified_at')
    if isinstance(value, str) and value.strip():
        try:
            result = datetime.fromisoformat(value.strip().replace('Z', '+00:00'))
        except ValueError as error:
            raise ValueError('invalid receipt verified_at') from error
        if result.tzinfo is None:
            result = result.replace(tzinfo=timezone.utc)
    else:
        result = now or datetime.now(timezone.utc)
    return result.astimezone(timezone.utc).strftime('%Y%m%dT%H%M%SZ')

def capture_encrypted(project, directory, environment):
    transport.refuse_storage_credentials(environment)
    def produce(stage, descriptors):
        return backup_submission.capture(project, stage, environment, pass_fds=descriptors)
    with transport.signals():
        role = transport.capture(Path.cwd(), directory, project, produce)
    if environment.get('GITHUB_OUTPUT'):
        with open(environment['GITHUB_OUTPUT'], 'a') as output:
            output.write('has-export=' + str(role == 'export').lower() + '\n')
            output.write('capture-status=' + {'export': 'ready', 'first-deployment.json': 'absent', 'stopped.json': 'skipped-stopped'}[role] + '\n')

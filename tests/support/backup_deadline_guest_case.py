"""Exercise backup settlement and the next deployment in the disposable guest."""
import json
import re
import sys

import acceptance
import fixture_backup
import fixture_backup_limit
import fixture_postgres
import fixture_runtime
import fixture_tasks


REPORT = acceptance.ROOT / 'report.json'
APP = 'livebox'
RETAINED = b'accepted\n'


def retained_data():
    service = fixture_runtime.installed(APP)['resources']['containers']['db']
    return acceptance.run(['podman', '--remote=false', 'exec', service['name'],
                           '/bin/busybox', 'cat', '/data/count']).stdout


def capture_baseline(report):
    """Use the existing synthetic encrypted capture for this fixture."""
    capture = fixture_backup.CAPTURE
    scope = b"assert app=='secretbox' and instance=='production'"
    if capture.count(scope) != 1:
        raise ValueError('the synthetic capture lost its application scope')
    fixture_backup.CAPTURE = capture.replace(scope, f"assert app=={APP!r} and instance=='production'".encode())
    try:
        return fixture_backup.capture(APP, report, 'synthetic-sqlite-package-v2')
    finally:
        fixture_backup.CAPTURE = capture


def deploy_after_timeout(report):
    previous = fixture_runtime.installed(APP)
    if retained_data() != RETAINED:
        raise ValueError('the first deployment did not seed the retained volume')
    baseline = capture_baseline(report)
    evidence = report['deployment_after_timeout'] = {'baseline_backup_operation': baseline['operation_id']}
    backup_pointer = fixture_backup_limit.STATE / 'backups' / f'{APP}--production.json'
    pointer = backup_pointer.read_bytes()
    saved = json.loads(pointer)
    if (saved['operation_id'] != baseline['operation_id'] or saved['release_digest'] != previous['release_digest']
            or saved['installed_operation_id'] != previous['operation_id']):
        raise ValueError('the successful backup is not for the exact installed release')
    revision = 'b' * 40
    candidate = fixture_runtime.release(
        APP, revision, dynamic=True, job_command='test "$(/bin/busybox cat /data/count)" = accepted')
    receipt, _ = fixture_backup_limit.attempt(APP, 'plain', program_seconds=15, request_seconds=180)
    evidence.update(backup_operation=receipt['operation_id'], backup_phase=receipt['phase'],
                    backup_reconciliation_required=receipt.get('reconciliation_required'))
    fixture_backup_limit.settled(receipt)
    if (backup_pointer.read_bytes() != pointer or fixture_runtime.installed(APP) != previous
            or retained_data() != RETAINED):
        raise ValueError('the settled backup changed the successful backup pointer, installed release or data')
    evidence['backup_pointer_preserved'] = True

    # The next owner operation is a deployment. Do not recover or run a backup first.
    request, deployed = fixture_runtime.deploy(candidate)
    identity = request['release_digest']
    operation = deployed.get('operation_id')
    evidence.update(deployment_operation=operation, deployment_phase=deployed.get('phase'),
                    deployment_reconciliation_required=deployed.get('reconciliation_required'),
                    release_digest=identity, revision=revision)
    installed = fixture_runtime.installed(APP)
    if (request['action'] != 'deploy' or identity == previous['release_digest']
            or deployed.get('ok') is not True or deployed.get('phase') != 'ready'
            or deployed.get('release_digest') != identity or installed['release_digest'] != identity):
        evidence['deployment_diagnostics'] = [
            {key: line.get(key) for key in ('operation_id', 'phase', 'reason')}
            for line in fixture_runtime.LAST_DIAGNOSTICS
        ]
        if isinstance(operation, str) and re.fullmatch('[a-f0-9]{32}', operation):
            path = fixture_backup_limit.STATE / 'journal' / operation / 'failure.json'
            if path.is_file():
                failure = json.loads(path.read_text())
                evidence['deployment_failure'] = {key: str(failure.get(key, ''))[:512]
                                                  for key in ('phase', 'reason', 'context')}
        raise ValueError('the next deployment did not install the new release: ' + json.dumps(deployed))
    if (installed['resources']['volumes'] != previous['resources']['volumes']
            or retained_data() != RETAINED):
        raise ValueError('the next deployment did not preserve the retained volume and data')
    expected = f'{APP} {revision}'.encode()
    fixture_runtime.until(lambda: fixture_runtime.fetch(APP, identity) == expected)
    report['checks']['deployment_after_a_stopped_backup'] = 'passed'


def exercise(report):
    fixture_runtime.setup_registry()
    fixture_runtime.host_policy(APP)
    release = fixture_runtime.release(APP, 'a' * 40, dynamic=True)
    _, receipt = fixture_runtime.deploy(release)
    if receipt.get('phase') != 'ready' or not receipt.get('ok'):
        raise ValueError('livebox deployment failed')
    fixture_postgres.prepare(report)
    fixture_postgres.stop()
    fixture_backup_limit.check(report)
    deploy_after_timeout(report)
    fixture_tasks.stop('native-fixture-registry')
    fixture_backup_limit.before_reboot()


def verify_reboot(report):
    if fixture_tasks.populated('/native-fixture/native-fixture-registry'):
        raise ValueError('the registry must stay offline during reboot')
    fixture_backup_limit.verify_reboot(report)
    if fixture_runtime.installed('pgbox')['desired_running']:
        raise ValueError('reboot changed the stopped PostgreSQL instance intent')
    deployed = report['deployment_after_timeout']
    expected = f"{APP} {deployed['revision']}".encode()
    fixture_runtime.until(lambda: fixture_runtime.fetch(APP, deployed['release_digest']) == expected, seconds=60)
    if retained_data() != RETAINED:
        raise ValueError('the offline reboot lost data from the next deployment')
    report['checks']['deployment_after_a_stopped_backup_survives_reboot'] = 'passed'


if __name__ == '__main__':
    stage = {'exercise': exercise, 'verify-reboot': verify_reboot}[sys.argv[1]]
    report = json.loads(REPORT.read_text())
    try:
        stage(report)
    finally:
        acceptance.write(REPORT, report)

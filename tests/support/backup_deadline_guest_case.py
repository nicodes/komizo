"""Run the standard backup fixtures with only their two required applications."""
import json
import sys

import acceptance
import fixture_backup_limit
import fixture_postgres
import fixture_runtime
import fixture_tasks


REPORT = acceptance.ROOT / 'report.json'


def exercise(report):
    fixture_runtime.setup_registry()
    fixture_runtime.host_policy('livebox')
    release = fixture_runtime.release('livebox', 'a' * 40, dynamic=True, graph=False)
    _, receipt = fixture_runtime.deploy(release)
    if receipt.get('phase') != 'ready' or not receipt.get('ok'):
        raise ValueError('livebox deployment failed')
    fixture_postgres.prepare(report)
    fixture_postgres.stop()
    fixture_backup_limit.check(report)
    fixture_tasks.stop('native-fixture-registry')
    fixture_backup_limit.before_reboot()


def verify_reboot(report):
    if fixture_tasks.populated('/native-fixture/native-fixture-registry'):
        raise ValueError('the registry must stay offline during reboot')
    fixture_backup_limit.verify_reboot(report)
    if fixture_runtime.installed('pgbox')['desired_running']:
        raise ValueError('reboot changed the stopped PostgreSQL instance intent')
    digest = fixture_runtime.installed('livebox')['release_digest']
    fixture_runtime.until(lambda: b'a' * 40 in fixture_runtime.fetch('livebox', digest), seconds=60)


if __name__ == '__main__':
    stage = {'exercise': exercise, 'verify-reboot': verify_reboot}[sys.argv[1]]
    report = json.loads(REPORT.read_text())
    stage(report)
    acceptance.write(REPORT, report)

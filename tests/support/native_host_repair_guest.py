#!/usr/bin/env python3
"""Repair a held instance with a corrected deployment, on a disposable guest.

This uses the applications and the checks of native_host_return_guest.py. Each
case holds an instance, and then runs its steps: corrected deployments that are
refused, fail again, are interrupted or repair the instance. No step but
`recover`, `stop` and `start` uses a command that only an owner has.
"""
import json
import os
import secrets
import sys
import threading
import time

from acceptance import CONTROLLER, ROOT, run, service_pid, write
import fixture_runtime as runtime
import returns
import restarts
from returns import (DATABASE, FAULTS, GOOD, HELD, LAST, PLAIN, STATE, accepted, action, answers, base, containers, database,
    deploy, installed, journal, label, note, observe, podman, plain, report, rows, running, sidecar, submit, unhealthy, update,
    volumes)

DUMP = ROOT / 'repair-restore.dump'
first_database = returns.first_database


def case(app, how, build, *steps, reason='job_failed', faults=(), wrote=None, restore=False, last=False, **fields):
    """`wrote` says if the job of the failed release left its row. After the `last` case nothing can run."""
    value = returns.case('repair', app, how, HELD, build, reason=reason, faults=list(faults), **fields)
    return {**value, 'steps': list(steps), 'wrote': app == DATABASE if wrote is None else wrote, 'restore': restore,
        'last': last}


def step(kind, how='', build=None, *faults, **fields):
    return {'kind': kind, 'how': how, 'build': build, 'faults': list(faults), **fields}


def refused(how, build, seconds=180):
    return step('refused', how, build, seconds=seconds)


def repaired(build=None):
    return step('repaired', '', build)


def interrupted(point, kind, **fields):
    return step(kind, point, None, *([point + ' ' + kind] if point != 'backup' else []), **fields)


fails = lambda name: database(name, after='exit 7')


def enrolled(document):
    """An owner accepts the volume of a first release while it is still empty."""
    if not runtime.enroll_empty(document):
        raise ValueError('the database application is already installed')
    return document


def other_migrations(document):
    document['stateful_contract']['migrations'] = [{'identity': 'other', 'sha256': '2' * 64}]
    return document


def without_job(document):
    document['workload']['jobs'] = {}
    document['workload']['services']['member']['needs'] = {'postgres': 'healthy'}
    return document


def same_job(name, document=None):
    """Another commit. Its job has the image and the settings of the last failed one."""
    document = document or database(name)
    document['workload']['jobs'] = last_document(DATABASE)['workload']['jobs']
    return document


def last_document(app):
    return json.loads((STATE / 'releases' / (installed(app)['release_digest'][7:] + '.json')).read_bytes())


SECOND_TIME = ('test "$(PGPASSWORD="$PGPASSWORD" psql -h postgres -U fixture -d postgres --no-psqlrc -tAc '
    '"SELECT count(*) FROM evidence WHERE value = (SELECT value FROM evidence ORDER BY ctid DESC LIMIT 1)")" -ge 2 || exit 7')


def stops(name, point, how, **fields):
    """Core or the whole guest stops during the repair. The next deployment repairs."""
    return {name + '-' + kind: case(DATABASE, how + ('; the controller stops' if kind == 'stop' else '; the host stops'), fails,
        interrupted(point, kind, **fields), step('restarted', at_once=fields.get('at_once', True)), repaired(), restore=True)
        for kind in ['stop', 'reset']}


CASES = {
    # The first one, because it needs an application that was never installed.
    'pg-first': case(DATABASE, 'the job of the first release exits with 7', lambda n: enrolled(fails(n)), repaired(), restore=True,
        stopped=True),
    'last-first': case(LAST, 'the job of the first release exits with 7; no data',
        lambda n: plain(n, app=LAST, command='exit 7'),
        refused('job_missing', GOOD[LAST]), repaired(lambda n: plain(n, app=LAST, command='true'))),
    'plain-job': case(PLAIN, 'the job exits with 7; no data and no data contract', lambda n: plain(n, command='exit 7'),
        repaired(lambda n: plain(n, command='true'))),
    'pg-job': case(DATABASE, 'the job writes a row and then exits with 7', fails,
        refused('job_unchanged', same_job),
        refused('job_missing', lambda n: without_job(database(n))),
        refused('migrations_missing', lambda n: other_migrations(database(n))),
        repaired(), restore=True),
    'pg-contract': case(DATABASE, 'the job passed with a different data contract, then a service is unhealthy',
        lambda n: unhealthy(database(n, contract='2')), repaired(lambda n: database(n, contract='2')),
        reason='data_may_have_changed', restore=True),
    'pg-service': case(DATABASE, 'the database starts with new settings, then another service is unhealthy',
        lambda n: sidecar(database(n, shared=['-c', 'work_mem=2MB'])), repaired(), reason='data_service_started', wrote=False,
        restore=True),
    'pg-return': case(DATABASE, 'the return to the old release fails after it started the database', lambda n: unhealthy(database(n)),
        repaired(), reason='return_failed', faults=['return-service-started fail'], restore=True),
    'pg-twice': case(DATABASE, 'the job fails, and the job of the first corrected release fails too', fails,
        step('held', 'job_failed', lambda n: database(n, after='exit 8')),
        refused('job_unchanged', same_job), repaired(), restore=True),
    # No repair without a proof.
    'pg-uncertain': case(DATABASE, 'the job exceeds its time, so it has no exit code', lambda n: database(n, after='sleep 60', timeout=12),
        refused('job_uncertain', database), step('owner'), reason='job_uncertain'),
    # What an owner decided stays.
    'plain-owner-stops': case(PLAIN, 'the job passed, then a service is unhealthy; then the owner stops the instance',
        lambda n: unhealthy(plain(n, command='true')), step('stop'), step('blocked'), step('recover'), step('prepared'),
        reason='data_may_have_changed'),
    'pg-owner-recovers': case(DATABASE, 'the owner recovers, updates the job secret and deploys the same job code',
        lambda n: database(n, after=SECOND_TIME), refused('job_unchanged', same_job), step('recover', activates=True),
        step('rotate'), repaired(same_job), wrote=True, restore=True),
    # Core stops during the repair.
    **stops('pg-decided', 'repair-decided', 'the repair is decided, before the backup'),
    **stops('pg-data-started', 'repair-data-started', 'the database runs for the backup'),
    'pg-in-backup-stop': case(DATABASE, 'the backup of the repair runs; the controller stops', fails,
        interrupted('backup', 'stop'), step('restarted', at_once=True), repaired(), restore=True),
    **stops('pg-backup-made', 'repair-backup-made', 'the backup is made'),
    **stops('pg-recorded', 'repair-recorded', 'the held deployment is resolved, before the end of the repair'),
    # Core stops in the deployment, after the repair.
    **stops('pg-staged', 'prepared', 'the repair is finished and the corrected release is staged'),
    **stops('pg-started', 'service-started', 'the repair is finished and the corrected database started', at_once=False),
    # The last one. The backup before a deployment needs the database of the
    # installed release, so today not even an owner has a way out of this.
    'pg-no-database': case(DATABASE, 'the database cannot start with the new settings', lambda n: database(n, shared=['-c', 'port=none']),
        refused('data_service_failed', database, 120), reason='data_service_started', wrote=False, last=True),
}
returns.CASES = CASES


# ----- facts -----

def target(name):
    return report()['cases'][name].get('target') or report()['cases'][name]['result']['operation_id']


def facts(app):
    """What a refused repair must leave as it was. The database does not run, so nobody can read its rows here."""
    record = installed(app)
    return {'volumes': volumes(), 'running': running(app), 'reservation': returns.reservation(app),
        **{key: record[key] for key in ['release_digest', 'operation_id', 'desired_running', 'removed']}}


def refusal(result):
    """The cause that GitHub prints: it is the only line that a deployment gets back."""
    lines = result.get('diagnostics') or [{}]
    return lines[0].get('reason'), (lines[0].get('facts') or {}).get('refusal')


def explained(name, result):
    """The failure of the deployment, of the repair and of the return, for the log."""
    found = {'result': {key: result.get(key) for key in ['kind', 'phase', 'operation_id']}, 'diagnostics': result.get('diagnostics')}
    for operation in [result.get('operation_id', '-'), *[item['operation_id'] for item in restarts.internal(target(name))]]:
        found[operation] = [journal(operation, kind + '.json') for kind in ['failure', 'return', 'return-failure']]
    return json.dumps(found)


def keep(name, change):
    update(lambda current: change(current['cases'][name]))


def quiet(app):
    """Core has nothing more to do for this application."""
    began = None
    deadline = time.monotonic() + 400
    while time.monotonic() < deadline:
        phases = [json.loads(path.read_bytes()) for path in (STATE / 'operations').glob('*.json')]
        busy = [value['phase'] for value in phases if value['application'] == app
            and value['phase'] not in {'ready', 'failed', 'needs_reconciliation', 'prepared_stopped'}]
        if busy or not restarts.controller_answers():
            began = None
        elif began is None:
            began = time.monotonic()
        elif time.monotonic() - began > 5:
            return
        time.sleep(.5)
    raise ValueError('the controller did not finish')


# ----- steps -----

def execute(name):
    if CASES[name]['app'] == DATABASE and name != 'pg-first' and installed(DATABASE) is None:
        first_database()
    returns.execute(name)


def perform(name, number):
    selected = CASES[name]
    current = selected['steps'][int(number)]
    began = time.monotonic()
    result = STEPS[current['kind']](name, selected, current)
    text = {'step': current['kind'], 'how': current['how'], 'seconds': round(time.monotonic() - began, 1), 'result': result}
    keep(name, lambda value: value.setdefault('steps', []).append(text))
    note(name + ': ' + json.dumps(text))


def refuse(name, selected, current):
    app = selected['app']
    before = facts(app)
    result = deploy(current['build'](label(name)), seconds=current['seconds'])
    if result.get('phase') != 'failed' or refusal(result) != ('repair_refused', current['how']):
        raise ValueError('another end than the refusal ' + current['how'] + ': ' + explained(name, result))
    after = facts(app)
    if before != after or after['running'] or after['desired_running']:
        raise ValueError('a refused repair changed the instance: ' + json.dumps([before, after]))
    if (journal(target(name), 'return.json') or {}).get('state') != 'held':
        raise ValueError('the instance is not held any more')
    return refusal(result)[1]


def hold(name, selected, current):
    """The corrected release fails too."""
    app = selected['app']
    result = deploy(current['build'](label(name)))
    record = journal(result.get('operation_id', '-'), 'return.json') or {}
    if result.get('phase') != 'needs_reconciliation' or [record.get('state'), record.get('reason')] != ['held', current['how']]:
        raise ValueError('another end than held: ' + explained(name, result))
    if running(app) or installed(app)['desired_running']:
        raise ValueError('a held instance runs')
    keep(name, lambda value: value.update(target=result['operation_id']))
    return record['reason']


def interrupt(name, selected, current):
    """The controller or the guest stops while the repair or its deployment runs."""
    app = selected['app']
    document = GOOD[app](label(name))
    if current['faults']:
        write(FAULTS, (current['faults'][0] + '\n').encode())
    else:
        threading.Thread(target=kill_during_backup, daemon=True).start()
    os.sync()
    try:
        result = deploy(document)
    except ValueError as error:
        return 'the answer was cut off: ' + str(error)[:80]
    raise ValueError('the controller answered: ' + explained(name, result))


def kill_during_backup():
    """End the controller while a container of the backup program exists."""
    seen = set((STATE / 'journal').glob('*/capture-helpers/*'))
    pid = service_pid(CONTROLLER)
    deadline = time.monotonic() + 170
    while time.monotonic() < deadline:
        if set((STATE / 'journal').glob('*/capture-helpers/*')) - seen:
            os.kill(pid, 9)
            return
        time.sleep(.02)


def restarted(name, selected, current):
    """What the next deployment sees: a stopped instance, so it asks for no backup."""
    app = selected['app']
    if any(item['kind'] == 'reset' for item in selected['steps']):
        returns.registry_up()
    runtime.until(restarts.controller_answers, 240)
    left = FAULTS.read_text().strip() if FAULTS.exists() else ''
    FAULTS.unlink(missing_ok=True)
    if left:
        raise ValueError('a fault was not used: ' + left)
    if not current['at_once']:
        quiet(app)
    seen = submit(runtime.request(app, 'inspect'))['installed']
    if seen['desired_running'] or running(app):
        raise ValueError('the instance runs after a stop of the controller: ' + json.dumps([seen, containers(app)]))
    quiet(app)
    if running(app) or installed(app)['desired_running']:
        raise ValueError('the controller started a held instance')
    return [item['phase'] for item in restarts.internal(target(name))]


def repair(name, selected, current):
    app = selected['app']
    before, value = facts(app), report()['cases'][name]
    text = label(name)
    document = (current['build'] or GOOD[app])(text)
    result = deploy(document, seconds=240)
    if result.get('phase') != 'ready' or not result.get('ok'):
        raise ValueError('the corrected deployment did not repair: ' + explained(name, result))
    answers(app, result['release_digest'])
    record = installed(app)
    if record['release_digest'] != result['release_digest'] or not record['desired_running']:
        raise ValueError('another release is installed')
    if len(running(app)) != len(record['resources']['containers']):
        raise ValueError('not all services run: ' + json.dumps(containers(app)))
    if (returns.reservation(app) or {}).get('startup_operation_id') is not None:
        raise ValueError('memory for the start is still reserved')
    lost = {key: fact for key, fact in before['volumes'].items() if volumes().get(key) != fact}
    if lost:
        raise ValueError('volumes are gone or new: ' + json.dumps(lost))
    held = target(name)
    if not (STATE / 'reconciliations' / (held + '.json')).exists():
        raise ValueError('the held deployment is not resolved')
    facts_after = {'operation': result['operation_id']}
    if app == DATABASE:
        now = rows()
        written = returns.document_label(document)
        old = value['before'].get('rows') or []
        missing = [row for row in old if row not in now]
        if missing or now.count(written) != (2 if written != text else 1):
            raise ValueError('the rows are wrong: ' + json.dumps([missing, written, now]))
        if now.count(value['label']) < (1 if selected['wrote'] else 0):
            raise ValueError('the row of the failed release is gone')
        # The row of this last job is not in the backup from before it.
        now.remove(written)
        pointer = json.loads((STATE / 'backups' / (app + '--production.json')).read_bytes())
        made = json.loads((STATE / 'operations' / (pointer['operation_id'] + '.json')).read_bytes())
        repairs = {item['operation_id'] for item in restarts.internal(held)}
        if pointer['operation_id'] not in repairs and not any(item['kind'] in {'stop', 'reset'} for item in selected['steps']):
            raise ValueError('the last backup is not the one of the repair')
        if made['backup']['status'] != 'ready' or pointer['release_digest'] != before['release_digest']:
            raise ValueError('the backup is not of the held release: ' + json.dumps([pointer, made]))
        facts_after['export'] = {'application': app, 'instance': 'production', 'release_digest': pointer['release_digest'],
            'operation_id': pointer['operation_id'], 'files': made['backup']['files'], 'rows': now}
    keep(name, lambda value: value.update(facts_after))
    return result['phase']


def owner(name, selected, current):
    value = report()['cases'][name]
    return returns.owner(selected['app'], value, prove_refusal=False)


def stop(name, selected, current):
    result = action(selected['app'], 'stop')
    if not result.get('ok'):
        raise ValueError('stop failed: ' + explained(name, result))
    return result['phase']


def blocked(name, selected, current):
    """An owner stopped the held instance. No deployment repairs or starts it."""
    before = facts(selected['app'])
    result = deploy(GOOD[selected['app']](label(name)))
    if result.get('kind') != 'komizo.error' or facts(selected['app']) != before:
        raise ValueError('a deployment was admitted after the stop of the owner: ' + explained(name, result))
    return result.get('error', result['kind'])


def recover(name, selected, current):
    app, held = selected['app'], target(name)
    person = returns.Owner(app)
    repair, _ = person.recover(held)
    if repair.get('deployment_activates') is not current.get('activates', False):
        raise ValueError('the recovery instructions give the wrong deployment behavior')
    if running(app):
        raise ValueError('recover started the held instance')
    return person.steps


def rotate(name, selected, current):
    # The job code stays the same. The updated member login gives the job a
    # new identity, while the data service keeps its original owner login.
    with returns.Watch('rotate', selected['app']):
        return 'member login updated'


def prepared(name, selected, current):
    """The instance that an owner stopped stays stopped until the owner starts it."""
    app = selected['app']
    result = accepted(app, GOOD[app](label(name)), 'prepared_stopped')
    if running(app) or installed(app)['desired_running']:
        raise ValueError('a deployment started an instance that its owner stopped')
    started = action(app, 'start', result['release_digest'], timeout_seconds=240)
    if not started.get('ok'):
        raise ValueError('the prepared release does not start: ' + explained(name, started))
    answers(app, result['release_digest'])
    return result['phase']


STEPS = {'refused': refuse, 'held': hold, 'stop': None, 'reset': interrupt, 'restarted': restarted, 'repaired': repair,
    'owner': owner, 'blocked': blocked, 'recover': recover, 'rotate': rotate, 'prepared': prepared}


def stopping(name, selected, current):
    """`stop` is a command of the owner, or the end of the controller at a point."""
    return interrupt(name, selected, current) if current['how'] else stop(name, selected, current)


STEPS['stop'] = stopping


# ----- the new backup -----

def restore(name):
    """Restore the decrypted dump into an empty database and compare its rows."""
    value = report()['cases'][name]
    wanted = value['export']
    release = json.loads((STATE / 'releases' / (wanted['release_digest'][7:] + '.json')).read_bytes())
    image, user = release['artifacts']['postgres']['config_digest'], release['workload']['services']['postgres']['user']
    os.chmod(DUMP, 0o400)
    os.chown(DUMP, *map(int, user.split(':')))
    container = 'repair-restore-' + secrets.token_hex(8)
    script = ('initdb -D /recovery/data -U fixture --auth=trust >/dev/null; '
        'pg_ctl -D /recovery/data -l /tmp/server.log -o "-h \'\' -k /tmp -c shared_buffers=8MB -c max_connections=8" -w start >/dev/null; '
        'pg_restore -h /tmp -U fixture -d postgres --no-owner --no-privileges --exit-on-error /restore.dump; '
        'psql -h /tmp -U fixture -d postgres --no-psqlrc -tA --set=ON_ERROR_STOP=1 -c "SELECT value FROM evidence ORDER BY value"')
    try:
        found = run(['timeout', '--kill-after=5s', '90s', 'podman', '--remote=false', 'run', '--name', container, '--pull=never',
            '--network=none', '--read-only', '--read-only-tmpfs=false', '--cap-drop=all', '--security-opt=no-new-privileges',
            '--image-volume=ignore', '--user', user, '--memory=128m', '--memory-swap=128m', '--pids-limit=64', '--http-proxy=false',
            '--tmpfs', '/tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777', '--tmpfs', '/recovery:rw,nosuid,nodev,noexec,size=96m,mode=1777',
            '--mount', 'type=bind,source=' + str(DUMP) + ',destination=/restore.dump,ro', '--entrypoint=/bin/sh', image, '-ec', script],
            timeout=100).stdout.decode().split()
    finally:
        podman('rm', '--force', container, ok=False)
        DUMP.unlink(missing_ok=True)
    if found != sorted(wanted['rows']) and sorted(found) != sorted(wanted['rows']):
        raise ValueError('the backup of the repair has other rows: ' + json.dumps([found, wanted['rows']]))
    if CASES[name]['wrote'] and value['label'] not in found:
        raise ValueError('the backup of the repair has no row of the failed release')
    keep(name, lambda value: value.update(restored=len(found)))
    note(name + ': the new backup restored ' + str(len(found)) + ' rows')


def after(name):
    """The next normal deployment."""
    app = CASES[name]['app']
    value = report()['cases'][name]
    if CASES[name]['last']:
        return keep(name, lambda value: value.update(next='refused'))
    base(app)
    if app == DATABASE:
        now = rows()
        lost = [row for row in value['before'].get('rows') or [] if row not in now]
        if lost:
            raise ValueError('rows are gone after the next deployment: ' + json.dumps(lost))
    changed = {key: fact for key, fact in value['before']['volumes'].items() if volumes().get(key) != fact}
    if changed:
        raise ValueError('volumes are gone or new after the next deployment: ' + json.dumps(changed))
    keep(name, lambda value: value.update(next=[item['step'] + ' ' + item['how'] for item in value.get('steps', [])]))
    note('after ' + name)


def cases(kind):
    print(json.dumps({name: {key: value[key] for key in ['row', 'app', 'end', 'stopped', 'instance', 'restore']}
        | {'steps': [item['kind'] for item in value['steps']]} for name, value in CASES.items()}))


def export(name):
    print(json.dumps(report()['cases'][name]['export']))


def bootstrap():
    returns.first_database = lambda: None
    returns.bootstrap()


if __name__ == '__main__':
    stage, arguments = sys.argv[1], sys.argv[2:]
    {'bootstrap': bootstrap, 'base': base, 'execute': execute, 'step': perform, 'export': export, 'restore': restore, 'after': after,
     'reset': returns.reset, 'cases': cases, 'evidence': returns.evidence}[stage](*arguments)

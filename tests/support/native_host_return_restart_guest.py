#!/usr/bin/env python3
"""Stop the controller or the whole guest during a deployment or its return.

This uses the applications and the checks of native_host_return_guest.py. A
fault point ends the controller (`stop`) or resets the guest without a sync
(`reset`). After the next start of the controller the end must be the same as
if nothing had stopped, except for the record of the interrupted deployment:
that one stays `needs_reconciliation`, and an internal operation resolves it.
"""
import json
import os
import sys
import time

from acceptance import run, write
import fixture_runtime as runtime
import returns
from returns import (DATABASE, FAULTS, FRESH, HELD, PLAIN, PREVIEW, READY, RETURNED, STATE, STATIC, UNCHANGED,
    accepted, action, answers, containers, database, deploy, installed, journal, label, networked, not_ready, note, observe,
    plain, preview, registry_up, report, running, static, unhealthy, update, verify)


def case(row, app, how, end, build, faults, *, again=(), **fields):
    value = returns.case(row, app, how, end, build, faults=faults, **fields)
    return {**value, 'kill': None if again else faults[0].split()[1], 'again': list(again)}


def both(name, *arguments, **fields):
    """The same case with a stop of the controller and with a reset of the guest."""
    row, app, how, end, build, point = arguments
    return {name + '-' + kind: case(row, app, how + ('; the controller stops' if kind == 'stop' else '; the host stops'),
        end, build, [point + ' ' + kind], **fields) for kind in ['stop', 'reset']}


def one(name, row, app, how, end, build, *faults, **fields):
    return {name + '-' + faults[0].split()[1]: case(row, app, how, end, build, list(faults), **fields)}


CASES = {
    # Before the first effect on the old release.
    **both('pg-staged', '16', DATABASE, 'the new release is staged', UNCHANGED, database, 'prepared'),
    # During the deployment.
    **one('static-between', '16', STATIC, 'the old release stopped; the controller stops', RETURNED, static, 'previous-stopped stop'),
    **one('static-between', '16', STATIC, 'the old release stopped; the host stops', RETURNED, static, 'previous-stopped reset'),
    **both('pg-half-stop', '16', DATABASE, 'one of three old services stopped', RETURNED, database, 'service-removed'),
    **both('pg-between', '16', DATABASE, 'the old release stopped', RETURNED, database, 'previous-stopped'),
    **both('plain-network', '16', PLAIN, 'a new network exists', RETURNED, lambda n: networked(plain(n)), 'objects-created'),
    **both('pg-unit', '16', DATABASE, 'the first of three units is installed', RETURNED, database, 'unit-installed'),
    **both('pg-service', '16', DATABASE, 'the database of the new release runs, before the job', RETURNED,
        lambda n: database(n, contract='2'), 'service-started'),
    **both('pg-job-created', '16', DATABASE, 'the job is created and never started', RETURNED,
        lambda n: database(n, contract='2'), 'job-created'),
    **both('pg-job-started', '16', DATABASE, 'the job has started', HELD, lambda n: database(n, after='sleep 5'), 'job-started',
        reason='job_uncertain'),
    **both('pg-job-passed', '16', DATABASE, 'the job passed; equal data contracts', RETURNED, database, 'job-completed'),
    **both('pg-job-passed-contract', '16', DATABASE, 'the job passed; different data contracts', HELD,
        lambda n: database(n, contract='2'), 'job-completed', reason='data_may_have_changed'),
    **both('preview-between', '16', PLAIN, 'the old release of a preview stopped', RETURNED, preview, 'previous-stopped',
        instance=PREVIEW),
    **both('fresh-service', '16', FRESH, 'the service of a first release runs', 'nothing', lambda n: plain(n, app=FRESH), 'service-started'),
    # The new release can be healthy.
    **both('plain-before-proxy', '17', PLAIN, 'all services run, before the proxy refresh', READY, plain, 'proxy-refresh'),
    **both('pg-before-proxy', '17', DATABASE, 'all services run, before the proxy refresh', READY, database, 'proxy-refresh'),
    # The first change of the proxy takes the old route away. The second one brings the new route.
    # The maintenance must not make that change earlier, when the end can still be another one.
    **one('pg-proxy-file', '17', DATABASE, 'the proxy has not loaded the file with the new route; the controller stops', READY,
        database, 'proxy-installed stop 1', *['proxy-background fail'] * 60),
    **both('pg-ready', '17', DATABASE, 'all checks passed, before the last record', READY, database, 'ready-record'),
    **one('static-ready', '17', STATIC, 'all checks passed; the controller stops', READY, static, 'ready-record stop'),
    **both('pg-never-ready', '17', DATABASE, 'the public check never passes; equal data contracts', RETURNED,
        lambda n: not_ready(database(n)), 'proxy-refresh'),
    **one('pg-checking', '17', DATABASE, 'the controller stops again during the check of the new release', READY, database,
        'proxy-refresh stop', 'resume-checking stop'),
    # During the return.
    **both('pg-return-stopping', '16', DATABASE, 'the return begins', RETURNED, lambda n: unhealthy(database(n)), 'return-stopping'),
    **both('pg-return-stopped', '16', DATABASE, 'the return stopped the new release', RETURNED, lambda n: unhealthy(database(n)),
        'return-stopped'),
    **both('pg-return-decided', '16', DATABASE, 'the return is decided', RETURNED, lambda n: unhealthy(database(n)), 'return-decided'),
    **both('pg-return-removed', '16', DATABASE, 'the return removed the new release', RETURNED, lambda n: unhealthy(database(n)),
        'return-removed'),
    **both('pg-return-recorded', '16', DATABASE, 'the return wrote the old record', RETURNED, lambda n: unhealthy(database(n)),
        'return-recorded'),
    **both('pg-return-service', '16', DATABASE, 'the return started the old database', RETURNED, lambda n: unhealthy(database(n)),
        'return-service-started'),
    **one('pg-return-twice', '16', DATABASE, 'the controller stops in the deployment, in the return and before its last record',
        RETURNED, lambda n: unhealthy(database(n)), 'return-removed stop', 'return-service-started stop', 'resume-finished stop'),
    **one('pg-held-stopping', '16', DATABASE, 'the job failed; the controller stops when the new release is being stopped', HELD,
        lambda n: database(n, after='exit 7'), 'return-stopping stop', reason='job_failed'),
    # An instance that its owner stopped.
    **both('plain-stopped', '16', PLAIN, 'the owner stopped the instance; the new release is prepared', 'stopped', plain,
        'release-prepared', stopped=True),
    **both('pg-start-between', '16', DATABASE, 'the start of a prepared release stopped the old one', 'prepared', database,
        'previous-stopped', stopped=True),
    # The return failed while the controller ran.
    'pg-second-try': case('19', DATABASE, 'the return fails one time, then the controller starts again', HELD,
        lambda n: unhealthy(database(n)), ['return-service-started fail'], reason='return_failed',
        again=[{'end': RETURNED, 'internal': 1}]),
    'plain-second-try': case('19', PLAIN, 'the return fails one time before its first change, then the controller starts again', HELD,
        lambda n: unhealthy(plain(n)), ['return-decided fail'], reason='return_failed',
        again=[{'end': RETURNED, 'internal': 1}]),
    'pg-no-third-try': case('19', DATABASE, 'the return fails two times, then the controller starts two times', HELD,
        lambda n: unhealthy(database(n)), ['return-recorded fail'], reason='return_failed',
        again=[{'end': HELD, 'internal': 1, 'faults': ['return-service-started fail']}, {'end': HELD, 'internal': 1}]),
    'plain-owner-stops': case('19', PLAIN, 'the return fails, the owner stops the instance, then the controller starts again', HELD,
        lambda n: unhealthy(plain(n)), ['return-recorded fail'], reason='return_failed',
        again=[{'end': HELD, 'internal': 0, 'owner': 'stop'}]),
    'pg-held-restart': case('19', DATABASE, 'the job failed, then the controller starts again', HELD,
        lambda n: database(n, after='exit 7'), [], reason='job_failed', again=[{'end': HELD, 'internal': 0}]),
}
returns.CASES = CASES


def controller_answers():
    return runtime.submit(runtime.request(STATIC, 'inspect')).get('kind') == 'komizo.instance'


def internal(target):
    """The internal operations for one interrupted deployment, oldest first."""
    found = []
    for path in (STATE / 'journal').glob('*/admission.json'):
        try:
            value = json.loads(path.read_bytes())
        except ValueError:
            continue
        if value.get('internal') and value.get('target_operation') == target:
            record = STATE / 'operations' / (value['operation_id'] + '.json')
            if record.exists():
                found.append((record.stat().st_ctime, json.loads(record.read_bytes())))
    return [value for _, value in sorted(found, key=lambda item: item[0])]


def settled(target, expected):
    """Wait until the controller has nothing more to finish for this deployment."""
    began, quiet = time.monotonic(), None
    while time.monotonic() - began < 600:
        try:
            alive = controller_answers()
        except (OSError, ValueError):
            alive = False
        operations = internal(target)
        phases = [value['phase'] for value in operations]
        if alive and phases and phases[-1] == 'ready':
            return operations
        waiting = not alive or any(phase not in {'ready', 'failed'} for phase in phases) or len(phases) < expected
        if waiting:
            quiet = None
        elif quiet is None:
            quiet = time.monotonic()
        elif time.monotonic() - quiet > 10:
            return operations
        time.sleep(.5)
    raise ValueError('the controller did not finish: ' + json.dumps(internal(target)))


def operation_of(app, instance, digest):
    for path in (STATE / 'operations').glob('*.json'):
        value = json.loads(path.read_bytes())
        if value['application'] == app and value['instance'] == instance and value['release_digest'] == digest:
            admission = journal(value['operation_id'], 'admission.json') or {}
            if admission.get('action') in {'deploy', 'start'} and value['phase'] not in {'prepared_stopped', 'ready'}:
                return value
    raise ValueError('the interrupted operation has no record')


def execute(name):
    """Start the deployment. The end of the controller cuts its answer off."""
    selected = CASES[name]
    if not selected['kill']:
        return returns.execute(name)
    app, instance = selected['app'], selected['instance']
    text = label(name)
    document = selected['build'](text)
    digest = returns.registry.digest(returns.registry.canonical(document))
    before = observe(app, instance)
    prepared = selected['stopped'] and app == DATABASE
    if prepared:
        accepted(app, document, 'prepared_stopped')
        before = observe(app, instance)
    fields = {'ttl_seconds': 3600} if instance != 'production' else {}
    value = {'row': selected['row'], 'application': app, 'instance': instance, 'how': selected['how'], 'expected': selected['end'],
        'label': text, 'digest': digest, 'before': before, 'result': {}, 'seconds': 0}
    update(lambda current: current['cases'].__setitem__(name, value))
    os.sync()
    write(FAULTS, ('\n'.join(selected['faults']) + '\n').encode())
    began = time.monotonic()
    try:
        if prepared:
            result = returns.submit(runtime.request(app, 'start', digest))
        else:
            result = deploy(document, instance=instance, **fields)
        raise ValueError('the controller answered: ' + json.dumps(result))
    except ValueError as error:
        if 'the controller answered' in str(error):
            raise
        note(name + ': the answer was cut off after ' + format(time.monotonic() - began, '.1f') + ' s')


def faults_left():
    """The faults that did not happen. Those of the maintenance are only a delay."""
    lines = FAULTS.read_text().splitlines() if FAULTS.exists() else []
    return '\n'.join(line for line in lines if line and not line.startswith('proxy-background'))


def compare(name, selected, value, target, operations, wanted):
    """The checks of a failure without a stop, and what is different here."""
    app, instance, end = selected['app'], selected['instance'], selected['end']
    if end in {RETURNED, UNCHANGED, READY}:
        # Maintenance starts the services of an unchanged release after a reset.
        try:
            answers(app, value['digest'] if end == READY else value['before']['installed']['release_digest'], instance, seconds=90)
        except ValueError as error:
            facts = {'internal': [item['phase'] for item in operations], 'return': journal(target, 'return.json'),
                'return_failure': journal(target, 'return-failure.json'),
                'failures': [journal(item['operation_id'], 'failure.json') for item in operations],
                'containers': {item['name']: item['state'] for item in containers(app, instance).values()}}
            raise ValueError(str(error) + ' ' + json.dumps(facts)) from None
        runtime.until(lambda: app == STATIC or len(running(app, instance)) == len(installed(app, instance)['resources']['containers']), 60)
    operation = json.loads((STATE / 'operations' / (target + '.json')).read_bytes())
    phase = {HELD: 'needs_reconciliation', READY: 'ready'}.get(end, 'failed')
    value.update(after=observe(app, instance), fault_left=faults_left(),
        result={**operation, 'phase': phase, 'ok': phase == 'ready'}, internal=[item['phase'] for item in operations])
    value['return'] = journal(target, 'return.json')
    value['return_failure'] = journal(target, 'return-failure.json')
    if end == UNCHANGED or end == 'stopped':
        value['return'] = value['return'] or {'state': 'nothing changed'}
    FAULTS.unlink(missing_ok=True)
    problems = verify(selected, value)
    last = value['internal'][-1] if value['internal'] else None
    if operation['phase'] != 'needs_reconciliation':
        problems.append('the interrupted deployment is ' + operation['phase'])
    if wanted is not None and len(operations) != wanted:
        problems.append('internal operations: ' + json.dumps(value['internal']))
    if last != ('failed' if end == HELD else 'ready') and wanted != 0:
        problems.append('the last internal operation is ' + str(last))
    resolved = (STATE / 'reconciliations' / (target + '.json')).exists()
    if resolved != (end != HELD):
        problems.append('the interrupted deployment is ' + ('' if resolved else 'not ') + 'resolved')
    value['failure'] = [journal(item['operation_id'], 'failure.json') for item in operations]
    value['result'] = {**operation, 'phase': operation['phase'] + ', then ' + (', '.join(value['internal']) or 'nothing')}
    value['problems'] = problems
    update(lambda current: current['cases'].__setitem__(name, value))
    note(name + ': ' + value['result']['phase'] + ' ' + json.dumps((value['return'] or {}).get('state'))
        + (' PROBLEMS ' + json.dumps(problems) if problems else ''))
    if problems:
        raise ValueError(name + ': ' + json.dumps(problems) + ' internal ' + json.dumps(value['failure'])
            + ' return ' + json.dumps(value['return']) + ' ' + json.dumps(value['return_failure']))


def resumed(name):
    selected = CASES[name]
    if selected['kill'] == 'reset':
        registry_up()
    began = time.monotonic()
    runtime.until(controller_answers, 240)
    value = report()['cases'][name]
    target = operation_of(selected['app'], selected['instance'], value['digest'])['operation_id']
    operations = settled(target, 1)
    value['seconds'] = round(time.monotonic() - began, 1)
    compare(name, selected, value, target, operations, None)


def again(name):
    """The return failed while the controller ran. Start the controller again."""
    selected = CASES[name]
    target = report()['cases'][name]['result']['operation_id']
    for step in selected['again']:
        value = report()['cases'][name]
        if step.get('owner'):
            result = action(selected['app'], step['owner'])
            if not result.get('ok'):
                raise ValueError('owner command failed: ' + json.dumps(result))
        if step.get('faults'):
            write(FAULTS, ('\n'.join(step['faults']) + '\n').encode())
        run(['rc-service', 'komizo-controller', 'restart'], timeout=120)
        operations = settled(target, step['internal'])
        ended = {**selected, 'end': step['end']}
        if not step['internal'] and step.get('owner'):
            time.sleep(5)
        compare(name, ended, value, target, operations, step['internal'])


def after(name):
    """The next deployment. The facts of the last step decide what an owner must do."""
    selected = CASES[name]
    if selected['again']:
        selected = CASES[name] = {**selected, 'end': selected['again'][-1]['end']}
    returns.after(name)


def cases(kind):
    words = {'stop': {'stop', None}, 'reset': {'reset'}}[kind]
    print(json.dumps({name: {key: value[key] for key in ['row', 'app', 'end', 'stopped', 'instance', 'kill']}
        | {'again': bool(value['again'])} for name, value in CASES.items() if value['kill'] in words}))


if __name__ == '__main__':
    stage, arguments = sys.argv[1], sys.argv[2:]
    {'bootstrap': returns.bootstrap, 'base': returns.base, 'execute': execute, 'after': after, 'resumed': resumed, 'again': again,
     'reset': returns.reset, 'cases': cases, 'evidence': returns.evidence}[stage](*arguments)

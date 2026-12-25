#!/usr/bin/env python3
"""Fail deployments on a disposable guest and record what is there afterwards.

The driver outside the guest (native_host_return.py) runs one stage at a time
and asks for the public pages meanwhile. Each case starts from a running (or
deliberately stopped) application, causes one failure, and compares the volumes,
the database rows, the containers and the reserved capacity with those from
before. The controller on this guest is a test build that can fail at a named
point; see src/deployment/fault.rs. A released controller cannot.

All names are synthetic fixtures. Nothing here reads owner data.
"""
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

from acceptance import ROOT, BINARY, MiB, run, write, capacity
import fixture_registry as registry
import fixture_runtime as runtime
import fixture_tasks
import fixture_postgres

REPORT = ROOT / 'return-report.json'
STATE = Path('/var/lib/komizo')
FAULTS = Path('/run/komizo-fault')
STATIC, PLAIN, DATABASE, FRESH, LAST = 'staticbox', 'plainbox', 'pgbox', 'freshbox', 'lastbox'
PREVIEW = 'pr-61'
CADDY = Path('/usr/local/bin/caddy')
FILLER = Path('/var/lib/komizo-return-filler')
# The owner of the host types each printed command here, on the guest itself.
OWNER = Path('/root/owner')
# Each answer to a deployment, byte for byte, for the delivery actions of older pins.
ANSWERS = ROOT / 'answers.jsonl'
HOST = '127.0.0.1'


def report():
    return json.loads(REPORT.read_bytes()) if REPORT.exists() else {'kind': 'komizo.return-trial', 'version': 1,
        'serial': 0, 'cases': {}, 'stages': {}}


def update(change):
    value = report()
    change(value)
    write(REPORT, value)


def note(message):
    print(time.strftime('%H:%M:%S ') + message, file=sys.stderr, flush=True)


def label(name):
    """A release revision that no earlier deployment used."""
    value = report()
    value['serial'] += 1
    write(REPORT, value)
    return name + '-' + str(value['serial'])


def source(text):
    base = fixture_postgres.source()
    return {'repository': base['repository'], 'repository_id': base['repository_id'],
        'revision': hashlib.sha1(('komizo-return-trial ' + text).encode()).hexdigest()}


# ----- applications -----

def policy(app, *, cpu, memory, pids, **fields):
    value = runtime.host_policy(app)
    value.update(limits=runtime.limits(memory, cpu, pids), operation_timeout_seconds=240, **fields)
    write('/etc/komizo/apps/' + app + '.json', value)


def previews(**fields):
    return {'environment': 'preview', 'hostname_suffix': 'preview.localhost', 'max_instances': 2,
        'max_ttl_seconds': 7200, 'limits': runtime.limits(64, 200, 64),
        'readiness': [{'url': 'https://{instance}.preview.localhost/', 'status': 200}], **fields}


def member_login():
    return 'MEMBER_PASSWORD=' + secrets.token_hex(24) + '\n'


def policies():
    policy(STATIC, cpu=50, memory=32, pids=16)
    policy(PLAIN, cpu=250, memory=96, pids=96, previews=previews())
    for app in [FRESH, LAST]:
        policy(app, cpu=250, memory=96, pids=96)
    program = ROOT / 'capture-pgbox.bundle'
    owner, member = Path('/etc/komizo/pgbox-owner.env'), Path('/etc/komizo/pgbox-member.env')
    write(owner, ('PGUSER=fixture\nPGPASSWORD=' + secrets.token_hex(24) + '\n').encode())
    write(member, member_login().encode())
    alias = {'environment_file': True, 'mount': False, 'generation': 'a' * 32}
    policy(DATABASE, cpu=600, memory=256, pids=200, max_image_bytes=768 * MiB,
        backup={'program': str(program), 'sha256': registry.digest(program.read_bytes()), 'timeout_seconds': 60,
            'max_export_bytes': 1 << 20, 'services': ['postgres']},
        secrets={'postgres-owner': {'path': str(owner), 'services': ['postgres'], 'jobs': ['initialize'], **alias},
            'member-login': {'path': str(member), 'services': ['member'], 'jobs': ['initialize'], **alias}})


def job(command, **fields):
    return {'artifact': 'api', 'user': '10001:10001', 'limits': runtime.limits(16, 50, 16), 'networks': ['app'],
        'timeout_seconds': 45, 'command': ['sh', '-c', command], **fields}


def static(name, app=STATIC):
    return runtime.release(app, source(name)['revision'], source=source(name))


def unhealthy(document, service='api'):
    document['workload']['services'][service]['health'] = {'command': ['/bin/busybox', 'false'],
        'interval_seconds': 2, 'timeout_seconds': 2, 'retries': 2}
    return document


def never_healthy(document):
    """Stay in the start of the service until the deadline."""
    document['workload']['services']['api']['health'] = {'command': ['/bin/busybox', 'false'],
        'interval_seconds': 10, 'timeout_seconds': 2, 'retries': 30, 'start_period_seconds': 120}
    return document


def crashing(document):
    document['workload']['services']['api']['command'] = ['sh', '-c', 'exit 3']
    return document


def not_ready(document):
    document['workload']['readiness'][0]['contains'] = 'a text that no page has'
    return document


def plain(name, *, app=PLAIN, command=None, **fields):
    """One service without data, and one job if there is a command for it."""
    identity = source(name)
    document = runtime.release(app, identity['revision'], dynamic=True, graph=False, source=identity)
    if command is not None:
        document['workload']['jobs'] = {'prepare': job(command, **fields)}
        document['workload']['services']['api']['needs'] = {'prepare': 'completed'}
    return document


def preview(name, change=lambda document: document):
    document = change(plain(name))
    hostname = PREVIEW + '.preview.localhost'
    for route in document['workload']['routes']:
        route['host'] = hostname
    for check in document['workload']['readiness']:
        check['url'] = 'https://' + hostname + '/'
    return document


MEMBER = ("DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='member') THEN CREATE ROLE member LOGIN; "
    "END IF; END $$; ALTER ROLE member PASSWORD :'member';")


def database(name, *, contract='1', migrate='', after='', shared=(), timeout=45):
    """A PostgreSQL volume, one job that writes a row, and two services that read.

    `member` signs in to the database with a login that the job sets.
    """
    saved = ROOT / 'postgres-artifact.json'
    if not saved.exists():
        write(saved, list(fixture_postgres.postgres_artifact()))
    artifact, user = json.loads(saved.read_bytes())
    identity = source(name)
    document = runtime.release(DATABASE, identity['revision'], dynamic=True, graph=False, source=identity)
    document['artifacts']['postgres'] = artifact
    document['stateful_contract'] = {'version': 1, 'source_revision': identity['revision'],
        'schema': {'minimum': 1, 'maximum': 1, 'write': 1}, 'data_revision': 'data-' + contract,
        'credential_revision': 'login-1', 'migrations': [{'identity': 'evidence', 'sha256': '1' * 64}],
        'recovery_action': 'forward_only'}
    workload = document['workload']
    workload['volumes'] = {'postgres-data': {}}
    command = ('if [ ! -e "$PGDATA/PG_VERSION" ]; then printf %s "$PGPASSWORD" > /tmp/owner-password; '
        'initdb -D "$PGDATA" -U "$PGUSER" --pwfile=/tmp/owner-password --auth-local=trust --auth-host=scram-sha-256; '
        'rm /tmp/owner-password; printf "host all all 0.0.0.0/0 scram-sha-256\\n" >> "$PGDATA/pg_hba.conf"; fi; '
        'exec postgres -D "$PGDATA" -h 0.0.0.0 "$@"')
    base = {'artifact': 'postgres', 'user': user, 'networks': ['app']}
    workload['services']['postgres'] = {**base, 'limits': runtime.limits(128, 200, 64),
        'environment_files': ['postgres-owner'], 'environment': {'PGDATA': '/data/pg'},
        'volumes': [{'name': 'postgres-data', 'target': '/data'}],
        'tmpfs': {'/tmp': {'size_bytes': 16 * MiB, 'mode': 0o1777}},
        'command': ['sh', '-ec', command, 'postgres', '-c', 'unix_socket_directories=/tmp,@/komizo-capture',
            '-c', 'shared_buffers=8MB', '-c', 'max_connections=12', '-c', 'max_locks_per_transaction=16', *shared],
        'health': {'command': ['pg_isready', '-h', '127.0.0.1', '-U', 'fixture', '-d', 'postgres'], 'interval_seconds': 2,
            'timeout_seconds': 2, 'retries': 30, 'start_period_seconds': 30}}
    workload['services']['member'] = {**base, 'limits': runtime.limits(32, 100, 32),
        'environment_files': ['member-login'], 'needs': {'initialize': 'completed'}, 'stop_timeout_seconds': 2,
        'command': ['sh', '-c', 'trap "exit 0" TERM; while :; do sleep 1 & wait $!; done'],
        'health': {'command': ['sh', '-c', 'PGPASSWORD="$MEMBER_PASSWORD" psql -h postgres -U member -d postgres '
            '--no-psqlrc -tAc "SELECT 1"'], 'interval_seconds': 3, 'timeout_seconds': 3, 'retries': 4}}
    sql = ("CREATE TABLE IF NOT EXISTS evidence(value text NOT NULL); INSERT INTO evidence VALUES ('" + name + "'); "
        + MEMBER + migrate)
    workload['jobs'] = {'initialize': {**base, 'limits': runtime.limits(32, 100, 32), 'timeout_seconds': timeout,
        'environment_files': ['postgres-owner', 'member-login'], 'needs': {'postgres': 'healthy'},
        'command': ['sh', '-ec', 'printf %s "$1" | psql -h postgres -U fixture -d postgres --no-psqlrc '
            '--set=ON_ERROR_STOP=1 --set=member="$MEMBER_PASSWORD"; ' + after, 'initialize', sql]}}
    workload['services']['api'].update(needs={'member': 'healthy'}, limits=runtime.limits(32, 100, 32))
    return document


def sidecar(document):
    """A service that starts after the database and before any job, and fails."""
    document['workload']['services']['cache'] = {'artifact': 'api', 'user': '10001:10001',
        'limits': runtime.limits(16, 50, 16), 'networks': ['app'], 'needs': {'postgres': 'healthy'}, 'stop_timeout_seconds': 2,
        'command': ['sleep', '3600'], 'health': {'command': ['/bin/busybox', 'false'], 'interval_seconds': 2,
            'timeout_seconds': 2, 'retries': 2}}
    document['workload']['jobs']['initialize']['needs']['cache'] = 'healthy'
    return document


GOOD = {STATIC: static, PLAIN: plain, DATABASE: database, FRESH: lambda name: plain(name, app=FRESH),
    LAST: lambda name: plain(name, app=LAST)}


# ----- requests and observations -----

def submit(body):
    """The answer can come five minutes after the deadline of the request."""
    result = run([BINARY, 'submit'], input=registry.canonical(body), ok=False, timeout=body['timeout_seconds'] + 400)
    try:
        value = json.loads(result.stdout)
    except ValueError:
        raise ValueError('submit returned no JSON: ' + result.stderr.decode(errors='replace')[-2048:]) from None
    if body['action'] == 'deploy':
        with ANSWERS.open('a') as output:
            output.write(json.dumps({'request': {key: body[key] for key in ['action', 'application', 'instance', 'release_digest', 'nonce']},
                'stdout': result.stdout.decode(), 'stderr': result.stderr.decode(errors='replace')}) + '\n')
    value['diagnostics'] = [json.loads(line) for line in result.stderr.splitlines()
        if line.startswith(b'{"kind":"komizo.diagnostic"')]
    return value


def deploy(document, *, instance='production', seconds=180, **fields):
    identity = registry.digest(registry.canonical(document))
    return submit(runtime.request(document['application'], 'deploy', identity, instance=instance, release=document,
        timeout_seconds=seconds, **fields))


def record_path(app, instance='production'):
    return STATE / 'instances' / (app + '--' + instance + '.json')


def installed(app, instance='production'):
    return json.loads(record_path(app, instance).read_bytes()) if record_path(app, instance).exists() else None


def action(app, name, digest=None, *, instance='production', **fields):
    return submit(runtime.request(app, name, digest or installed(app, instance)['release_digest'],
        instance=instance, **fields))


def podman(*arguments, **options):
    return run(['podman', '--remote=false', *arguments], **options)


def volumes():
    """Every volume of the host, by the facts that change if one is made again."""
    names = podman('volume', 'ls', '--format', '{{.Name}}').stdout.decode().split()
    if not names:
        return {}
    value = {}
    for volume in json.loads(podman('volume', 'inspect', *names).stdout):
        directory = Path(volume['Mountpoint']).stat()
        value[volume['Name']] = {'created': volume['CreatedAt'], 'labels': volume.get('Labels'),
            'inode': directory.st_ino, 'device': directory.st_dev}
    return value


def containers(app, instance='production'):
    """Every container of one instance, with those of jobs and of failed releases."""
    listing = podman('ps', '--all', '--no-trunc', '--filter', 'label=io.komizo.application=' + app,
        '--filter', 'label=io.komizo.instance=' + instance, '--format',
        '{{.ID}} {{.State}} {{.Names}}').stdout.decode().splitlines()
    return {line.split()[0]: {'state': line.split()[1], 'name': line.split()[2]} for line in listing}


def running(app, instance='production'):
    return sorted(key for key, value in containers(app, instance).items() if value['state'] == 'running')


def reservation(app, instance='production'):
    return json.loads((STATE / 'allocations.json').read_bytes()).get(app + '--' + instance)


def rows():
    return fixture_postgres.query('SELECT value FROM evidence ORDER BY value').decode().split('\n')


def answers(app, digest, instance='production', seconds=20):
    """The public page is the one of this release."""
    host = app + '.localhost' if instance == 'production' else instance + '.preview.localhost'
    last = None
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen('https://' + host + '/', timeout=5) as response:
                last = response.headers.get('X-Komizo-Release')
                if last == digest:
                    return True
        except OSError as error:
            last = str(error)
        time.sleep(.5)
    raise ValueError(host + ' does not serve ' + digest + ': ' + str(last))


def observe(app, instance='production'):
    value = {'installed': installed(app, instance), 'volumes': volumes(), 'containers': containers(app, instance),
        'reservation': reservation(app, instance), 'networks': podman('network', 'ls', '--format', '{{.Name}}').stdout.decode().split()}
    prepared = STATE / 'prepared' / (app + '--' + instance + '.json')
    value['prepared'] = json.loads(prepared.read_bytes()) if prepared.exists() else None
    if app == DATABASE:
        try:
            value['rows'] = rows()
        except (ValueError, KeyError):
            value['rows'] = None
    return value


def journal(operation, name):
    path = STATE / 'journal' / operation / name
    return json.loads(path.read_bytes()) if path.exists() else None


def backup():
    result = action(DATABASE, 'backup')
    if not result.get('ok') or result.get('backup', {}).get('status') != 'ready':
        raise ValueError('backup failed: ' + json.dumps(result))


def accepted(app, document, phase='ready', **fields):
    result = deploy(document, **fields)
    if not result.get('ok') or result.get('phase') != phase:
        raise ValueError('a correct deployment of ' + app + ' failed: ' + json.dumps(result) + ' '
            + json.dumps(journal(result.get('operation_id', '-'), 'failure.json')))
    return result


def base(app, stopped=''):
    """The next correct deployment, without an owner. It is also the start of the next case."""
    document = GOOD[app](label('good'))
    current = installed(app)
    if app == DATABASE and current and current['desired_running']:
        backup()
    result = accepted(app, document)
    answers(app, result['release_digest'])
    if app == DATABASE:
        if document_label(document) not in rows():
            raise ValueError('the job of a correct release did not write its row')
        backup()
    if stopped:
        if not action(app, 'stop').get('ok'):
            raise ValueError('stop failed')
    note('base of ' + app)


def document_label(document):
    return document['workload']['jobs']['initialize']['command'][4].split("VALUES ('", 1)[1].split("'", 1)[0]


# ----- failures that a fault point cannot cause -----

def phase_of(app, since):
    for path in (STATE / 'operations').glob('*.json'):
        try:
            if path.stat().st_mtime >= since:
                value = json.loads(path.read_bytes())
                if value['application'] == app:
                    return value['phase']
        except (OSError, ValueError):
            pass
    return None


def when(app, phases, effect):
    """Run an effect when the operation of this application reaches a phase."""
    since = time.time()
    stop = threading.Event()
    def watch():
        while not stop.is_set():
            if phase_of(app, since) in phases:
                effect()
                return
            stop.wait(.05)
    worker = threading.Thread(target=watch, daemon=True)
    worker.start()
    return stop


def hide_caddy(app):
    """After the start of the new service, so that only the refresh and the return miss it."""
    before = set(containers(app))
    def effect():
        for _ in range(600):
            if set(running(app)) - before:
                CADDY.rename(CADDY.with_suffix('.away'))
                return
            time.sleep(.05)
    return effect


def show_caddy():
    if CADDY.with_suffix('.away').exists():
        CADDY.with_suffix('.away').rename(CADDY)


def fill_disk():
    with FILLER.open('wb') as output:
        free = os.statvfs(STATE)
        try:
            os.posix_fallocate(output.fileno(), 0, free.f_bfree * free.f_frsize - 4 * MiB)
        except OSError:
            pass
        output.seek(0, os.SEEK_END)
        try:
            while True:
                output.write(b'0' * 4096)
                output.flush()
        except OSError:
            pass


# ----- cases -----

def case(row, app, how, end, build, *, faults=(), reason=None, seconds=180, act=None, watch=None, clean=None,
         stopped=False, instance='production', then=None, kept=None, gone=False):
    return locals()


RETURNED, UNCHANGED, HELD, READY = 'returned', 'unchanged', 'held', 'ready'
ROW = lambda name: "; INSERT INTO evidence VALUES ('" + name + "');"
CASES = {
    # Nothing has changed yet.
    'policy-refuses': case('1', PLAIN, 'the release has a route that the policy does not allow', 'refused',
        lambda n: rerouted(plain(n))),
    'registry-down': case('2', PLAIN, 'the registry does not answer', UNCHANGED, plain, watch='registry'),
    'preview-program-fails': case('2b', PLAIN, 'the preparation program of a preview exits with 1', UNCHANGED, preview,
        instance=PREVIEW, watch='prepare'),
    'preview-secrets-fail': case('2b', PLAIN, 'a step after a correct preparation program fails', UNCHANGED, preview,
        instance=PREVIEW, watch='prepare-ok', faults=['prepared fail']),
    'no-backup': case('3', DATABASE, 'the last backup is of an older release', UNCHANGED, database, watch='old-backup'),
    'no-capacity': case('3', PLAIN, 'the host has no memory left for the start', UNCHANGED, plain, watch='small-host'),
    # The old release stops.
    'static-stop': case('5', STATIC, 'failure after the stop of the old release', RETURNED, static, faults=['previous-stopped fail']),
    'plain-stop': case('5', PLAIN, 'failure after the stop of the old release', RETURNED, plain, faults=['previous-stopped fail']),
    'pg-half-stop': case('4', DATABASE, 'failure after one of three old services stopped', RETURNED, database,
        faults=['service-removed fail'], kept=2),
    'pg-stop': case('5', DATABASE, 'failure after the stop of the old release', RETURNED, database, faults=['previous-stopped fail']),
    # The new release has a record.
    'plain-new-network': case('6', PLAIN, 'failure after a new network exists', RETURNED, lambda n: networked(plain(n)),
        faults=['objects-created fail']),
    'pg-units': case('6', DATABASE, 'failure after the first of three units', RETURNED, database, faults=['unit-installed fail']),
    'pg-before-job': case('7', DATABASE, 'a new service without a volume is unhealthy before the job', RETURNED,
        lambda n: sidecar(database(n))),
    'pg-before-job-contract': case('7', DATABASE, 'the same, and the data contract is different', HELD,
        lambda n: sidecar(database(n, contract='2')), reason='data_may_have_changed'),
    'pg-data-service': case('7', DATABASE, 'the database starts with new settings, then another service is unhealthy', HELD,
        lambda n: sidecar(database(n, shared=['-c', 'work_mem=2MB'])), reason='data_service_started'),
    'plain-crash': case('7', PLAIN, 'the new service ends at once', RETURNED, lambda n: crashing(plain(n))),
    # Jobs.
    'plain-job-created': case('8', PLAIN, 'failure between the creation and the start of the job', RETURNED,
        lambda n: plain(n, command='true'), faults=['job-created fail']),
    'pg-job-created': case('8', DATABASE, 'failure between the creation and the start of the job', RETURNED,
        lambda n: database(n, contract='2'), faults=['job-created fail']),
    'pg-job-timeout': case('9', DATABASE, 'the job writes a row and then exceeds its time', HELD,
        lambda n: database(n, after='sleep 60', timeout=12), reason='job_uncertain'),
    'pg-job-fails': case('10', DATABASE, 'the job writes a row and then exits with 7', HELD,
        lambda n: database(n, after='exit 7'), reason='job_failed'),
    'pg-after-job': case('11', DATABASE, 'the job passed, then the public service is unhealthy; equal data contracts', RETURNED,
        lambda n: unhealthy(database(n))),
    'pg-after-job-contract': case('11', DATABASE, 'the same with a different data contract', HELD,
        lambda n: unhealthy(database(n, contract='2')), reason='data_may_have_changed'),
    'plain-after-job': case('11', PLAIN, 'the job passed, then the service is unhealthy; no data contract', HELD,
        lambda n: unhealthy(plain(n, command='true')), reason='data_may_have_changed'),
    'plain-unhealthy': case('11', PLAIN, 'the new service is unhealthy; no job', RETURNED, lambda n: unhealthy(plain(n))),
    # The public side.
    'plain-proxy-once': case('12', PLAIN, 'the refresh of the proxy fails one time', RETURNED, plain, faults=['proxy-refresh fail']),
    'pg-proxy-once': case('12', DATABASE, 'the refresh of the proxy fails one time', RETURNED, database, faults=['proxy-refresh fail']),
    'pg-same-again': case('12', DATABASE, 'the job passed, then one failure; then the same release again', RETURNED, database,
        faults=['proxy-refresh fail'], then='same'),
    'pg-fails-twice': case('11', DATABASE, 'the job passed, then a service is unhealthy; then a second release fails too', RETURNED,
        lambda n: unhealthy(database(n)), then='fails'),
    'plain-proxy-broken': case('12', PLAIN, 'the proxy program is gone, also for the return', HELD, plain,
        reason='return_failed', watch='caddy'),
    'static-not-ready': case('13', STATIC, 'the public check never passes', RETURNED, lambda n: not_ready(static(n))),
    'plain-not-ready': case('13', PLAIN, 'the public check never passes', RETURNED, lambda n: not_ready(plain(n))),
    'pg-not-ready': case('13', DATABASE, 'the public check never passes', RETURNED, lambda n: not_ready(database(n))),
    'plain-capacity-settle': case('14', PLAIN, 'the last write of the capacity fails', READY, plain, faults=['capacity-settle fail']),
    'pg-capacity-settle': case('14', DATABASE, 'the last write of the capacity fails', READY, database, faults=['capacity-settle fail']),
    'plain-ready-record': case('14', PLAIN, 'the first two writes of the end fail', READY, plain,
        faults=['ready-record fail', 'ready-record fail']),
    'plain-deadline': case('15', PLAIN, 'the service is not healthy before the deadline', RETURNED,
        lambda n: never_healthy(plain(n)), seconds=60),
    'pg-deadline': case('15', DATABASE, 'the job passed, the service is not healthy before the deadline', RETURNED,
        lambda n: never_healthy(database(n)), seconds=90),
    'pg-deadline-job': case('15', DATABASE, 'the job runs at the deadline', HELD,
        lambda n: database(n, after='sleep 200', timeout=300), seconds=60, reason='job_uncertain'),
    # The return fails.
    'plain-return-decided': case('19', PLAIN, 'the return fails before its first change', HELD, lambda n: unhealthy(plain(n)),
        faults=['return-decided fail'], reason='return_failed'),
    'plain-return-removed': case('19', PLAIN, 'the return fails after it removed the new release', HELD,
        lambda n: unhealthy(plain(n)), faults=['return-removed fail'], reason='return_failed'),
    'pg-return-recorded': case('19', DATABASE, 'the return fails after it wrote the old record', HELD,
        lambda n: unhealthy(database(n)), faults=['return-recorded fail'], reason='return_failed'),
    'pg-return-started': case('19', DATABASE, 'the return fails after it started the database', HELD,
        lambda n: unhealthy(database(n)), faults=['return-service-started fail'], reason='return_failed'),
    'pg-rotated-login': case('11', DATABASE, 'the job changes the login of a service, then the public service is unhealthy', HELD,
        lambda n: unhealthy(database(n)), reason='return_failed', watch='rotate'),
    # Other starting points.
    'fresh-unhealthy': case('20', FRESH, 'the first release is unhealthy; no job, no data', 'nothing', lambda n: unhealthy(plain(n, app=FRESH))),
    'plain-stopped': case('21', PLAIN, 'the owner stopped the instance; the record of the new release fails', 'stopped', plain,
        faults=['release-prepared-recorded fail'], stopped=True),
    'pg-start-stop': case('22', DATABASE, 'the start of a prepared release fails after the stop of the old one', 'prepared', database,
        faults=['previous-stopped fail'], stopped=True),
    'pg-start-unhealthy': case('22', DATABASE, 'the job of a prepared release passed, then a service is unhealthy; equal contracts',
        'prepared', lambda n: unhealthy(database(n)), stopped=True),
    'pg-start-contract': case('22', DATABASE, 'the same with a different data contract', HELD,
        lambda n: unhealthy(database(n, contract='2')), reason='data_may_have_changed', stopped=True),
    'preview-unhealthy': case('11', PLAIN, 'a new release of a preview is unhealthy', RETURNED,
        lambda n: preview(n, unhealthy), instance=PREVIEW),
    'plain-job-fails': case('10', PLAIN, 'the job exits with 7', HELD, lambda n: plain(n, command='exit 7'),
        reason='job_failed'),
    'plain-job-timeout': case('9', PLAIN, 'the job exceeds its time; no data contract', HELD,
        lambda n: plain(n, command='while :; do :; done', timeout_seconds=12), reason='job_uncertain'),  # The image has no sleep.
    'pg-job-gone': case('9', DATABASE, 'the job exceeds its time, then its container is lost', HELD,
        lambda n: database(n, after='sleep 60', timeout=12), reason='job_uncertain', gone=True),
    'pg-good-contract': case('12', DATABASE, 'the job passed, then one failure; the release is good, with a different data contract', HELD,
        lambda n: database(n, contract='2'), faults=['proxy-refresh fail'], reason='data_may_have_changed'),
    'last-job-fails': case('20', LAST, 'the job of the first release exits with 7', HELD,
        lambda n: plain(n, app=LAST, command='exit 7'), reason='job_failed'),
    'pg-disk-full': case('18', DATABASE, 'the disk is full while the job runs', 'interrupted',
        lambda n: database(n, after='sleep 12'), watch='disk'),
    # The owner changes the policy between two deployments. FRESH can still be deployed at this point.
    'changed-policy': case('23', DATABASE, 'another backup time, a new secret and other limits; each time a service is killed',
        'maintained', None, act=lambda: maintained()),
    'changed-policy-refuses': case('23', FRESH, 'the policy no longer allows the host name; the service is killed',
        'refused, then maintained', None, act=lambda: refuses()),
    'changed-policy-secret-grant': case('23', DATABASE, 'the owner removes the secret grant; the member service is killed',
        'refused, then maintained', None, act=lambda: secret_grant_refused()),
    'changed-policy-return': case('23', FRESH, 'the policy gets other limits, a deployment returns, the service is killed',
        'returned, then maintained', None, act=lambda: returned_then_maintained()),
    'owner-restart-applies-limits': case('25', DATABASE, 'the owner restarts with new limits',
        'ready with the new limits', None, act=lambda: owner_restart_with_limits(False)),
    'owner-restart-restores-limits': case('25', DATABASE, 'the new allocation fails after stopping the services',
        'failed with the old services and limits restored', None, act=lambda: owner_restart_with_limits(True)),
    # The backup changed nothing, so only its owner's requests wait.
    'unfinished-backup': case('24', DATABASE, 'a backup waits for its owner; services are killed, and one is paused',
        'maintained, then recovered', None, act=lambda: unfinished_backup()),
}


def rerouted(document):
    document['workload']['routes'][0]['host'] = 'other.localhost'
    document['workload']['readiness'][0]['url'] = 'https://other.localhost/'
    return document


def networked(document):
    document['workload']['networks']['extra'] = {}
    document['workload']['services']['api']['networks'].append('extra')
    return document


class Watch:
    """The cause of a failure outside the controller, and its repair."""
    def __init__(self, kind, app):
        self.kind, self.app = kind, app
        self.saved = {}
        self.stop = None

    def policy(self, change):
        path = Path('/etc/komizo/apps/' + self.app + '.json')
        self.saved.setdefault(path, path.read_bytes())
        value = json.loads(path.read_bytes())
        change(value)
        write(path, value)

    def prepare(self, code):
        program = b'#!/usr/bin/python3\nimport sys\nsys.exit(' + str(code).encode() + b')\n'
        path = ROOT / ('prepare-' + str(code) + '.py')
        write(path, program, 0o700)
        self.policy(lambda value: value['previews'].update(prepare={'program': str(path), 'sha256': registry.digest(program),
            'timeout_seconds': 30, 'max_export_bytes': 1 << 20, 'services': []}))

    def __enter__(self):
        if self.kind == 'registry':
            registry_down()
        elif self.kind == 'prepare':
            self.prepare(1)
        elif self.kind == 'prepare-ok':
            self.prepare(0)
        elif self.kind == 'old-backup':
            path = STATE / 'backups' / (self.app + '--production.json')
            self.saved[path] = path.read_bytes()
            value = json.loads(path.read_bytes())
            value['installed_operation_id'] = '0' * 32
            write(path, value)
        elif self.kind == 'small-host':
            path = Path('/etc/komizo/capacity.json')
            self.saved[path] = path.read_bytes()
            value = json.loads(path.read_bytes())
            value['production']['memory_bytes'] = value['production']['memory_swap_bytes'] = 64 * MiB
            write(path, value)
        elif self.kind == 'caddy':
            self.stop = when(self.app, {'jobs'}, hide_caddy(self.app))
        elif self.kind == 'disk':
            self.stop = when_job(self.app, fill_disk)
        elif self.kind == 'rotate':
            path = Path('/etc/komizo/apps/' + self.app + '.json')
            generation = json.loads(path.read_bytes())['secrets']['member-login']['generation']
            result = action(self.app, 'secret-set', secret_updates=[{'reference': 'member-login',
                'expected_generation': generation, 'format': 'environment-file', 'value': member_login()}])
            if not result.get('ok'):
                raise ValueError('rotation failed: ' + json.dumps(result))
        return self

    def __exit__(self, *_):
        if self.stop is not None:
            self.stop.set()
        show_caddy()
        FILLER.unlink(missing_ok=True)
        for path, body in self.saved.items():
            write(path, body)
        if self.kind == 'registry':
            registry_up()


def when_job(app, effect):
    stop = threading.Event()
    seen = {path for path in (STATE / 'jobs').rglob('*.json')}
    def watch():
        while not stop.is_set():
            for path in set((STATE / 'jobs').rglob('*.json')) - seen:
                try:
                    if json.loads(path.read_bytes())['phase'] == 'running':
                        time.sleep(2)
                        effect()
                        return
                except (OSError, ValueError):
                    pass
            stop.wait(.1)
    threading.Thread(target=watch, daemon=True).start()
    return stop


def registry_up():
    value = report()
    value['registry'] = 'native-fixture-registry-' + str(value.setdefault('registries', 0) + 1)
    value['registries'] += 1
    write(REPORT, value)
    fixture_tasks.start(value['registry'], ['/usr/bin/python3', str(ROOT / 'fixture_registry.py'), '--root',
        str(ROOT / 'registry'), '--cert', str(ROOT / 'registry.crt'), '--key', str(ROOT / 'registry.key')], seconds=20000)
    def ready():
        try:
            urllib.request.urlopen('https://registry.fixture.test:5443/v2/', timeout=2)
        except urllib.error.HTTPError as error:
            return error.code == 404
    runtime.until(ready)


def registry_down():
    fixture_tasks.stop(report()['registry'])


# ----- the policy changes between two deployments -----

def policy_path(app):
    return Path('/etc/komizo/apps/' + app + '.json')


def change_policy(app, change):
    value = json.loads(policy_path(app).read_bytes())
    change(value)
    write(policy_path(app), value)


def stated(app):
    """What `status` says about one application."""
    value = json.loads(run([BINARY, 'status'], timeout=60).stdout)
    return next(item for item in value['instances'] if item['application'] == app and item['instance'] == 'production')


def expect_policy(app, *, changed, reason=None):
    seen = stated(app)['maintenance']
    refusals = [item['reason'] for item in seen['blocked'] if item['code'] == 'policy_refuses']
    if (seen['policy_changed'] is not changed or seen['active'] is not (reason is None) or len(seen['blocked']) != len(refusals)
            or bool(refusals) is (reason is None) or (reason or '') not in ''.join(refusals)):
        raise ValueError('status says about the maintenance: ' + json.dumps(seen))
    return ''.join(refusals)


def service(app, name='api'):
    record = installed(app)['resources']['containers'][name]
    return json.loads(podman('container', 'inspect', record['id']).stdout)[0]


def instance_group(app):
    group = Path('/proc', str(service(app)['State']['Pid']), 'cgroup').read_text().strip().split('::')[1]
    parts = group.strip('/').split('/')
    if parts[:2] != ['komizo', 'production']:
        raise ValueError('the service is outside its instance group: ' + group)
    return Path('/sys/fs/cgroup', *parts[:3])


def memory_limit(app):
    """The limit that the kernel has for the whole instance."""
    return int((instance_group(app) / 'memory.max').read_text())


def kill_service(app, name='api'):
    value = service(app, name)
    os.kill(value['State']['Pid'], 9)
    return value


def comes_back(app, killed_service, seconds=60, *, name='api'):
    """The same container runs again, with the limits that it had, and serves the same release."""
    began, record = time.monotonic(), installed(app)
    while time.monotonic() - began < seconds:
        now = service(app, name)
        if now['State']['Running'] and now['State']['Pid'] not in {0, killed_service['State']['Pid']}:
            if now['Id'] != killed_service['Id'] or now['State']['StartedAt'] == killed_service['State']['StartedAt']:
                raise ValueError('another container runs')
            answers(app, record['release_digest'], seconds=60)
            return round(time.monotonic() - began, 1)
        time.sleep(.5)
    raise ValueError('the service did not come back: ' + json.dumps(stated(app)['services'][name]))


class KeptPolicy:
    """The policy of an application as it was, also after a failure."""
    def __init__(self, app):
        self.app, self.body = app, policy_path(app).read_bytes()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        write(policy_path(self.app), self.body)


def maintained():
    app, facts = DATABASE, {}
    record, limit = installed(app), memory_limit(app)
    def secret(value):
        grant = value['secrets']['member-login']
        result = action(app, 'secret-set', secret_updates=[{'reference': 'member-login', 'expected_generation': grant['generation'],
            'format': 'environment-file', 'value': Path(grant['path']).read_text()}])
        if not result.get('ok'):
            raise ValueError('secret-set failed: ' + json.dumps(result))
        value.clear()
        value.update(json.loads(policy_path(app).read_bytes()))
    raised = runtime.limits(288, 600, 200)
    with KeptPolicy(app):
        expect_policy(app, changed=False)
        for name, change in {'backup time': lambda value: value['backup'].update(timeout_seconds=90), 'secret': secret,
                'limits': lambda value: value.update(limits=raised)}.items():
            change_policy(app, change)
            expect_policy(app, changed=True)
            facts['seconds after a change of the ' + name] = comes_back(app, kill_service(app))
            if installed(app) != record:
                raise ValueError('maintenance changed the installed record')
            if memory_limit(app) != limit:
                raise ValueError('maintenance applied other limits')
        seen = stated(app)
        if seen['secret_generations']['member-login'] == seen['available_secret_generations']['member-login']:
            raise ValueError('the new secret arrived without a deployment')
        # The next deployment brings the new policy.
        base(app)
        expect_policy(app, changed=False)
        if memory_limit(app) != raised['memory_bytes']:
            raise ValueError('the deployment did not apply the new limits')
        facts['after the next deployment'] = 'the new limits are in the kernel'
    return facts


def stays_down(app, name, reason):
    expect_policy(app, changed=True, reason=reason)
    dead = kill_service(app, name)
    time.sleep(20)
    seen = stated(app)['services'][name]
    maintenance = seen['maintenance']
    if service(app, name)['State']['Running']:
        raise ValueError('a service came back that the policy refuses')
    if maintenance['outcome'] != 'error' or maintenance['stage'] != 'policy' or reason not in maintenance['error']:
        raise ValueError('maintenance does not name the policy: ' + json.dumps(seen))
    return dead, maintenance['error']


def refuses():
    app = FRESH
    if installed(app) is None:
        base(app)
    facts = {}
    with KeptPolicy(app) as kept:
        change_policy(app, lambda value: value.update(hostnames=['other.localhost'],
            readiness=[{'url': 'https://other.localhost/', 'status': 200}]))
        dead, facts['maintenance'] = stays_down(app, 'api', 'route is outside admitted hostnames')
        # A policy that cannot be read hides no other application.
        write(policy_path(app), b'{')
        facts['unusable policy'] = expect_policy(app, changed=None, reason='the policy file cannot be used')
        expect_policy(DATABASE, changed=False)
        if service(app)['State']['Running']:
            raise ValueError('a service came back without a policy')
        write(policy_path(app), kept.body)
        expect_policy(app, changed=False)
        facts['seconds after the repair of the policy'] = comes_back(app, dead)
    return facts


def secret_grant_refused():
    app = DATABASE
    with KeptPolicy(app):
        change_policy(app, lambda value: value['secrets'].pop('member-login'))
        dead, refusal = stays_down(app, 'member', 'unknown secret reference')
    expect_policy(app, changed=False)
    return {'maintenance': refusal, 'seconds after restoring the grant': comes_back(app, dead, name='member')}


def returned_then_maintained():
    app = FRESH
    if installed(app) is None:
        base(app)
    record = installed(app)
    limit = memory_limit(app)
    with KeptPolicy(app):
        raised = runtime.limits(112, 250, 96)
        change_policy(app, lambda value: value.update(limits=raised))
        result = deploy(unhealthy(plain(label('changed-policy-return'), app=app)))
        operation = result.get('operation_id', '-')
        returned = journal(operation, 'return.json') or {}
        failure = journal(operation, 'failure.json') or {}
        if (result.get('phase') != 'failed' or returned.get('state') != 'returned'
                or failure.get('facts', {}).get('category') != 'unhealthy'
                or installed(app)['operation_id'] != record['operation_id']):
            raise ValueError('the unhealthy deployment did not return: ' + json.dumps([result, returned, failure]))
        expect_policy(app, changed=True)
        if memory_limit(app) != limit:
            raise ValueError('Return did not restore the previous instance limits')
        seconds = comes_back(app, kill_service(app))
        if memory_limit(app) != limit:
            raise ValueError('maintenance applied other limits')
        return {'operation': operation, 'seconds after the return': seconds,
                'memory limit after the return': limit}


def owner_restart_with_limits(fail):
    app = DATABASE
    before = installed(app)
    before_rows = rows()
    before_reservation = reservation(app)
    old_limits = before_reservation['limits']
    new_limits = runtime.limits(288, 650, 208)
    services = before['resources']['containers']
    before_services = {name: service(app, name) for name in services}
    allocation_file = STATE / 'service-configs' / ('cgroup-' + instance_group(app).name + '.json')
    before_allocation = allocation_file.read_bytes()
    new_controls = {'cpu_weight': 200, 'memory_high_bytes': 250 * MiB}
    with KeptPolicy(app):
        change_policy(app, lambda value: value.update(limits=new_limits, controls=new_controls))
        if fail:
            write(FAULTS, b'restart-allocation fail\n')
        try:
            result = action(app, 'restart')
        finally:
            pending = FAULTS.read_text().strip() if FAULTS.exists() else ''
            FAULTS.unlink(missing_ok=True)
        if pending or result.get('phase') != ('failed' if fail else 'ready') or result.get('ok') is not (not fail):
            raise ValueError('owner restart did not settle: ' + json.dumps(result))
        if fail:
            failure = journal(result['operation_id'], 'failure.json')
            if 'restart-allocation' not in failure['context'] or allocation_file.read_bytes() != before_allocation:
                raise ValueError('the forced allocation failure did not restore the protected record')
        after = installed(app)
        expected_operation = before['operation_id'] if fail else result['operation_id']
        if (not after['desired_running'] or after['operation_id'] != expected_operation
                or after['release_digest'] != before['release_digest']
                or after['resources']['volumes'] != before['resources']['volumes']
                or after['secret_snapshots'] != before['secret_snapshots']
                or rows() != before_rows or stated(app)['unresolved_operations']):
            raise ValueError('owner restart changed the installed release or data, or replayed its job')
        for name, old_service in before_services.items():
            current = service(app, name)
            if (current['Id'] != old_service['Id'] or not current['State']['Running']
                    or current['State']['StartedAt'] == old_service['State']['StartedAt']):
                raise ValueError('owner restart did not restart the same service: ' + name)
        limits = old_limits if fail else new_limits
        expected_reservation = {**before_reservation, 'limits': limits, 'memory_reservation_bytes': limits['memory_bytes']}
        if reservation(app) != expected_reservation or json.loads(allocation_file.read_bytes())['limits'] != limits:
            raise ValueError('owner restart left a different capacity reservation or kernel record')
        group = instance_group(app)
        cpu, period = map(int, (group / 'cpu.max').read_text().split())
        pids = int((group / 'pids.max').read_text())
        memory = memory_limit(app)
        controls = json.loads(before_allocation)['controls'] if fail else new_controls
        if memory != limits['memory_bytes'] or pids != limits['pids'] or cpu * 1000 != period * limits['milli_cpus']:
            raise ValueError('owner restart left different memory, PID or CPU limits in the kernel')
        if ((group / 'memory.high').read_text().strip() != str(controls.get('memory_high_bytes') or 'max')
                or int((group / 'cpu.weight').read_text()) != (controls.get('cpu_weight') or 100)):
            raise ValueError('owner restart left different memory pressure or CPU weight controls')
        answers(app, before['release_digest'])
    return {'operation': result['operation_id'], 'memory_bytes': memory, 'pids': pids,
            'milli_cpus': cpu * 1000 // period, 'release_digest': before['release_digest'],
            'retained_rows': len(before_rows)}


def unfinished_backup():
    app, facts = DATABASE, {}
    record, before = installed(app), rows()
    # A file that nobody expects: Core cannot prove that the backup left nothing behind.
    program = (b'#!/usr/bin/python3\nimport json, pathlib, sys\n'
        b'request = json.load(sys.stdin)\n'
        b"(pathlib.Path(request['output_directory']) / 'foreign').write_text('x')\nsys.exit(3)\n")
    path = ROOT / 'capture-foreign.py'
    write(path, program, 0o700)
    with KeptPolicy(app):
        change_policy(app, lambda value: value['backup'].update(program=str(path), sha256=registry.digest(program)))
        result = action(app, 'backup')
    if result.get('phase') != 'needs_reconciliation':
        raise ValueError('the backup does not wait for its owner: ' + json.dumps(result))
    operation = result['operation_id']
    def expect(active):
        seen = stated(app)
        value = seen['maintenance']
        if (value['active'] is not active or [item['operation_id'] for item in seen['unresolved_operations']] != [operation]
                or [item.get('operation_id') for item in value['blocked']] != ([] if active else [operation])):
            raise ValueError('status says about the maintenance: ' + json.dumps([value, seen['unresolved_operations']]))
        return value
    expect(True)
    # `member` needs a completed job, so its start has one more guard.
    for name in ['api', 'member']:
        facts['seconds until ' + name + ' is back'] = comes_back(app, kill_service(app, name), name=name)
    # A backup program that was killed can leave the database frozen.
    frozen = service(app, 'postgres')
    podman('pause', frozen['Id'])
    facts['seconds until the paused database is back'] = comes_back(app, frozen, seconds=120, name='postgres')
    runtime.until(lambda: rows() == before, seconds=60)
    for kind in ['backup', 'reconcile']:
        group = Path('/sys/fs/cgroup/komizo/control') / f'komizo-{kind}-{operation}.service'
        group.mkdir()
        program = subprocess.Popen(['sleep', '600'])
        try:
            (group / 'cgroup.procs').write_text(str(program.pid))
            facts[f'{kind} task group is populated'] = expect(False)
            dead = kill_service(app)
            time.sleep(20)
            if service(app)['State']['Running']:
                raise ValueError(f'a service came back while the {kind} task group was populated')
        finally:
            program.kill()
            program.wait()
            runtime.until(lambda: 'populated 0' in (group / 'cgroup.events').read_text(), seconds=10)
            group.rmdir()
        facts[f'seconds after the {kind} task group is empty'] = comes_back(app, dead)
        expect(True)
    if installed(app) != record:
        raise ValueError('maintenance changed the installed record')
    refused = deploy(database(label('good')))
    if refused.get('kind') != 'komizo.error':
        raise ValueError('an unfinished backup admitted a deployment: ' + json.dumps(refused))
    recovered = action(app, 'recover', operation=operation)
    seen = stated(app)
    if not recovered.get('ok') or seen['unresolved_operations'] or not seen['maintenance']['active']:
        raise ValueError('recover failed: ' + json.dumps([recovered, seen['maintenance']]))
    backup()
    return facts


def act(name, selected):
    began = time.monotonic()
    value = {'row': selected['row'], 'application': selected['app'], 'instance': selected['instance'], 'how': selected['how'],
        'expected': selected['end'], 'problems': [], 'result': {'phase': 'failed'}}
    try:
        value['facts'] = selected['act']()
        value['result'] = {'phase': 'passed'}
    except (ValueError, KeyError, OSError) as error:
        value['problems'] = [str(error)]
        raise
    finally:
        value['seconds'] = round(time.monotonic() - began, 1)
        update(lambda current: current['cases'].__setitem__(name, value))
    note(name + ': ' + json.dumps(value['facts']))


def execute(name):
    """Cause one failure. The driver asks for the public pages meanwhile."""
    selected = CASES[name]
    if selected['act']:
        return act(name, selected)
    app, instance = selected['app'], selected['instance']
    text = label(name)
    document = selected['build'](text)
    before = observe(app, instance)
    fields = {}
    if instance != 'production':
        fields['ttl_seconds'] = 3600
    with Watch(selected['watch'], app):
        if selected['stopped'] and app == DATABASE:
            prepared = accepted(app, document, 'prepared_stopped')
            before = observe(app, instance)
        if selected['faults']:
            write(FAULTS, ('\n'.join(selected['faults']) + '\n').encode())
        began = time.monotonic()
        try:
            if selected['stopped'] and app == DATABASE:
                result = submit(runtime.request(app, 'start', prepared['release_digest'], timeout_seconds=selected['seconds']))
            else:
                result = deploy(document, instance=instance, seconds=selected['seconds'], **fields)
        except ValueError as error:
            result = {'error': str(error)}
        seconds = time.monotonic() - began
        left = FAULTS.read_text().strip() if FAULTS.exists() else ''
        FAULTS.unlink(missing_ok=True)
    after = observe(app, instance)
    operation = result.get('operation_id', '-')
    value = {'row': selected['row'], 'application': app, 'instance': instance, 'how': selected['how'], 'expected': selected['end'],
        'label': text, 'seconds': round(seconds, 1), 'result': result, 'return': journal(operation, 'return.json'),
        'return_failure': journal(operation, 'return-failure.json'), 'failure': journal(operation, 'failure.json'),
        'before': before, 'after': after, 'fault_left': left}
    update(lambda current: current['cases'].__setitem__(name, value))
    problems = verify(selected, value)
    update(lambda current: current['cases'][name].__setitem__('problems', problems))
    note(name + ': ' + str(result.get('phase') or result.get('kind')) + ' ' + json.dumps((value['return'] or {}).get('state'))
        + ' in ' + format(seconds, '.1f') + ' s' + (' PROBLEMS ' + json.dumps(problems) if problems else ''))
    if problems:
        raise ValueError(name + ': ' + json.dumps(problems) + ' failure ' + json.dumps(value['failure'])
            + ' return ' + json.dumps(value['return']) + ' ' + json.dumps(value['return_failure']))


def verify(selected, value):
    problems = []
    def check(passed, text):
        if not passed:
            problems.append(text)
    app, instance, end = selected['app'], selected['instance'], selected['end']
    before, after, result = value['before'], value['after'], value['result']
    old, new = before['installed'], after['installed']
    record = value['return'] or {}
    check(not value['fault_left'], 'a fault was not used: ' + value['fault_left'])
    missing = {key: fact for key, fact in before['volumes'].items() if after['volumes'].get(key) != fact}
    check(not missing, 'volumes are gone or new: ' + json.dumps(missing))
    if before.get('rows') and after.get('rows'):
        lost = list(before['rows'])
        added = [row for row in after['rows'] if not (row in lost and lost.remove(row) is None)]
        check(not lost, 'rows are gone: ' + json.dumps(lost))
        check(set(added) <= {value['label']} and len(added) <= 1, 'unexpected rows: ' + json.dumps(added))
        value['rows_added'] = added
    phase = {RETURNED: 'failed', UNCHANGED: 'failed', 'stopped': 'failed', 'prepared': 'failed', 'nothing': 'failed',
        HELD: 'needs_reconciliation', READY: 'ready'}.get(end)
    if end == 'refused':
        check(result.get('kind') == 'komizo.error', 'the request was admitted')
    elif phase:
        check(result.get('phase') == phase, 'phase is ' + str(result.get('phase')))
        check(result.get('ok') is (phase == 'ready'), 'ok is ' + str(result.get('ok')))
    if end in {RETURNED, UNCHANGED, 'refused'}:
        check(running(app, instance) and len(running(app, instance)) == len(old['resources']['containers']) or app == STATIC,
            'another number of containers runs')
        try:
            answers(app, old['release_digest'], instance)
        except ValueError as error:
            problems.append(str(error))
        for key in ['release_digest', 'operation_id', 'desired_running', 'removed', 'expires_at', 'secret_snapshots']:
            check(old[key] == new[key], 'the record has another ' + key)
        check(old['resources']['volumes'] == new['resources']['volumes'], 'the record has other volumes')
        check(before['reservation'] == after['reservation'], 'another capacity is reserved: ' + json.dumps(after['reservation']))
        if app == DATABASE:
            check(after['rows'] is not None, 'the database does not answer')
        if selected['kept'] is not None:
            kept = [key for key in running(app, instance) if before['containers'].get(key, {}).get('state') == 'running']
            check(len(kept) == selected['kept'], str(len(kept)) + ' services were never stopped')
    if end in {UNCHANGED, 'refused'}:
        check(old == new, 'the installed record changed')
        check(set(running(app, instance)) == {key for key, item in before['containers'].items() if item['state'] == 'running'},
            'a running container was replaced')
    if end in {RETURNED, 'nothing', 'prepared'}:
        check(record.get('state') == 'returned', 'return.json says ' + json.dumps(record))
        stale = [item['name'] for key, item in after['containers'].items()
            if key not in before['containers'] and item['state'] != 'running' and 'job' not in item['name']]
        check(end != RETURNED or not stale, 'containers of the failed release are left: ' + json.dumps(stale))
    if end == HELD:
        check(record.get('state') == 'held' and record.get('reason') == selected['reason'], 'return.json says ' + json.dumps(record))
        check(not running(app, instance), 'a container still runs')
        check(new['desired_running'] is False, 'the record wants to run')
        for line in result.get('diagnostics', []):
            told = line['facts']
            check(told.get('held') == selected['reason'] and told.get('recover') in {'recover', 'evidence'},
                'the error line says ' + json.dumps(told))
            check(('job' in told) == selected['reason'].startswith('job') and told.get('job_exit_code') != 255,
                'the error line says about the job ' + json.dumps(told))
    if end == READY:
        check(new['release_digest'] == result.get('release_digest'), 'another release is installed')
        check((after['reservation'] or {}).get('startup_operation_id') is None, 'memory for the start is still reserved')
        try:
            answers(app, result.get('release_digest'), instance)
        except ValueError as error:
            problems.append(str(error))
    if end in {'stopped', 'prepared'}:
        check(not running(app, instance), 'a container runs in a stopped instance')
        check(new['release_digest'] == old['release_digest'] and not new['desired_running'], 'the stopped release changed')
        check(before['prepared'] == after['prepared'], 'the prepared release changed')
        check(before['reservation'] == after['reservation'], 'another capacity is reserved')
    if end == 'nothing':
        check(not running(app, instance), 'a container of the first release runs')
        check(after['reservation'] is None, 'capacity is still reserved')
    return problems


def after(name):
    """What an owner can do next. After a return, nothing special."""
    selected = CASES[name]
    app, end = selected['app'], selected['end']
    value = report()['cases'][name]
    if selected['act']:
        base(app)
        update(lambda current: current['cases'][name].__setitem__('next', 'a correct deployment passed'))
        return
    facts = {}
    if selected['instance'] != 'production':
        if end == RETURNED:
            facts['service came back'] = killed(app, PREVIEW)
        result = accepted(app, preview(label('good')), instance=PREVIEW, ttl_seconds=3600)
        answers(app, result['release_digest'], PREVIEW)
    elif end in {RETURNED, UNCHANGED, READY, 'nothing', 'refused'}:
        if end == RETURNED and app != STATIC:
            facts['service came back'] = killed(app)
        if selected['then']:
            facts['then'] = repeat(name, selected, value)
        base(app)
    elif end == 'stopped':
        result = accepted(app, plain(label('good')), 'prepared_stopped')
        if not action(app, 'start', result['release_digest']).get('ok'):
            raise ValueError('the stopped instance does not start')
    elif end == 'prepared':
        # The prepared release stays bad where the release itself is the cause.
        if value['row'] == '22' and 'unhealthy' in name:
            result = accepted(app, database(label('good')), 'prepared_stopped')
            digest = result['release_digest']
        else:
            digest = value['before']['prepared']['release_digest']
        started = action(app, 'start', digest)
        if not started.get('ok'):
            raise ValueError('the prepared release does not start: ' + json.dumps(started))
        backup()
    elif end in {HELD, 'interrupted'}:
        facts['owner'] = owner(app, value, selected['gone'])
    if app == DATABASE:
        now = rows()
        lost = [row for row in (value['before'].get('rows') or value['after'].get('rows') or []) if row not in now]
        if lost:
            raise ValueError('rows are gone after the next deployment: ' + json.dumps(lost))
        facts['rows'] = now
        facts['row of the failed release'] = now.count(value['label'])
        if now.count(value['label']) > 1:
            raise ValueError('a job ran two times')
    changed = {key: fact for key, fact in value['before']['volumes'].items() if volumes().get(key) != fact}
    if changed:
        raise ValueError('volumes are gone or new after the next deployment: ' + json.dumps(changed))
    update(lambda current: current['cases'][name].__setitem__('next', facts or 'a correct deployment passed'))
    note('after ' + name + ': ' + json.dumps(facts))


def repeat(name, selected, value):
    """A second deployment, directly after a return."""
    app = selected['app']
    backup()
    if selected['then'] == 'same':
        # Its job has the receipt `completed`, so it does not run again.
        result = accepted(app, selected['build'](value['label']))
        if result['release_digest'] != value['result']['release_digest']:
            raise ValueError('the second deployment is another release')
        answers(app, result['release_digest'])
        if rows().count(value['label']) != 1:
            raise ValueError('the job of the same release ran again, or its row is gone')
        return 'the same release is ready; its job ran one time'
    old = value['before']['installed']
    result = deploy(selected['build'](label(name)))
    record = journal(result.get('operation_id', '-'), 'return.json') or {}
    current = installed(app)
    if result.get('phase') != 'failed' or record.get('state') != 'returned':
        raise ValueError('the second failure did not return: ' + json.dumps([result, record]))
    if any(current[key] != old[key] for key in ['operation_id', 'release_digest', 'desired_running']):
        raise ValueError('the record of the old release changed after two returns')
    answers(app, old['release_digest'])
    return 'the second failure returned too; the record keeps its first operation ID'


def killed(app, instance='production'):
    """Kill the public service. Komizo starts it again without an owner."""
    record = installed(app, instance)
    name = record['resources']['containers']['api']['name']
    pid = json.loads(podman('container', 'inspect', name).stdout)[0]['State']['Pid']
    began = time.monotonic()
    os.kill(pid, 9)
    while time.monotonic() - began < 120:
        state = json.loads(podman('container', 'inspect', name).stdout)[0]['State']
        if state['Running'] and state['Pid'] not in {0, pid}:
            answers(app, record['release_digest'], instance, seconds=60)
            return round(time.monotonic() - began, 1)
        time.sleep(.5)
    passes = {path.name: json.loads(path.read_bytes()) for path in (STATE / 'maintenance').glob(name.rsplit('-', 1)[0] + '/*.json')}
    raise ValueError('the service of the returned release did not come back: ' + json.dumps({'state': state, 'maintenance': passes}))


class Owner:
    """An owner who knows nothing, and types each command that Komizo prints."""
    def __init__(self, app):
        self.app, self.steps = app, []

    def type(self, command, *, ok=True):
        result = subprocess.run(['sh', '-c', command], cwd=OWNER, capture_output=True, timeout=900,
            env={'PATH': '/usr/local/bin:/usr/bin:/bin', 'HOME': '/root', 'LANG': 'C.UTF-8'})
        out, text = result.stdout.decode(errors='replace'), result.stderr.decode(errors='replace')
        self.steps.append({'typed': command, 'exit': result.returncode})
        if ok and result.returncode:
            raise ValueError('a printed command failed: ' + json.dumps([command, out[-1024:], text[-2048:]]) + ' after '
                + json.dumps(self.steps))
        return result.returncode, out, text

    def ask(self, operation):
        _, out, text = self.type('komizo operation show ' + operation + ' --host ' + HOST)
        shown = json.loads(out)
        self.steps[-1]['told'] = text
        if 'exit code 255' in text:
            raise ValueError('the text has an exit code that nobody observed: ' + text)
        return shown, [line[4:] for line in text.splitlines() if line.startswith('    komizo ')]

    def recover(self, operation):
        """Each command up to the recovery, in the printed order. Returns what comes after it."""
        shown, commands = self.ask(operation)
        if shown['repair'] and shown['repair']['step'] == 'stop':
            for command in commands:
                self.type(command)
            shown, commands = self.ask(operation)
        repair = shown['repair']
        if not repair or repair['step'] not in {'recover', 'evidence'}:
            raise ValueError('the owner cannot recover: ' + json.dumps(shown))
        last = max(index for index, command in enumerate(commands) if command.startswith('komizo recover '))
        for command in commands[:last + 1]:
            if ' --evidence ' in command:
                file = OWNER / command.split()[-1]
                code, _, text = self.type(command, ok=False)
                if not code or 'found' not in text:
                    raise ValueError('evidence without the words of an owner was accepted: ' + text)
                value = json.loads(file.read_bytes())
                value['found'] = 'The rows from before are there. The job wrote at most one new row.'
                write(file, value)
            _, out, _ = self.type(command)
            if command.startswith('komizo logs ') and json.loads(out).get('kind') != 'komizo.logs':
                raise ValueError('no log: ' + out)
        shown, _ = self.ask(operation)
        if shown['repair'] or shown['unresolved'] is not False:
            raise ValueError('the operation is still unresolved: ' + json.dumps(shown))
        known = {item['job']: [item['end'], item['exit_code']] for item in shown['jobs']}
        for item in repair['jobs']:
            if known[item['job']] != [item['end'], item['exit_code']]:
                raise ValueError('another end of the job is recorded: ' + json.dumps(shown['jobs']))
        return repair, commands[last + 1:]

    def deployed(self, document):
        """The deployment that the text asks for. The printed `start` follows it."""
        result = deploy(document)
        self.steps.append({'deployment': result.get('phase'), 'ok': result.get('ok')})
        if result.get('phase') != 'prepared_stopped':
            raise ValueError('the deployment of the owner: ' + json.dumps(result) + ' after ' + json.dumps(self.steps))
        return result['release_digest']

    def refused(self, repair):
        """The same release has the same job, so Komizo says what must change."""
        before = installed(self.app)
        document = json.loads((STATE / 'releases' / (repair['release_digest'][7:] + '.json')).read_bytes())
        result = deploy(document)
        reasons = [line['reason'] for line in result.get('diagnostics', [])]
        if result.get('phase') != 'failed' or reasons != ['job_must_change'] or installed(self.app) != before:
            raise ValueError('the same job was not refused: ' + json.dumps(result))
        self.steps.append({'the same release again': reasons[0]})


def owner(app, value, gone=False):
    """Bring a held instance back with nothing but the printed commands, until its page answers."""
    person = Owner(app)
    operation = value['result'].get('operation_id') or value['interrupted']
    if gone:
        jobs = [key for key, item in containers(app).items() if '-job-' in item['name'] and item['state'] != 'running']
        latest = max(jobs, key=lambda key: json.loads(podman('container', 'inspect', key).stdout)[0]['Created'])
        podman('rm', '--', latest)
    refused = deploy(GOOD[app](label('good')))
    if refused.get('kind') != 'komizo.error' or operation not in json.dumps(refused['diagnostics']):
        raise ValueError('a held instance admitted a deployment: ' + json.dumps(refused))
    repair, commands = person.recover(operation)
    if gone and repair['logs']:
        raise ValueError('the lost container has a log: ' + json.dumps(repair))
    then, good = repair['then'], GOOD[app](label('good'))
    if then in {'start_previous', 'start_installed'}:
        # It runs if the cause is gone. If not, Komizo explains that failure too.
        code, out, text = person.type(commands[0], ok=False)
        if not code:
            answers(app, repair['release_digest'])
            if app == DATABASE:
                backup()
            accepted(app, good)
        else:
            failed = json.loads(out)
            if 'What to do:' not in text:
                raise ValueError('the client does not explain the failed start: ' + text)
            _, commands = person.recover(failed['operation_id'])
            stop = next(command for command in commands if command.startswith('komizo stop '))
            person.type(stop)
            person.deployed(good)
            person.type(commands[-1])
    else:
        if repair['jobs']:
            person.refused(repair)
        person.deployed(good)
        person.type(commands[-1])
    answers(app, registry.digest(registry.canonical(good)))
    if app == DATABASE:
        backup()
    return person.steps


def mended(app, operation):
    """Make this guest usable after a case that FAILED, without Core. Never a way for a real host."""
    stopped = action(app, 'stop')
    if not stopped.get('ok'):
        raise ValueError('stop failed: ' + json.dumps(stopped))
    for path in (STATE / 'jobs').rglob('*.json'):
        value = json.loads(path.read_bytes())
        if value['operation_id'] == operation and value['phase'] != 'completed':
            path.unlink()
    (STATE / 'reconciliations').mkdir(mode=0o700, exist_ok=True)
    write(STATE / 'reconciliations' / (operation + '.json'), registry.canonical({'resolved_by': stopped['operation_id']}))


def interrupted(name):
    """After a full disk: the controller can write again only when there is space."""
    since = report()['cases'][name]
    operations = sorted((STATE / 'operations').glob('*.json'), key=lambda path: path.stat().st_mtime)
    candidates = [json.loads(path.read_bytes()) for path in operations]
    operation = [value for value in candidates if value['application'] == since['application']][-1]
    before = {'operation': operation, 'return': journal(operation['operation_id'], 'return.json')}
    run(['rc-service', 'komizo-controller', 'restart'], timeout=120)
    runtime.until(lambda: runtime.submit(runtime.request(STATIC, 'inspect')).get('kind') == 'komizo.instance', seconds=60)
    restarted = json.loads((STATE / 'operations' / (operation['operation_id'] + '.json')).read_bytes())
    def change(current):
        current['cases'][name].update(interrupted=operation['operation_id'], at_failure=before, after_restart=restarted)
    update(change)
    if restarted['phase'] != 'needs_reconciliation':
        raise ValueError('the operation is ' + restarted['phase'] + ' after a full disk and a restart')
    # The controller finishes the deployment in an operation of its own. It refuses the owner until then.
    known = {path.name for path in operations}
    def finished():
        phases = [json.loads(path.read_bytes())['phase'] for path in (STATE / 'operations').glob('*.json') if path.name not in known]
        return phases and all(phase in {'ready', 'failed', 'needs_reconciliation'} for phase in phases)
    runtime.until(finished, seconds=300)
    note(name + ': ' + operation['phase'] + ' then ' + restarted['phase'])


def login():
    """The owner reaches this guest as any other host: with a key, and with a known host key."""
    OWNER.mkdir(mode=0o700, exist_ok=True)
    secret = Path('/root/.ssh/id_ed25519')
    run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(secret)])
    with Path('/root/.ssh/authorized_keys').open('ab') as output:
        output.write(b'\n' + secret.with_suffix('.pub').read_bytes())
    host = Path('/etc/ssh/ssh_host_ed25519_key.pub').read_text().split()
    write('/root/.ssh/known_hosts', (HOST + ' ' + ' '.join(host[:2]) + '\n').encode())
    run(['komizo', 'status', '--host', HOST])


def bootstrap():
    directory = Path('/etc/komizo')
    directory.mkdir(mode=0o700, exist_ok=True)
    value = capacity()
    value['production'] = runtime.limits(900, 1400, 700)
    write(directory / 'capacity.json', value)
    write(directory / 'proxy.json', {'kind': 'komizo.proxy', 'version': 1, 'trusted_proxies': []})
    write(directory / 'preview-tls.json', {'kind': 'komizo.preview-tls', 'version': 1,
        'domains': [{'registered_domain': 'example.net', 'max_new_names_per_seven_days': 10}]})
    run([BINARY, 'install', '--authorized-keys', str(ROOT / 'submission.pub')], timeout=240)
    login()
    with Path('/etc/hosts').open('a') as output:
        output.write('127.0.0.1 ' + ' '.join([PLAIN + '.localhost', DATABASE + '.localhost', FRESH + '.localhost', LAST + '.localhost',
            PREVIEW + '.preview.localhost']) + '\n')
    runtime.setup_registry()
    fixture_tasks.stop('native-fixture-registry')
    registry_up()
    policies()
    for app in [STATIC, PLAIN]:
        base(app)
    document = database(label('first'))
    _, result = runtime.deploy(document, seconds=240)
    if not result.get('ok') or result.get('phase') != 'ready':
        raise ValueError('the database application failed: ' + json.dumps(result))
    backup()
    result = accepted(PLAIN, preview(label('good')), instance=PREVIEW, ttl_seconds=3600)
    answers(PLAIN, result['release_digest'], PREVIEW)


def reset(app):
    """Bring an application back after a case that did not end as expected."""
    FAULTS.unlink(missing_ok=True)
    show_caddy()
    FILLER.unlink(missing_ok=True)
    current = installed(app)
    blocked = [value for value in (json.loads(path.read_bytes()) for path in (STATE / 'operations').glob('*.json'))
        if value['application'] == app and value['instance'] == 'production' and value['reconciliation_required']
        and not (STATE / 'reconciliations' / (value['operation_id'] + '.json')).exists()]
    note('state of ' + app + ': ' + json.dumps({'containers': {item['name']: item['state'] for item in containers(app).values()},
        'networks': podman('network', 'ls', '--format', '{{.Name}}').stdout.decode().split(),
        'blocked': {value['operation_id']: [value['phase'], (journal(value['operation_id'], 'return.json') or {}).get('reason'),
            *[(journal(value['operation_id'], kind + '.json') or {}).get('context') for kind in ['failure', 'return-failure']]]
            for value in blocked}}))
    if current and current['desired_running'] and not blocked:
        return base(app)
    trail = [action(app, 'stop')] if current else []
    for value in blocked:
        operation = value['operation_id']
        trail.append(action(app, 'recover', operation=operation))
        if not trail[-1].get('ok'):
            mended(app, operation)
    trail = [[value.get('phase'), (journal(value.get('operation_id', '-'), 'failure.json') or {}).get('context')] for value in trail]
    result = deploy(GOOD[app](label('good')))
    if result.get('phase') == 'prepared_stopped':
        result = action(app, 'start', result['release_digest'], timeout_seconds=240)
    if not result.get('ok'):
        raise ValueError('reset failed: ' + json.dumps([trail, result]))
    if app == DATABASE:
        backup()


def cases(kind='failures'):
    print(json.dumps({name: {key: value[key] for key in ['row', 'app', 'end', 'stopped', 'instance']}
         for name, value in CASES.items()}))


def fixture_ready(app):
    """Check the installed release and its HTTPS page before using another entry point."""
    value = runtime.submit(runtime.request(app, 'inspect'))
    current = value.get('installed')
    if value.get('kind') != 'komizo.instance' or not current or not current['desired_running']:
        raise ValueError('the ' + app + ' fixture is not running')
    digest = current['release_digest']
    answers(app, digest)
    print(json.dumps({'release_digest': digest}))


def evidence():
    value = report()
    value['containers'] = podman('ps', '--all', '--format', '{{.Names}} {{.Status}}', ok=False).stdout.decode()[-8192:]
    # A reset of the guest can cut the last line off.
    value['answers'] = [json.loads(line) for line in ANSWERS.read_text().splitlines() if line.endswith('}')]
    print(json.dumps(value, sort_keys=True))


if __name__ == '__main__':
    stage, arguments = sys.argv[1], sys.argv[2:]
    {'bootstrap': bootstrap, 'base': base, 'execute': execute, 'after': after, 'interrupted': interrupted,
     'reset': reset, 'cases': cases, 'fixture-ready': fixture_ready, 'evidence': evidence}[stage](*arguments)

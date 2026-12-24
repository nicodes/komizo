#!/usr/bin/env python3
"""The guest side of the trial that upgrades Core on a host with a long history.

native_host_used_upgrade.py runs one stage at a time. Every stage adds its
observations to used-upgrade.json. All names are synthetic fixtures.
"""
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tarfile
import time
import urllib.request

from acceptance import ROOT, BINARY, MiB, run, write, measured_memory, memory_ceiling, service_pid
import fixture_backup
import fixture_postgres
import fixture_registry as registry
import fixture_runtime as runtime
import fixture_tasks

REPORT = ROOT / 'used-upgrade.json'
STATE = Path('/var/lib/komizo')
GROUPS = Path('/sys/fs/cgroup/komizo')
STATIC, FILES, DATABASE, RETIRED = 'staticbox', 'filesbox', 'pgbox', 'retired'
APPS = ['app-' + str(number) for number in range(1, 7)]
SERVICES = ('komizo-dns', 'komizo-controller', 'komizo-proxy', 'komizo-expiry')
# The size of the history on a server that ran Komizo for some months.
OPERATIONS, INTENTS, RELEASES, EXPORTS, INSTANCES = 1150, 3000, 500, 330, 43
WAITING, RESOLVED = 10, 20
# The controller reads every public file of each installed application before it is ready.
PUBLIC_FILES, PUBLIC_FILE = 64, 16 * MiB


def update(change):
    value = json.loads(REPORT.read_bytes()) if REPORT.exists() else {'kind': 'komizo.used-upgrade', 'version': 1, 'stages': {}}
    change(value)
    write(REPORT, value)
    return value


def record(name, value):
    update(lambda current: current['stages'].__setitem__(name, value))
    print(time.strftime('%H:%M:%S ') + name + ': ' + json.dumps(value, sort_keys=True)[:3000], flush=True)


def label(name):
    value = update(lambda current: current.__setitem__('serial', current.get('serial', 0) + 1))
    return name + '-' + str(value['serial'])


def source(text):
    base = fixture_postgres.source()
    return {'repository': base['repository'], 'repository_id': base['repository_id'],
        'revision': hashlib.sha1(('komizo-used-upgrade ' + text).encode()).hexdigest()}


def version():
    return run([BINARY, 'version']).stdout.decode().strip()


# ----- the host and its applications -----

def capacity():
    """One processor, less than 1 GiB, and the limits of a small server for the `control` group."""
    physical = memory_ceiling(measured_memory())
    cpus = len(os.sched_getaffinity(0)) * 1000
    def infrastructure(memory, low, high, cpu, pids):
        return {'limits': runtime.limits(memory, cpu, pids),
            'controls': {'memory_low_bytes': low * MiB, 'memory_high_bytes': high * MiB}}
    return {'kind': 'komizo.capacity', 'version': 1, 'physical_memory_bytes': physical, 'os_reserve_bytes': 224 * MiB,
        'physical_milli_cpus': cpus, 'os_reserve_milli_cpus': 100,
        'limits': {**runtime.limits(0, cpus - 100, 512), 'memory_bytes': physical - 224 * MiB, 'memory_swap_bytes': physical - 224 * MiB},
        'production': runtime.limits(432, 800, 384), 'previews': runtime.limits(64, 100, 64),
        'control': infrastructure(128, 32, 120, 300, 128), 'proxy': infrastructure(128, 32, 96, 100, 64),
        'infrastructure_reserve_bytes': 96 * MiB, 'startup_memory_bytes': 48 * MiB, 'disk_reserve_bytes': 512 * MiB,
        'max_instances': 16}


def policy(app, *, cpu, memory, pids, **fields):
    value = runtime.host_policy(app)
    value.update(limits=runtime.limits(memory, cpu, pids), startup_memory_bytes=16 * MiB, **fields)
    write('/etc/komizo/apps/' + app + '.json', value)


def backup_policy(program):
    return {'program': str(program), 'sha256': registry.digest(program.read_bytes()), 'timeout_seconds': 90,
        'max_export_bytes': 1 << 20, 'services': ['postgres']}


def policies():
    policy(STATIC, cpu=50, memory=32, pids=16)
    policy(FILES, cpu=10, memory=16, pids=8, max_asset_bytes=2 * PUBLIC_FILES * PUBLIC_FILE, max_asset_file_bytes=PUBLIC_FILE)
    for app in APPS:
        policy(app, cpu=50, memory=24, pids=24)
    owner = Path('/etc/komizo/pgbox-owner.env')
    write(owner, ('PGUSER=fixture\nPGPASSWORD=' + secrets.token_hex(24) + '\n').encode())
    policy(DATABASE, cpu=400, memory=192, pids=128, max_image_bytes=768 * MiB,
        backup=backup_policy(ROOT / 'capture-pgbox.bundle'),
        secrets={'postgres-owner': {'path': str(owner), 'services': ['postgres'], 'jobs': ['initialize'],
            'environment_file': True, 'mount': False, 'generation': 'a' * 32}})


class Zeros:
    def __init__(self, size):
        self.left = size

    def read(self, amount):
        amount = min(amount, self.left)
        self.left -= amount
        return bytes(amount)


def large():
    """A static application with many bytes of public files, like a browser game."""
    identity = source('files')
    document = runtime.release(FILES, identity['revision'], source=identity)
    payload = io.BytesIO()
    with gzip.GzipFile(fileobj=payload, mode='wb', compresslevel=1, mtime=0) as packed:
        with tarfile.open(fileobj=packed, mode='w|', format=tarfile.USTAR_FORMAT) as archive:
            def add(name, size, body):
                entry = tarfile.TarInfo(name)
                entry.mode, entry.size = 0o644, size
                archive.addfile(entry, body)
            page = ('<html>' + identity['revision'] + '</html>').encode()
            add('index.html', len(page), io.BytesIO(page))
            for number in range(PUBLIC_FILES):
                add('part-' + str(number) + '.bin', PUBLIC_FILE, Zeros(PUBLIC_FILE))
    body, root = payload.getvalue(), ROOT / 'registry'
    layer, empty = registry.blob(root, body), registry.blob(root, b'{}')
    manifest = registry.canonical({'schemaVersion': 2, 'mediaType': registry.MANIFEST,
        'artifactType': 'application/vnd.komizo.static.v1',
        'config': {'mediaType': 'application/vnd.oci.empty.v1+json', 'digest': empty, 'size': 2},
        'layers': [{'mediaType': registry.STATIC, 'digest': layer, 'size': len(body)}]})
    document['artifacts']['web'].update(digest=layer, size_bytes=len(body),
        reference='registry.fixture.test:5443/example/' + FILES + '-web@' + registry.blob(root, manifest))
    return document


def small(app, name):
    document = runtime.release(app, source(name)['revision'], dynamic=True, graph=False, source=source(name))
    service = document['workload']['services']['api']
    service['health']['interval_seconds'] = 10
    service['limits'] = runtime.limits(16, 40, 16)
    return document


def database(name):
    """A PostgreSQL volume, one job that writes a row, and one more service."""
    saved = ROOT / 'postgres-artifact.json'
    if not saved.exists():
        write(saved, list(fixture_postgres.postgres_artifact()))
    artifact, user = json.loads(saved.read_bytes())
    identity = source(name)
    document = runtime.release(DATABASE, identity['revision'], dynamic=True, graph=False, source=identity)
    document['artifacts']['postgres'] = artifact
    base = {'artifact': 'postgres', 'user': user, 'networks': ['app'], 'environment_files': ['postgres-owner']}
    workload = document['workload']
    workload['volumes'] = {'postgres-data': {}}
    command = ('if [ ! -e "$PGDATA/PG_VERSION" ]; then printf %s "$PGPASSWORD" > /tmp/owner-password; '
        'initdb -D "$PGDATA" -U "$PGUSER" --pwfile=/tmp/owner-password --auth-local=trust --auth-host=scram-sha-256; '
        'rm /tmp/owner-password; printf "host all all 0.0.0.0/0 scram-sha-256\\n" >> "$PGDATA/pg_hba.conf"; fi; '
        'exec postgres -D "$PGDATA" -h 0.0.0.0 "$@"')
    workload['services']['postgres'] = {**base, 'limits': runtime.limits(128, 200, 64), 'environment': {'PGDATA': '/data/pg'},
        'volumes': [{'name': 'postgres-data', 'target': '/data'}],
        'tmpfs': {'/tmp': {'size_bytes': 16 * MiB, 'mode': 0o1777}},
        'command': ['sh', '-ec', command, 'postgres', '-c', 'unix_socket_directories=/tmp,@/komizo-capture',
            '-c', 'shared_buffers=8MB', '-c', 'max_connections=8', '-c', 'max_locks_per_transaction=16'],
        'health': {'command': ['pg_isready', '-h', '127.0.0.1', '-U', 'fixture', '-d', 'postgres'], 'interval_seconds': 5,
            'timeout_seconds': 3, 'retries': 30, 'start_period_seconds': 30}}
    workload['jobs'] = {'initialize': {**base, 'limits': runtime.limits(32, 100, 32), 'needs': {'postgres': 'healthy'},
        'timeout_seconds': 60, 'command': ['psql', '-h', 'postgres', '-U', 'fixture', '-d', 'postgres', '--no-psqlrc',
            '--set=ON_ERROR_STOP=1', '--command', 'CREATE TABLE IF NOT EXISTS evidence(value text NOT NULL); '
            "INSERT INTO evidence VALUES ('" + name + "');"]}}
    workload['services']['api'].update(needs={'initialize': 'completed'}, limits=runtime.limits(32, 100, 32))
    return document


def registry_up():
    name = 'native-fixture-registry-' + label('r')
    runtime.start_registry(name)
    return name


def deploy(document, seconds=300):
    _, result = runtime.deploy(document, seconds=seconds)
    if not result.get('ok') or result.get('phase') != 'ready':
        path = STATE / 'journal' / result.get('operation_id', '-') / 'failure.json'
        raise ValueError('a deployment failed: ' + json.dumps(result) + (path.read_text() if path.exists() else ''))
    answers(document['application'], result['release_digest'])
    return result


def bootstrap():
    began = time.monotonic()
    directory = Path('/etc/komizo')
    directory.mkdir(mode=0o700, exist_ok=True)
    write(directory / 'capacity.json', capacity())
    write(directory / 'proxy.json', {'kind': 'komizo.proxy', 'version': 1, 'trusted_proxies': []})
    run([BINARY, 'install', '--authorized-keys', str(ROOT / 'submission.pub')], timeout=240)
    with Path('/etc/hosts').open('a') as output:
        output.write('127.0.0.1 ' + ' '.join(app + '.localhost' for app in [FILES, DATABASE, *APPS]) + '\n')
    runtime.setup_registry()
    policies()
    deploy(runtime.release(STATIC, source('static')['revision'], source=source('static')))
    deploy(large(), seconds=900)
    for app in APPS:
        deploy(small(app, label(app)))
    deploy(database(label('first')))
    fixture_tasks.stop('native-fixture-registry')
    backup('bootstrap')
    record('bootstrap', {'version': version(), 'seconds': round(time.monotonic() - began), 'containers': len(containers())})


# ----- the history of a used host -----

def records(folder):
    return [json.loads(path.read_bytes()) for path in sorted((STATE / folder).glob('*.json'))]


def store_release(document):
    body = registry.canonical(document)
    path = STATE / 'releases' / (registry.digest(body)[7:] + '.json')
    if not path.exists():
        write(path, body)
    return registry.digest(body)


def seed():
    """Fill the store with copies of real records, until it is as large as the store of a used server."""
    # The controller must not read a record that is only half written.
    stopped = rc('komizo-controller', 'stop')
    (STATE / 'reconciliations').mkdir(mode=0o700, exist_ok=True)
    release = json.loads((STATE / 'releases' / (runtime.installed(APPS[0])['release_digest'][7:] + '.json')).read_bytes())
    def another(app, text):
        value = json.loads(json.dumps(release).replace(APPS[0], app))
        revision = source(text)['revision']
        value['source']['revision'] = revision
        for check in value['workload']['readiness']:
            if 'contains' in check:
                check['contains'] = revision
        return store_release(value)
    digests = {}
    count = len(list((STATE / 'releases').glob('*.json')))
    for index in range(RELEASES - count):
        app = [RETIRED, *APPS][index % 7]
        digests.setdefault(app, []).append(another(app, 'history ' + str(index)))
    checked = ROOT / 'checked-release.json'
    shutil.copyfile(STATE / 'releases' / (digests[RETIRED][0][7:] + '.json'), checked)
    if json.loads(run([BINARY, 'release', 'validate', str(checked)]).stdout)['release_digest'] != digests[RETIRED][0]:
        raise ValueError('a copied release has another identity')
    # Operations, with their journals.
    real = [row for row in records('operations') if row['phase'] == 'ready' and row['ok']]
    deployed = next(row for row in real if row['application'] == APPS[0])
    captured = next(row for row in real if row.get('backup', {}).get('status') == 'ready')
    current = runtime.installed(DATABASE)['release_digest']
    made = {app: [] for app in [RETIRED, DATABASE, *APPS]}
    def operation(app, sample, **fields):
        identity = secrets.token_hex(16)
        value = {**sample, 'operation_id': identity, 'application': app, **fields}
        journal = STATE / 'journal' / sample['operation_id']
        target = STATE / 'journal' / identity
        target.mkdir(mode=0o700)
        for path in journal.iterdir():
            if path.is_file() and not path.name.startswith('object-'):
                body = path.read_bytes().replace(sample['operation_id'].encode(), identity.encode())
                write(target / path.name, body.replace(sample['application'].encode(), app.encode()))
        write(STATE / 'operations' / (identity + '.json'), value)
        made[app].append(identity)
        return identity
    exports = len([path for path in (STATE / 'exports').iterdir() if path.is_dir()])
    for _ in range(EXPORTS - exports):
        folder = STATE / 'exports' / secrets.token_hex(16)
        files = []
        bodies = {'snapshot.cms': secrets.token_bytes(8192), 'receipt.json': json.dumps({'format': 2, 'fill': 'x' * 400}).encode()}
        for name, body in bodies.items():
            files.append({'name': name, 'size_bytes': len(body), 'sha256': registry.digest(body)})
        identity = operation(DATABASE, captured, release_digest=current,
            backup={'status': 'ready', 'release_digest': current, 'files': files})
        folder = folder.with_name(identity)
        folder.mkdir(mode=0o700)
        for name, body in bodies.items():
            write(folder / name, body)
    failed = {'ok': False, 'phase': 'needs_reconciliation', 'reconciliation_required': True}
    for index in range(WAITING):
        operation(RETIRED, deployed, release_digest=digests[RETIRED][index], **failed)
    successful = runtime.installed(APPS[1])['operation_id']
    for index in range(RESOLVED):
        identity = operation(APPS[1], deployed, release_digest=digests[APPS[1]][index], **failed)
        write(STATE / 'reconciliations' / (identity + '.json'), registry.canonical({'resolved_by': successful}))
    index = 0
    while len(list((STATE / 'operations').glob('*.json'))) < OPERATIONS:
        app = [RETIRED, *APPS][index % 7]
        operation(app, deployed, release_digest=digests[app][index % len(digests[app])])
        index += 1
    # Removed instances: the retired application, and old previews.
    sample = runtime.installed(APPS[0])
    names = [(RETIRED, 'production')] + [(RETIRED, 'pr-' + str(number)) for number in range(1, 4)]
    number = 100
    while len(list((STATE / 'instances').glob('*.json'))) + len(names) < INSTANCES:
        names.append((APPS[number % 6], 'pr-' + str(number)))
        number += 1
    for index, (app, instance) in enumerate(names):
        write(STATE / 'instances' / (app + '--' + instance + '.json'), {**sample, 'application': app, 'instance': instance,
            'release_digest': digests[app][index % len(digests[app])], 'operation_id': made[app][index % len(made[app])],
            'desired_running': False, 'removed': True, 'expires_at': None, 'secret_snapshots': {},
            'resources': {'containers': {}, 'networks': {}, 'volumes': {}}})
    committed = [row for row in records('unit-intents') if row['phase'] == 'committed']
    for index in range(INTENTS - len(list((STATE / 'unit-intents').glob('*.json')))):
        identity = secrets.token_hex(16)
        value = {**committed[index % len(committed)], 'identity': identity, 'operation_id': secrets.token_hex(16)}
        write(STATE / 'unit-intents' / (identity + '.json'), value)
    began = time.monotonic()
    started = rc('komizo-controller', 'start')
    record('seed', {**sizes(), 'stop': stopped, 'start': started, 'ready_seconds': controller_ready(None, began, 300)})


def sizes():
    value = {name: len(list((STATE / name).iterdir())) for name in
        ['operations', 'unit-intents', 'releases', 'exports', 'instances', 'journal', 'reconciliations']}
    value['needs_reconciliation'] = sum(row['reconciliation_required'] for row in records('operations'))
    return value


# ----- observations -----

def podman(*arguments, **options):
    return run(['podman', '--remote=false', *arguments], **options)


def containers():
    """The running containers, by the facts that a restart changes."""
    names = podman('ps', '--quiet', '--no-trunc').stdout.decode().split()
    return {row['Id']: {'name': row['Name'], 'started_at': row['State']['StartedAt'], 'pid': row['State']['Pid']}
        for row in json.loads(podman('inspect', *names).stdout)} if names else {}


def rows():
    return fixture_postgres.query('SELECT value FROM evidence ORDER BY value').decode().split('\n')


def answers(app, release=None, seconds=30):
    deadline, last = time.monotonic() + seconds, None
    release = release or runtime.installed(app)['release_digest']
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen('https://' + app + '.localhost/', timeout=5) as response:
                last = response.headers.get('X-Komizo-Release')
                if last == release:
                    return
        except OSError as error:
            last = str(error)
        time.sleep(.5)
    raise ValueError(app + ' does not serve its release: ' + str(last))


def group_facts():
    base = GROUPS / 'control'
    def text(name):
        return (base / name).read_text().strip()
    stat = dict(line.split() for line in text('cpu.stat').splitlines())
    events = dict(line.split() for line in text('memory.events').splitlines())
    return {'cpu_seconds': round(int(stat['usage_usec']) / 1e6, 2), 'throttled_seconds': round(int(stat.get('throttled_usec', 0)) / 1e6, 2),
        'memory_peak_mib': round(int(text('memory.peak')) / MiB, 1) if (base / 'memory.peak').exists() else None,
        'memory_mib': round(int(text('memory.current')) / MiB, 1), 'cpu_max': text('cpu.max'),
        'memory_high': text('memory.high'), 'memory_max': text('memory.max'), 'oom_kills': int(events.get('oom_kill', 0))}


def files():
    """Every file that Core owns, by its bytes, to see what a version writes."""
    result = {}
    for top in [STATE, Path('/etc/komizo'), Path('/etc/komizo-proxy'), Path('/etc/init.d'), Path('/etc/apparmor.d')]:
        for path in top.rglob('*'):
            try:
                if path.is_file() and not path.is_symlink():
                    result[str(path)] = hashlib.sha256(path.read_bytes()).hexdigest()
            except FileNotFoundError:
                pass
    return result


def changes(before, after):
    def short(paths):
        return sorted(paths)[:40] + (['and ' + str(len(paths) - 40) + ' more'] if len(paths) > 40 else [])
    return {'added': short([path for path in after if path not in before]), 'removed': short([path for path in before if path not in after]),
        'changed': short([path for path in after if path in before and before[path] != after[path]])}


def healthy(app, service, since):
    """The controller ran the health check of this service again after `since`."""
    name = runtime.installed(app)['resources']['containers'][service]['name']
    began = time.monotonic()
    while time.monotonic() - began < 120:
        health = json.loads(podman('inspect', name).stdout)[0]['State']['Health']
        last = (health.get('Log') or [{}])[-1].get('Start', '')
        if last[:19] > time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(since)) and health['Status'] == 'healthy':
            return round(time.monotonic() - began, 1)
        time.sleep(1)
    raise ValueError('no health check of ' + app + '/' + service + ' after the change: ' + json.dumps(health)[-800:])


def comes_back(app, service, seconds=180):
    """Kill one service and wait until Core starts it again."""
    record = runtime.installed(app)['resources']['containers'][service]
    before = runtime.container(record)['State']
    os.kill(before['Pid'], signal.SIGKILL)
    began = time.monotonic()
    while time.monotonic() - began < seconds:
        state = runtime.container(record)['State']
        if state['Running'] and state['StartedAt'] != before['StartedAt']:
            answers(app)
            return round(time.monotonic() - began, 1)
        time.sleep(.2)
    raise ValueError('Core did not start ' + app + '/' + service + ' again')


def unresolved():
    result = run([BINARY, 'operations', '--application', DATABASE, '--unresolved'])
    return json.loads(result.stdout)


def status():
    result = run([BINARY, 'status'], ok=False, timeout=120)
    return {'code': result.returncode, 'stderr': result.stderr.decode(errors='replace')[-400:]}


def backup_failure(result):
    """Keep the operation identity and closed diagnostic fields for the synthetic backup."""
    operation_id = result.get('operation_id')
    phase = result.get('phase')
    unresolved = result.get('reconciliation_required')
    detail = {'phase': phase if phase in ('jobs', 'failed', 'needs_reconciliation', 'ready') else None,
        'reconciliation_required': unresolved if type(unresolved) is bool else None,
        'operation_evidence_available': False}
    if not isinstance(operation_id, str) or not re.fullmatch(r'[0-9a-f]{32}', operation_id):
        return detail
    detail['operation_id'] = operation_id
    try:
        reply = run([BINARY, 'operation', 'show', operation_id], ok=False, timeout=5)
        if reply.returncode or len(reply.stdout) > 64 * 1024:
            return detail
        evidence = json.loads(reply.stdout)
    except (OSError, ValueError, subprocess.SubprocessError):
        return detail
    if (not isinstance(evidence, dict) or evidence.get('kind') != 'komizo.operation-evidence'
            or evidence.get('operation_id') != operation_id):
        return detail
    operation, admission = evidence.get('operation'), evidence.get('admission')
    if (not isinstance(operation, dict) or operation.get('application') != DATABASE
            or not isinstance(admission, dict) or admission.get('action') != 'backup'):
        return detail
    detail['operation_evidence_available'] = True
    failure = evidence.get('failure')
    if isinstance(failure, dict) and failure.get('operation_id') == operation_id:
        reason = failure.get('reason')
        if reason in ('deadline_exceeded', 'task_failed', 'unclassified', 'disk_reserve', 'capacity',
                'startup', 'instance_needs_reconciliation', 'active_operation', 'target_changed', 'secret_missing'):
            detail['reason'] = reason
        facts = failure.get('facts')
        if isinstance(facts, dict):
            for key in ('exit_code', 'signal'):
                value = facts.get(key)
                if type(value) is int and 0 <= value <= 255:
                    detail[key] = value
    return detail


def backup(stage, position='first'):
    """One complete backup, with both files read back through the owner's export."""
    release = runtime.installed(DATABASE)['release_digest']
    began = time.monotonic()
    result = runtime.submit(runtime.request(DATABASE, 'backup', release, timeout_seconds=300))
    if not result.get('ok') or result.get('backup', {}).get('status') != 'ready':
        record('backup failure', {'stage': stage, 'position': position, 'at': time.time(),
            'seconds': round(time.monotonic() - began, 1), **backup_failure(result)})
        raise ValueError('synthetic backup failed')
    pair = {item['name']: fixture_backup.export(DATABASE, release, result['operation_id'], item) for item in result['backup']['files']}
    if json.loads(pair['receipt.json'])['ciphertext_sha256'] != hashlib.sha256(pair['snapshot.cms']).hexdigest():
        raise ValueError('the backup and its receipt do not belong together')
    return round(time.monotonic() - began, 1)


def block():
    """Let a backup end so that Core cannot prove that it left nothing behind."""
    program = (b'#!/usr/bin/python3\nimport json, pathlib, sys\nrequest = json.load(sys.stdin)\n'
        b"(pathlib.Path(request['output_directory']) / 'foreign').write_text('x')\nsys.exit(3)\n")
    path, saved = ROOT / 'capture-foreign.py', Path('/etc/komizo/apps/' + DATABASE + '.json')
    write(path, program, 0o700)
    before = saved.read_bytes()
    try:
        write(saved, {**json.loads(before), 'backup': backup_policy(path)})
        result = runtime.submit(runtime.request(DATABASE, 'backup', runtime.installed(DATABASE)['release_digest']))
    finally:
        write(saved, before)
    if result.get('phase') != 'needs_reconciliation':
        raise ValueError('the backup does not wait for its owner: ' + json.dumps(result))
    update(lambda current: current.__setitem__('blocked', result['operation_id']))
    record('block ' + version(), {'operation': result['operation_id']})


# ----- the exchange of the program -----

def controller_ready(old, began, seconds):
    while time.monotonic() - began < seconds:
        try:
            if service_pid('komizo-controller') != old:
                body = runtime.submit(runtime.request(STATIC, 'inspect'))
                if body.get('kind') == 'komizo.instance':
                    return round(time.monotonic() - began, 1)
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
        time.sleep(.5)
    raise ValueError('the controller is not ready: ' + json.dumps(services()) + log())


def services():
    value = {}
    for name in SERVICES:
        value[name] = run(['rc-service', name, 'status'], ok=False).stdout.decode(errors='replace').strip()
    return value


def log():
    return run(['tail', '-n', '40', '/var/log/messages'], ok=False).stdout.decode(errors='replace')[-6000:]


def rc(name, verb):
    """The service command alone. It has its own limit of 120 seconds, so this one is longer."""
    began = time.monotonic()
    result = run(['rc-service', name, verb], ok=False, timeout=300)
    return {'command': 'rc-service ' + name + ' ' + verb, 'code': result.returncode, 'seconds': round(time.monotonic() - began, 1),
        'output': (result.stdout + result.stderr).decode(errors='replace')[-1500:]}


TOOL = Path('/root/replace-core')


def tool(command, *arguments, passes=True):
    """The commands that a person uses on a real host."""
    began = time.monotonic()
    result = run(['sh', str(TOOL / 'replace-core.sh'), command, *map(str, arguments)], ok=False, timeout=600)
    value = {'command': command, 'code': result.returncode, 'seconds': round(time.monotonic() - began, 1),
        'output': (result.stdout + result.stderr).decode(errors='replace')[-2500:].split('\n')}
    if (result.returncode == 0) is not passes or passes is not any(line == 'result: passed' for line in value['output']):
        raise ValueError('replace-core.sh did not end as expected: ' + json.dumps(value))
    return value


def program(name):
    return TOOL / ('komizo-box-' + name)


def proxy_timestamps():
    """Read guest wall-clock times for proxy publication files without opening them."""
    files = {'config_mtime': Path('/etc/komizo-proxy/Caddyfile'),
        'staged_mtime': STATE / 'proxy-staged.caddy', 'loaded_mtime': STATE / 'proxy-loaded.json'}
    times = {'sampled_at': time.time()}
    for name, path in files.items():
        try:
            times[name] = path.stat().st_mtime
        except OSError:
            times[name] = None
    return times


def swap(name, title):
    """Replace the program, restart `komizo-dns`, then restart `komizo-controller`."""
    before = {'version': version(), 'containers': containers(), 'files': files(), 'group': group_facts()}
    checked = tool('check', program(name))
    proxy_before = proxy_timestamps()
    old = service_pid('komizo-controller')
    since = time.time()
    began = time.monotonic()
    value = {'from': before['version'], 'steps': [checked, tool('swap', program(name))]}
    value.update(to=version(), ready_seconds=controller_ready(old, began, 300))
    proxy_ready = proxy_timestamps()
    value['steps'].append(tool('after'))
    value['proxy_timestamps'] = {'before': proxy_before, 'controller_ready': proxy_ready, 'after': proxy_timestamps()}
    after = {'containers': containers(), 'group': group_facts()}
    value.update(services=services(), containers=len(after['containers']), same_containers=after['containers'] == before['containers'],
        group=after['group'], group_before=before['group'], seconds_until_health_check=healthy(APPS[0], 'api', since),
        files=changes(before['files'], files()), sizes=sizes())
    update(lambda current: current.__setitem__('swapped', time.time()))
    record('swap ' + title, value)
    if not value['same_containers']:
        raise ValueError('the change of the program was not clean: ' + json.dumps(value)[:3000])


# ----- the checks after each exchange -----

def checks(title):
    value = {'version': version(), 'status': status()}
    current = json.loads(REPORT.read_bytes())
    waiting, since = current.get('blocked'), current.get('swapped', 0)
    if waiting:
        listed = json.dumps(unresolved())
        if waiting not in listed:
            raise ValueError('the waiting backup is not listed: ' + listed[:2000])
        refused = runtime.submit(runtime.request(DATABASE, 'backup', runtime.installed(DATABASE)['release_digest']))
        if refused.get('kind') != 'komizo.error':
            raise ValueError('a waiting backup admitted another one: ' + json.dumps(refused))
        value['refusal'] = refused
    for app in [STATIC, FILES, DATABASE, *APPS]:
        answers(app)
    value['health check seconds'] = {app: healthy(app, 'api', since) for app in APPS}
    value['restart seconds'] = {app: comes_back(app, 'api') for app in APPS[:2]}
    name = registry_up()
    try:
        began = time.monotonic()
        deploy(small(APPS[2], label(APPS[2])))
        value['deployment seconds'] = round(time.monotonic() - began, 1)
        if waiting:
            began = time.monotonic()
            result = runtime.submit(runtime.request(DATABASE, 'recover', runtime.installed(DATABASE)['release_digest'],
                operation=waiting, timeout_seconds=300))
            if not result.get('ok') or waiting in json.dumps(unresolved()):
                raise ValueError('recover failed: ' + json.dumps(result))
            value['recover seconds'] = round(time.monotonic() - began, 1)
            update(lambda current: current.pop('blocked'))
        kept = rows()
        value['backup seconds'] = backup(title)
        value['database restart seconds'] = {service: comes_back(DATABASE, service) for service in ['api', 'postgres']}
        text, began = label('row'), time.monotonic()
        deploy(database(text))
        value['database deployment seconds'] = round(time.monotonic() - began, 1)
        if sorted([*kept, text]) != sorted(rows()):
            raise ValueError('the rows of the database changed: ' + json.dumps([kept, rows()]))
        value['second backup seconds'] = backup(title, 'second')
    finally:
        fixture_tasks.stop(name)
    value.update(group=group_facts(), services=services(), sizes=sizes())
    record('checks ' + title, value)
    if value['group']['oom_kills']:
        raise ValueError('the kernel killed a process of the control group')


# ----- the controller does not start -----

def group_members():
    path = GROUPS / 'control/controller'
    return [Path('/proc', line, 'cmdline').read_bytes().replace(b'\0', b' ').decode(errors='replace')[:120]
        for item in path.rglob('cgroup.procs') for line in item.read_text().split() if Path('/proc', line).exists()]


def interrupted():
    """Somebody stops `rc-service` before the controller is ready."""
    checked = tool('check', program('new'))
    before, old = containers(), service_pid('komizo-controller')
    proxy_before = proxy_timestamps()
    result = subprocess.run(['timeout', '-s', 'INT', '4', 'rc-service', 'komizo-controller', 'restart'], capture_output=True, timeout=120)
    value = {'code': result.returncode, 'output': (result.stdout + result.stderr).decode(errors='replace')[-1500:],
        'services at once': services(), 'group at once': group_members()}
    time.sleep(90)
    value['services after 90 seconds'], value['group after 90 seconds'] = services(), group_members()
    began = time.monotonic()
    value['repair'] = [checked, tool('swap', program('new'))]
    value['ready_seconds'] = controller_ready(old, began, 300)
    proxy_ready = proxy_timestamps()
    value['repair'].append(tool('after'))
    value['proxy_timestamps'] = {'before': proxy_before, 'controller_ready': proxy_ready, 'after': proxy_timestamps()}
    value['services'], value['same_containers'] = services(), containers() == before
    record('interrupted restart', value)
    if not value['same_containers']:
        raise ValueError('the repair was not clean')


def refused():
    """The new controller refuses to start. Go back to the old version."""
    before, controller = containers(), service_pid('komizo-controller')
    checked = tool('check', program('new'))
    # Any fault that stops the start will do; the way back is the same.
    config, away = Path('/etc/komizo/proxy.json'), ROOT / 'proxy.json.away'
    proxy_before = proxy_timestamps()
    shutil.move(config, away)
    value = {'version': version(), 'checked': checked, 'swap': tool('swap', program('new'), passes=False)}
    proxy_refused = proxy_timestamps()
    value.update(services=services(), group=group_members(), log=log())
    for app in [STATIC, FILES, DATABASE, *APPS]:
        answers(app)
    shutil.move(away, config)
    began = time.monotonic()
    # `check` kept the program that was installed first.
    value['repair'] = [tool('swap', TOOL / 'komizo-box-before')]
    value['ready_seconds'] = controller_ready(controller, began, 300)
    proxy_ready = proxy_timestamps()
    value['repair'].append(tool('after'))
    value['proxy_timestamps'] = {'before': proxy_before, 'refused': proxy_refused,
        'controller_ready': proxy_ready, 'after': proxy_timestamps()}
    value.update(after=version(), services_after=services(), same_containers=containers() == before)
    record('refused start', value)
    if not value['same_containers']:
        raise ValueError('the way back was not clean')


def evidence():
    print(json.dumps(json.loads(REPORT.read_bytes()), sort_keys=True))


if __name__ == '__main__':
    {'bootstrap': bootstrap, 'seed': seed, 'block': block, 'swap': swap, 'checks': checks, 'interrupted': interrupted,
     'refused': refused, 'evidence': evidence}[sys.argv[1]](*sys.argv[2:])

#!/usr/bin/env python3
"""Upgrade and roll back released Komizo Core on a disposable guest that runs applications.

The driver outside the guest (native_host_upgrade.py) runs one stage at a time.
Every stage appends its observations to upgrade-report.json. A stage that needs
traffic from outside the guest asks for it as one JSON line on stdout and reads
the answer as one JSON line on stdin.

All names are synthetic fixtures. Nothing here reads owner data.
"""
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import time

from acceptance import ROOT, BINARY, MiB, run, write, capacity, service_pid
import fixture_registry as registry
import fixture_runtime as runtime
import fixture_tasks
import fixture_postgres
import fixture_backup
import fixture_udp

REPORT = ROOT / 'upgrade-report.json'
STATIC = 'staticbox'
DATABASE = 'pgbox'
UDP = 'udpbox'
SERVICES = ('komizo-controller', 'komizo-proxy', 'komizo-dns', 'komizo-expiry')
UDP_PORT = fixture_udp.PRODUCTION
UDP_PREVIEW = 'pr-51'
UDP_PREVIEW_PORT = fixture_udp.POOL[0]
# The files whose bytes show what an upgrade or rollback changed on the host.
WATCHED = ['/var/lib/komizo', '/etc/komizo', '/etc/komizo-proxy', '/etc/init.d', '/etc/apparmor.d',
    '/etc/containers', '/etc/ssh/sshd_config.d', '/etc/ssh/komizo-submit', '/usr/local/libexec', '/usr/local/bin',
    '/etc/sysctl.d', '/etc/conf.d', '/etc/ufw']
BEFORE_RULES = Path('/etc/ufw/before.rules')
MARKER = 'Komizo public UDP forward'


def report():
    return json.loads(REPORT.read_bytes()) if REPORT.exists() else {'kind': 'komizo.upgrade-trial', 'version': 1, 'stages': {}}


def record(stage, value):
    current = report()
    current['stages'][stage] = value
    write(REPORT, current)


def note(message):
    print(time.strftime('%H:%M:%S ') + message, file=sys.stderr, flush=True)


def ask(**request):
    print(json.dumps(request), flush=True)
    line = sys.stdin.readline()
    if not line:
        raise ValueError('the outside driver disappeared')
    return json.loads(line)


def revision(label):
    return hashlib.sha1(('komizo-upgrade-trial ' + label).encode()).hexdigest()


def source(label):
    base = fixture_postgres.source()
    return {'repository': base['repository'], 'repository_id': base['repository_id'], 'revision': revision(label)}


def version():
    return run([BINARY, 'version']).stdout.decode(errors='replace').strip()


# ----- host setup, as the v0.6.13 README describes it, behind UFW -----

SAME_BRIDGE = ('# BEGIN same-bridge container traffic\n'
    '-A {chain} -i podman+ -o podman+ -m physdev --physdev-is-bridged -j ACCEPT\n'
    '# END same-bridge container traffic\n')


def insert_before_commit(path, block):
    lines = path.read_text().splitlines(keepends=True)
    index = max(i for i, line in enumerate(lines) if line.strip() == 'COMMIT')
    path.write_text(''.join(lines[:index]) + block + ''.join(lines[index:]))


def firewall():
    """An owner's UFW firewall: deny incoming and routed traffic, allow container DNS, egress and same-bridge traffic."""
    installed = run(['apk', 'add', '--no-interactive', 'ufw'], ok=False, timeout=180)
    if installed.returncode:
        raise ValueError('ufw could not be installed: ' + installed.stderr.decode(errors='replace')[-1024:])
    device, address = fixture_udp.uplink()
    steps = [['ufw', 'default', 'deny', 'incoming'], ['ufw', 'default', 'allow', 'outgoing'],
        ['ufw', 'default', 'deny', 'routed'], ['ufw', 'allow', '22/tcp'],
        ['ufw', 'allow', '80/tcp', 'comment', 'HTTP'], ['ufw', 'allow', '443/tcp', 'comment', 'HTTPS'],
        ['ufw', 'allow', 'in', 'on', 'podman+', 'to', 'any', 'port', '53', 'proto', 'udp', 'comment', 'container DNS'],
        ['ufw', 'allow', 'in', 'on', 'podman+', 'to', 'any', 'port', '53', 'proto', 'tcp', 'comment', 'container DNS'],
        ['ufw', 'route', 'allow', 'in', 'on', 'podman+', 'out', 'on', device, 'comment', 'container egress']]
    results = []
    for step in steps:
        value = run(step, ok=False)
        results.append({'command': ' '.join(step), 'code': value.returncode,
            'output': (value.stdout + value.stderr).decode(errors='replace')[-512:]})
        if value.returncode:
            raise ValueError('ufw setup failed: ' + json.dumps(results[-1]))
    insert_before_commit(BEFORE_RULES, SAME_BRIDGE.format(chain='ufw-before-forward'))
    insert_before_commit(Path('/etc/ufw/before6.rules'), SAME_BRIDGE.format(chain='ufw6-before-forward'))
    run(['ufw', '--force', 'enable'], timeout=60)
    run(['rc-update', 'add', 'ufw', 'default'], ok=False)
    status = run(['ufw', 'status', 'verbose']).stdout.decode(errors='replace')
    return {'device': device, 'address': address, 'steps': results, 'status': status,
        'package': run(['apk', 'info', '--installed', '-v', 'ufw']).stdout.decode().strip(),
        'iptables': run(['iptables', '--version']).stdout.decode().strip(),
        'ip_forward': Path('/proc/sys/net/ipv4/ip_forward').read_text().strip(),
        'br_netfilter': Path('/sys/module/br_netfilter').exists(),
        'tables': run(['nft', 'list', 'tables'], ok=False).stdout.decode(errors='replace')}


def policy(app, *, cpu, memory, pids, backup=None):
    value = runtime.host_policy(app)
    value['limits'] = runtime.limits(memory, cpu, pids)
    if backup is not None:
        value['backup'] = backup
    write('/etc/komizo/apps/' + app + '.json', value)
    return value


def static_policy():
    value = policy(STATIC, cpu=50, memory=32, pids=16)
    # Previews of the static application exercise the preview path cheaply.
    value['previews'] = {'environment': 'preview', 'hostname_suffix': 'preview.localhost', 'max_instances': 1,
        'max_ttl_seconds': 1800, 'limits': runtime.limits(16, 50, 16),
        'readiness': [{'url': 'https://{instance}.preview.localhost/', 'status': 200}]}
    write('/etc/komizo/apps/' + STATIC + '.json', value)


def backup_policy():
    program = ROOT / 'capture-pgbox.bundle'
    return {'program': str(program), 'sha256': registry.digest(program.read_bytes()), 'timeout_seconds': 60,
        'max_export_bytes': 1 << 20, 'services': ['postgres']}


def database_policy():
    value = policy(DATABASE, cpu=400, memory=192, pids=128, backup=backup_policy())
    value['max_image_bytes'] = 768 * MiB
    alias = Path('/etc/komizo/pgbox-owner.env')
    write(alias, ('PGUSER=fixture\nPGPASSWORD=' + secrets.token_hex(24) + '\n').encode())
    value['secrets'] = {'postgres-owner': {'path': str(alias), 'services': ['postgres'], 'jobs': ['initialize'],
        'environment_file': True, 'mount': False, 'generation': 'a' * 32}}
    write('/etc/komizo/apps/' + DATABASE + '.json', value)


def postgres_artifact():
    """The pinned PostgreSQL image, once, under the first release's source labels."""
    saved = ROOT / 'postgres-artifact.json'
    if saved.exists():
        return tuple(json.loads(saved.read_bytes()))
    artifact, user = fixture_postgres.postgres_artifact()
    write(saved, [artifact, user])
    return artifact, user


def database_release(label):
    """The fixture's PostgreSQL application: a database volume, a job, an API."""
    artifact, user = postgres_artifact()
    identity = source(label)
    document = runtime.release(DATABASE, identity['revision'], dynamic=True, graph=False, source=identity)
    document['artifacts']['postgres'] = artifact
    workload = document['workload']
    workload['volumes'] = {'postgres-data': {}}
    workload['services']['postgres'] = {'artifact': 'postgres', 'user': user, 'limits': runtime.limits(128, 200, 64),
        'networks': ['app'], 'environment_files': ['postgres-owner'], 'environment': {'PGDATA': '/data/pg'},
        'volumes': [{'name': 'postgres-data', 'target': '/data'}],
        'tmpfs': {'/tmp': {'size_bytes': 16 * MiB, 'mode': 0o1777}},
        'command': ['sh', '-ec', 'if [ ! -e "$PGDATA/PG_VERSION" ]; then printf %s "$PGPASSWORD" > /tmp/owner-password; initdb -D "$PGDATA" -U "$PGUSER" --pwfile=/tmp/owner-password --auth-local=trust --auth-host=scram-sha-256; rm /tmp/owner-password; printf "host all all 0.0.0.0/0 scram-sha-256\\n" >> "$PGDATA/pg_hba.conf"; fi; exec postgres -D "$PGDATA" -h 0.0.0.0 "$@"',
            'postgres', '-c', 'unix_socket_directories=/tmp,@/komizo-capture', '-c', 'shared_buffers=8MB', '-c', 'max_connections=8', '-c', 'max_locks_per_transaction=16'],
        'health': {'command': ['pg_isready', '-h', '127.0.0.1', '-U', 'fixture', '-d', 'postgres'], 'interval_seconds': 2,
            'timeout_seconds': 2, 'retries': 30, 'start_period_seconds': 30}}
    # Only the first release creates the table; later ones count their starts.
    workload['jobs'] = {'initialize': {'artifact': 'postgres', 'user': user, 'limits': runtime.limits(32, 100, 32),
        'networks': ['app'], 'environment_files': ['postgres-owner'], 'needs': {'postgres': 'healthy'}, 'timeout_seconds': 45,
        'command': ['psql', '-h', 'postgres', '-U', 'fixture', '-d', 'postgres', '--no-psqlrc', '--set=ON_ERROR_STOP=1',
            '--command', "CREATE TABLE IF NOT EXISTS evidence(value text NOT NULL); INSERT INTO evidence VALUES ('" + label + "');"]}}
    workload['services']['api']['needs'] = {'initialize': 'completed'}
    workload['services']['api']['limits'] = runtime.limits(32, 100, 32)
    return document


PROBE = 'probebox'
PROBE_JOB = ('/bin/busybox nslookup db > /data/dns 2>&1; echo $? > /data/dns-code; '
    '/bin/busybox wget -q -T 5 -O- http://db:8080/ > /data/tcp 2>&1; echo $? > /data/tcp-code; true')


def probe(label):
    """Deploy a small application whose job resolves and reaches another service."""
    document = runtime.release(PROBE, revision('probe-' + label), dynamic=True, job_command=PROBE_JOB)
    for value in [*document['workload']['services'].values(), *document['workload']['jobs'].values()]:
        value['limits'] = runtime.limits(16, 20, 12)
    _, receipt = runtime.deploy(document, seconds=180)
    volume = runtime.installed(PROBE)['resources']['volumes']['data']['name']
    mount = Path(run(['podman', '--remote=false', 'volume', 'inspect', volume, '--format={{.Mountpoint}}']).stdout.decode().strip())
    def read(name):
        path = mount / name
        return path.read_text(errors='replace')[-512:].strip() if path.exists() else None
    return {'receipt_ok': receipt.get('ok'), 'phase': receipt.get('phase'), 'dns_code': read('dns-code'),
        'dns': read('dns'), 'tcp_code': read('tcp-code'), 'tcp': read('tcp'), 'blocked': blocked()}


def blocked():
    lines = run(['dmesg'], ok=False).stdout.decode(errors='replace').splitlines()
    return [line[-400:] for line in lines if 'UFW BLOCK' in line][-20:]


def firewall_probe():
    """Find what container traffic the owner's UFW policy lets through, and what it needs."""
    policy(PROBE, cpu=60, memory=48, pids=36)
    attempts = [{'rules': [], **probe('1')}]
    added = []
    last = attempts[-1]
    if last['dns_code'] != '0':
        added.append(['ufw', 'allow', 'in', 'on', 'podman+', 'to', 'any', 'port', '53', 'proto', 'udp'])
    if last['tcp_code'] != '0':
        added.append(['ufw', 'route', 'allow', 'in', 'on', 'podman+', 'out', 'on', 'podman+'])
    if added:
        for rule in added:
            run(rule)
        attempts.append({'rules': [' '.join(rule) for rule in added], **probe('2')})
    installed = runtime.installed(PROBE)
    stopped = runtime.submit(runtime.request(PROBE, 'stop', installed['release_digest']))
    selection = {logical: volume['id'] for logical, volume in runtime.installed(PROBE)['resources']['volumes'].items()}
    removed = runtime.submit(runtime.request(PROBE, 'remove', installed['release_digest'], remove_volumes=selection))
    if removed.get('ok'):
        Path('/etc/komizo/apps/' + PROBE + '.json').unlink()
    value = {'attempts': attempts, 'stopped': stopped, 'removed': removed, 'status': run(['ufw', 'status', 'verbose']).stdout.decode(errors='replace')}
    record('firewall probe', value)
    note('firewall probe: ' + json.dumps([{k: a[k] for k in ['rules', 'dns_code', 'tcp_code', 'phase']} for a in attempts]))
    final = attempts[-1]
    if final['dns_code'] != '0' or final['tcp_code'] != '0':
        raise ValueError('containers cannot resolve or reach each other behind UFW: ' + json.dumps(value)[:4096])


def rows():
    return fixture_postgres.query('SELECT value FROM evidence ORDER BY value').decode().split('\n')


def bootstrap():
    """Install released Core as the v0.6.13 README says, then deploy two applications."""
    started = time.monotonic()
    observed = {'version': version(), 'firewall': firewall()}
    directory = Path('/etc/komizo')
    directory.mkdir(mode=0o700, exist_ok=True)
    write(directory / 'capacity.json', capacity())
    write(directory / 'proxy.json', {'kind': 'komizo.proxy', 'version': 1, 'trusted_proxies': []})
    write(directory / 'preview-tls.json', {'kind': 'komizo.preview-tls', 'version': 1,
        'domains': [{'registered_domain': 'example.net', 'max_new_names_per_seven_days': 10}]})
    run([BINARY, 'install', '--authorized-keys', str(ROOT / 'submission.pub')], timeout=240)
    observed['install_seconds'] = time.monotonic() - started
    with Path('/etc/hosts').open('a') as output:
        output.write('127.0.0.1 ' + DATABASE + '.localhost ' + UDP + '.localhost ' + PROBE + '.localhost\n')
    runtime.setup_registry()
    static_policy()
    database_policy()
    _, static = runtime.deploy(runtime.release(STATIC, revision('static-1')))
    if not static.get('ok') or static.get('phase') != 'ready':
        raise ValueError('static release failed: ' + json.dumps(static))
    firewall_probe()
    _, database = runtime.deploy(database_release('first'), seconds=240)
    if not database.get('ok') or database.get('phase') != 'ready':
        fixture_postgres.diagnostic()
        raise ValueError('database release failed: ' + json.dumps(database))
    runtime.fetch(DATABASE, database['release_digest'])
    fixture_tasks.stop('native-fixture-registry')
    observed.update({'static': static['release_digest'], 'database': database['release_digest'], 'rows': rows(),
        'seconds': time.monotonic() - started})
    record('bootstrap', observed)


# ----- observations -----

def files():
    """The SHA-256 of every regular file under the watched paths."""
    result = {}
    for top in WATCHED:
        base = Path(top)
        if not base.exists():
            continue
        for path in sorted([base, *base.rglob('*')] if base.is_dir() else [base]):
            try:
                metadata = path.lstat()
            except FileNotFoundError:
                continue
            if path.is_symlink():
                result[str(path)] = 'link:' + os.readlink(path)
            elif path.is_file():
                result[str(path)] = hashlib.sha256(path.read_bytes()).hexdigest() + ' ' + oct(metadata.st_mode & 0o7777)
            elif path.is_dir():
                result[str(path)] = 'dir ' + oct(metadata.st_mode & 0o7777)
    return result


def services():
    value = {}
    for name in SERVICES:
        status = run(['rc-service', name, 'status'], ok=False)
        entry = {'status': status.stdout.decode(errors='replace').strip()}
        try:
            pid = service_pid(name)
            entry['pid'] = pid
            entry['exe'] = os.readlink('/proc/' + str(pid) + '/exe')
            entry['started_ticks'] = int(Path('/proc', str(pid), 'stat').read_text().rsplit(')', 1)[1].split()[19])
        except (OSError, ValueError) as error:
            entry['error'] = str(error)[:256]
        value[name] = entry
    return value


def containers(app):
    record_path = Path('/var/lib/komizo/instances/' + app + '--production.json')
    if not record_path.exists():
        return {}
    value = {}
    for service, resource in json.loads(record_path.read_bytes())['resources']['containers'].items():
        observed = run(['podman', '--remote=false', 'container', 'inspect', resource['name']], ok=False)
        if observed.returncode:
            value[service] = {'name': resource['name'], 'exists': False}
            continue
        state = json.loads(observed.stdout)[0]
        value[service] = {'name': resource['name'], 'id': state['Id'], 'running': state['State']['Running'],
            'started_at': state['State']['StartedAt'], 'pid': state['State']['Pid'],
            'restarts': state.get('RestartCount')}
    return value


def inspect(app):
    return runtime.submit(runtime.request(app, 'inspect'))


def snapshot(name):
    apps = [app for app in (STATIC, DATABASE, UDP) if Path('/var/lib/komizo/instances/' + app + '--production.json').exists()]
    status = run([BINARY, 'status'], ok=False)
    value = {'at': time.time(), 'version': version(), 'services': services(),
        'status': json.loads(status.stdout) if status.returncode == 0 else {'error': status.stderr.decode(errors='replace')[-1024:]},
        'inspect': {app: inspect(app) for app in apps}, 'containers': {app: containers(app) for app in apps},
        'files': files(), 'policy_check': policy_check()}
    if DATABASE in apps:
        try:
            value['rows'] = rows()
        except ValueError as error:
            value['rows'] = {'error': str(error)[:512]}
    write(ROOT / ('snapshot-' + name + '.json'), value)
    current = report()
    current.setdefault('snapshots', []).append(name)
    write(REPORT, current)
    note('snapshot ' + name + ' at ' + value['version'])


def policy_check():
    """v0.9.0 checks a host's policy files together; v0.6.13 has no such command."""
    paths = sorted(str(path) for path in Path('/etc/komizo/apps').glob('*.json'))
    result = run([BINARY, 'policy', 'check', *paths], ok=False)
    return {'code': result.returncode, 'stdout': result.stdout.decode(errors='replace')[-2048:],
        'stderr': result.stderr.decode(errors='replace')[-1024:]}


def stable(value):
    """Drop the fields that change with time alone."""
    if isinstance(value, dict):
        return {key: stable(item) for key, item in value.items() if key not in {'observed_at', 'now', 'checked_at', 'uptime_seconds'}}
    if isinstance(value, list):
        return [stable(item) for item in value]
    return value


def differences(left, right, path=''):
    if isinstance(left, dict) and isinstance(right, dict):
        found = []
        for key in sorted(set(left) | set(right)):
            if key not in left:
                found.append({'path': path + '/' + key, 'added': right[key]})
            elif key not in right:
                found.append({'path': path + '/' + key, 'removed': left[key]})
            else:
                found.extend(differences(left[key], right[key], path + '/' + key))
        return found
    return [] if left == right else [{'path': path, 'before': left, 'after': right}]


def compare(first, second):
    before = json.loads((ROOT / ('snapshot-' + first + '.json')).read_bytes())
    after = json.loads((ROOT / ('snapshot-' + second + '.json')).read_bytes())
    changed = {
        'status': differences(stable(before['status']), stable(after['status'])),
        'inspect': differences(stable(before['inspect']), stable(after['inspect'])),
        'containers': differences(before['containers'], after['containers']),
        'files': differences(before['files'], after['files']),
        'rows': [before.get('rows'), after.get('rows')],
    }
    record('compare ' + first + ' ' + second, changed)
    note('compare ' + first + ' -> ' + second + ': status ' + str(len(changed['status'])) + ', inspect '
        + str(len(changed['inspect'])) + ', containers ' + str(len(changed['containers'])) + ', files ' + str(len(changed['files'])))


# ----- upgrade and rollback -----

def listener_ready(pid):
    """The new controller answers on its socket."""
    if service_pid('komizo-controller') != pid:
        return False
    probe = runtime.submit(runtime.request(STATIC, 'inspect'))
    return probe.get('kind') == 'komizo.instance'


def dns_query(name, server, timeout=2.0):
    """One A query over UDP; True when the server answers with at least one record."""
    import socket, struct
    ident = os.getpid() & 0xffff
    question = b''.join(bytes([len(part)]) + part.encode() for part in name.split('.')) + b'\0' + struct.pack('>HH', 1, 1)
    packet = struct.pack('>HHHHHH', ident, 0x0100, 1, 0, 0, 0) + question
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(packet, (server, 53))
        reply, _ = sock.recvfrom(4096)
    flags, answers = struct.unpack('>H', reply[2:4])[0], struct.unpack('>H', reply[6:8])[0]
    return reply[:2] == packet[:2] and flags & 0xf == 0 and answers > 0


class DnsProbe:
    """Resolve one service's name from inside another's network namespace once a second."""
    def __init__(self, app, source, target, output):
        self.output, self.child = Path(output), None
        pid = containers(app).get(source, {}).get('pid')
        resolv = Path('/proc/' + str(pid) + '/root/etc/resolv.conf').read_text() if pid else ''
        servers = [line.split()[1] for line in resolv.splitlines() if line.startswith('nameserver ')]
        searches = [word for line in resolv.splitlines() if line.startswith('search ') for word in line.split()[1:]]
        self.pid, self.server = pid, servers[0] if servers else None
        self.name = target + ('.' + searches[0] if searches else '')

    def __enter__(self):
        if self.pid is None or self.server is None:
            return self
        self.output.unlink(missing_ok=True)
        self.child = os.fork()
        if self.child == 0:
            try:
                import ctypes
                libc = ctypes.CDLL(None, use_errno=True)
                libc.prctl(1, 9)  # PR_SET_PDEATHSIG: never outlive the stage
                with open('/proc/' + str(self.pid) + '/ns/net') as namespace:
                    if libc.setns(namespace.fileno(), 0x40000000) != 0:
                        raise OSError(ctypes.get_errno(), 'setns')
                with self.output.open('a') as rows:
                    due = time.monotonic()
                    while True:
                        began = time.time()
                        try:
                            ok, error = dns_query(self.name, self.server), None
                        except OSError as failure:
                            ok, error = False, str(failure)[:120]
                        rows.write(json.dumps({'at': round(began, 3), 'ok': ok, 'error': error}) + '\n')
                        rows.flush()
                        due += 1
                        time.sleep(max(0, due - time.monotonic()))
            finally:
                os._exit(0)
        return self

    def __exit__(self, *_):
        if self.child:
            os.kill(self.child, 9)
            os.waitpid(self.child, 0)

    def summary(self):
        rows = [json.loads(line) for line in self.output.read_text().splitlines()] if self.output.exists() else []
        failed = [row for row in rows if not row['ok']]
        return {'name': self.name, 'server': self.server, 'queries': len(rows), 'failed': len(failed),
            'failed_span_seconds': round(failed[-1]['at'] - failed[0]['at'] + 1, 3) if failed else 0,
            'failures': failed[:60], 'first': rows[0]['at'] if rows else None, 'last': rows[-1]['at'] if rows else None}


def restart_service(name, timeout=90):
    """Restart one OpenRC service; a supervisor that gave up is stopped and zapped first."""
    began, started = time.monotonic(), round(time.time(), 3)
    try:
        result = run(['rc-service', name, 'restart'], ok=False, timeout=timeout)
        code, output = result.returncode, (result.stdout + result.stderr).decode(errors='replace')[-1024:]
    except subprocess.TimeoutExpired:
        code, output = 'timeout', ''
    if code != 0:
        output += '\nfacts: ' + json.dumps(dns_facts())[:4000]
        run(['rc-service', name, 'stop'], ok=False, timeout=60)
        run(['rc-service', name, 'zap'], ok=False, timeout=30)
        try:
            result = run(['rc-service', name, 'start'], ok=False, timeout=timeout)
            output += '\nafter zap: ' + (result.stdout + result.stderr).decode(errors='replace')[-1024:]
            code = 'recovered' if result.returncode == 0 else result.returncode
            if result.returncode and 'unsupervised process' in output:
                left = clear_controller_group() if name == 'komizo-controller' else []
                output += '\ncleared: ' + json.dumps(left)[:3000]
                result = run(['rc-service', name, 'start'], ok=False, timeout=timeout)
                output += '\nafter clearing: ' + (result.stdout + result.stderr).decode(errors='replace')[-1024:]
                code = 'recovered after clearing' if result.returncode == 0 else result.returncode
        except subprocess.TimeoutExpired:
            code = 'timeout after zap'
    return {'service': name, 'code': code, 'output': output, 'started': started,
        'ended': round(time.time(), 3), 'seconds': time.monotonic() - began}


def wait_controller(old, began, seconds):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            current = service_pid('komizo-controller')
            if current != old and listener_ready(current):
                return time.monotonic() - began
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
        time.sleep(.2)
    return None


def dns_facts():
    """Every process in the DNS control group and every aardvark-dns, with its parent and executable."""
    def describe(pid):
        base = Path('/proc') / str(pid)
        try:
            status = dict(line.split(':\t', 1) for line in (base / 'status').read_text().splitlines() if ':\t' in line)
            exe = os.readlink(base / 'exe')
        except OSError as error:
            return {'pid': pid, 'error': str(error)}
        try:
            cgroup = (base / 'cgroup').read_text().strip()
        except OSError:
            cgroup = None
        return {'pid': pid, 'ppid': int(status.get('PPid', '0')), 'name': status.get('Name', '').strip(), 'exe': exe,
            'args': (base / 'cmdline').read_bytes().replace(b'\0', b' ').decode(errors='replace').strip()[:200], 'cgroup': cgroup}
    def members(leaf):
        group = Path('/sys/fs/cgroup/komizo') / leaf / 'cgroup.procs'
        return [describe(int(line)) for line in group.read_text().split()] if group.exists() else []
    named = []
    for entry in Path('/proc').iterdir():
        try:
            if entry.name.isdigit() and (entry / 'comm').read_text(errors='replace').strip() == 'aardvark-dns':
                named.append(int(entry.name))
        except OSError:
            pass
    pidfile = Path('/run/containers/networks/aardvark-dns/aardvark.pid')
    return {'group': members('control/dns'), 'controller': members('control/controller'),
        'aardvark': [describe(pid) for pid in named], 'pidfile': pidfile.read_text().strip() if pidfile.exists() else None}


def clear_controller_group():
    """Recovery on the disposable guest: stop what a gone controller monitor left in its control group."""
    left = dns_facts()['controller']
    for process in left:
        try:
            os.kill(process['pid'], 15)
        except (OSError, KeyError):
            pass
    time.sleep(5)
    for process in dns_facts()['controller']:
        try:
            os.kill(process['pid'], 9)
        except (OSError, KeyError):
            pass
    return left


def dns_guard_output():
    result = run([str(BINARY), 'dns-guard'], ok=False, timeout=30)
    return {'code': result.returncode, 'output': (result.stdout + result.stderr).decode(errors='replace')[-1024:]}


def swap(candidate, order='readme'):
    """Install the selected executable and restart services in the chosen order.

    readme: restart only the controller, as the README says; if it does not come
    back, record why, then restart DNS and the controller. dns-first: restart DNS,
    then the controller. refused: the controller is expected to refuse its state.
    """
    source_path = ROOT / candidate
    digest = hashlib.sha256(source_path.read_bytes()).hexdigest()
    before = {'version': version(), 'services': services()}
    try:
        old = service_pid('komizo-controller')
    except (OSError, ValueError):
        old = None
    staged = Path('/usr/local/bin/.komizo-box.new')
    shutil.copyfile(source_path, staged)
    staged.chmod(0o755)
    probe = DnsProbe(DATABASE, 'postgres', 'api', ROOT / 'dns-probe.jsonl').__enter__()
    time.sleep(3)
    began, replaced = time.monotonic(), round(time.time(), 3)
    os.replace(staged, BINARY)
    steps = []
    if order in ('dns-first', 'refused'):
        steps.append(restart_service('komizo-dns'))
    steps.append(restart_service('komizo-controller', timeout=60 if order != 'dns-first' else 90))
    ready_seconds = wait_controller(old, began, 30 if order != 'dns-first' else 120)
    value = {'candidate': candidate, 'order': order, 'sha256': digest, 'before': before, 'dns_before': dns_facts()}
    if ready_seconds is None:
        status = run([str(BINARY), 'status'], ok=False, timeout=60)
        value['readme_refusal'] = {'dns_guard': dns_guard_output(), 'log': controller_log(),
            'status': {'code': status.returncode, 'output': (status.stdout + status.stderr).decode(errors='replace')[-1500:]}}
        value['readme_ready'] = False
        if order == 'readme':
            steps.append(restart_service('komizo-dns'))
            steps.append(restart_service('komizo-controller'))
            ready_seconds = wait_controller(old, began, 120)
    elif order == 'readme':
        value['readme_ready'] = True
        # Every service then runs the installed executable, the DNS runner included.
        steps.append(restart_service('komizo-dns'))
    time.sleep(10)
    probe.__exit__()
    value.update({'replaced': replaced, 'dns_probe': probe.summary(),
        'after': {'version': version(), 'services': services()}, 'steps': steps,
        'controller_ready_seconds': ready_seconds, 'total_seconds': time.monotonic() - began,
        'dns_guard_after': dns_guard_output(), 'dns_after': dns_facts(), 'log': controller_log()})
    record('swap ' + candidate + ' ' + time.strftime('%H%M%S'), value)
    if order == 'refused':
        # Past the point of no return the older controller must refuse to start.
        if value.get('readme_ready', ready_seconds is not None) and 'readme_refusal' not in value:
            raise ValueError('the older controller started on state it cannot read')
        refusal = value['readme_refusal']
        # DNS ran the installed file first, so the refusal must be about the UDP state, not the runner.
        if refusal['dns_guard']['code'] != 0 or 'udp' not in refusal['status']['output']:
            raise ValueError('the older controller refused for another reason: ' + json.dumps(refusal)[:3000])
        note('the older controller refused the UDP state, as expected: ' + refusal['status']['output'][-600:])
        return
    if ready_seconds is None:
        raise ValueError('controller did not come back after the swap: ' + json.dumps(value)[:6144])
    note('swapped to ' + value['after']['version'] + ' (' + order + ', README alone ' +
        ('worked' if value.get('readme_ready', True) else 'did not work') + ') controller ready in ' +
        format(ready_seconds, '.2f') + 's')


def controller_log():
    for path in ['/var/log/komizo-controller.log', '/var/log/komizo/controller.log']:
        if Path(path).is_file():
            return Path(path).read_text(errors='replace')[-4096:]
    return run(['sh', '-c', 'tail -n 40 /var/log/messages 2>/dev/null'], ok=False).stdout.decode(errors='replace')[-4096:]


def dns_stress(count):
    """Restart komizo-dns repeatedly while Komizo restarts a killed service, so a container start meets the relaunch."""
    rounds, started = [], time.time()
    # Resolve a service that stays up; the killed one is rightly absent while it restarts.
    with DnsProbe(DATABASE, 'postgres', 'postgres', ROOT / 'dns-stress.jsonl') as probe:
        for number in range(int(count)):
            before = containers(DATABASE)['api']
            began = time.time()
            os.kill(before['pid'], 9)
            time.sleep(.3)
            restarted = restart_service('komizo-dns')
            back = None
            deadline = time.monotonic() + 120
            while time.monotonic() < deadline:
                current = containers(DATABASE).get('api', {})
                if current.get('running') and current.get('pid') != before['pid']:
                    back = round(time.time() - began, 2)
                    break
                time.sleep(.5)
            guard = dns_guard_output()
            rounds.append({'round': number, 'dns': restarted, 'api_back_seconds': back, 'guard': guard,
                'facts': dns_facts() if guard['code'] or back is None or restarted['code'] != 0 else None})
            time.sleep(3)
    value = {'rounds': rounds, 'dns_probe': probe.summary(), 'failures': failures_since(started)}
    record('dns stress', value)
    bad = [r for r in rounds if r['api_back_seconds'] is None or r['dns']['code'] != 0 or r['guard']['code']]
    note('dns stress: ' + str(len(rounds)) + ' rounds, ' + str(len(bad)) + ' bad, probe failed ' + str(value['dns_probe']['failed']))
    if bad:
        raise ValueError('DNS restarts met a refused service start: ' + json.dumps(bad)[:4000])


def failures_since(moment):
    found = {}
    for path in Path('/var/lib/komizo/journal').glob('*/failure.json'):
        value = json.loads(path.read_bytes())
        if value.get('observed_at', 0) >= moment - 600:
            found[path.parent.name] = value
    return found


def restart_after_kill(app, service):
    """Kill one service's process and wait for Komizo to bring it back by itself."""
    before = containers(app)[service]
    if not before.get('running'):
        raise ValueError('service is not running before the kill: ' + json.dumps(before))
    began = time.monotonic()
    os.kill(before['pid'], 9)
    after = None
    while time.monotonic() - began < 180:
        current = containers(app).get(service, {})
        if current.get('running') and (current.get('pid') != before['pid'] or current.get('id') != before['id']):
            after = current
            break
        time.sleep(.5)
    answered = None
    if after is not None:
        installed = runtime.installed(app)
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            try:
                runtime.fetch(app, installed['release_digest'])
                answered = time.monotonic() - began
                break
            except OSError:
                time.sleep(.5)
    value = {'application': app, 'service': service, 'before': before, 'after': after,
        'answering_seconds': answered, 'restarted': after is not None}
    record('restart ' + app + ' ' + service + ' ' + time.strftime('%H%M%S'), value)
    note('automatic restart of ' + app + '/' + service + ': ' + ('yes' if after else 'NO'))
    if after is None or answered is None:
        raise ValueError('automatic restart did not bring the service back: ' + json.dumps(value)[:4096])


def registry_up(tag):
    name = 'native-fixture-registry-' + tag
    runtime.start_registry(name)
    return name


def request(label, client):
    """Write one owner deploy request for a client outside the guest; the registry stays up."""
    name = registry_up(re.sub('[^a-z0-9-]', '-', label))
    document = database_release(label)
    identity = registry.digest(registry.canonical(document))
    body = runtime.request(DATABASE, 'deploy', identity, release=document)
    path = ROOT / ('client-request-' + client + '.json')
    write(path, registry.canonical(body), 0o644)
    current = report()
    current.setdefault('requests', {})[client] = {'label': label, 'release_digest': identity, 'registry': name}
    write(REPORT, current)
    note('request ' + label + ' for ' + client + ' -> ' + identity)


def preview_release(instance, label):
    document = runtime.release(STATIC, revision('preview-' + label))
    hostname = instance + '.preview.localhost'
    for route in document['workload']['routes']:
        route['host'] = hostname
    for check in document['workload']['readiness']:
        check['url'] = 'https://' + hostname + '/'
    return document


def body(kind, client, argument=''):
    """One owner request for the delivery actions' own submission code outside the guest."""
    saved = ROOT / ('actions-state-' + client + '.json')
    state = json.loads(saved.read_bytes()) if saved.exists() else {}
    if kind == 'inspect':
        value = runtime.request(DATABASE, 'inspect')
    elif kind == 'backup':
        value = runtime.request(DATABASE, 'backup', runtime.installed(DATABASE)['release_digest'])
    elif kind == 'preview':
        name = registry_up('preview-' + argument)
        document = preview_release(argument, client + '-' + argument)
        identity = registry.digest(registry.canonical(document))
        value = runtime.request(STATIC, 'deploy', identity, instance=argument, release=document, ttl_seconds=600)
        state['preview'] = {'instance': argument, 'release_digest': identity, 'registry': name}
        with Path('/etc/hosts').open('a') as output:
            output.write('127.0.0.1 ' + argument + '.preview.localhost\n')
    elif kind == 'preview-remove':
        preview = state['preview']
        fixture_tasks.stop(preview['registry'])
        value = runtime.request(STATIC, 'remove', preview['release_digest'], instance=preview['instance'])
    elif kind == 'replay':
        value = state['replay']
    else:
        raise ValueError('unknown actions request ' + kind)
    if kind == 'backup':
        state['replay'] = value
    write(saved, state)
    write(ROOT / ('actions-request-' + client + '.json'), registry.canonical(value), 0o644)
    note('actions request ' + kind + ' for ' + client)


def settle(client):
    """After the outside client's deploy: the registry stops, and the new release answers."""
    selected = report()['requests'][client]
    fixture_tasks.stop(selected['registry'])
    installed = runtime.installed(DATABASE)
    if installed['release_digest'] != selected['release_digest']:
        raise ValueError('outside client deploy did not install its release')
    runtime.fetch(DATABASE, installed['release_digest'])
    value = {'release_digest': installed['release_digest'], 'rows': rows()}
    record('deployed ' + client + ' ' + time.strftime('%H%M%S'), value)
    note('client ' + client + ' deployed ' + selected['label'])


def backup(tag):
    """One owner backup of the database application, its export, and its integrity."""
    installed = runtime.installed(DATABASE)['release_digest']
    began = time.monotonic()
    capture = runtime.submit(runtime.request(DATABASE, 'backup', installed))
    seconds = time.monotonic() - began
    value = {'tag': tag, 'seconds': seconds, 'receipt': capture, 'diagnostics': runtime.LAST_DIAGNOSTICS[:]}
    if not capture.get('ok') or capture.get('backup', {}).get('status') != 'ready':
        record('backup ' + tag, value)
        raise ValueError('backup failed: ' + json.dumps(capture)[:4096])
    pair = {}
    for metadata in capture['backup']['files']:
        pair[metadata['name']] = fixture_backup.export(DATABASE, installed, capture['operation_id'], metadata)
    receipt = json.loads(pair['receipt.json'])
    if receipt['ciphertext_sha256'] != hashlib.sha256(pair['snapshot.cms']).hexdigest():
        raise ValueError('backup ciphertext lost its receipt binding')
    exported = ROOT / ('backup-' + tag)
    exported.mkdir(mode=0o700, exist_ok=True)
    for name, body in pair.items():
        write(exported / name, body)
    value['exported'] = {name: len(body) for name, body in pair.items()}
    record('backup ' + tag, value)
    note('backup ' + tag + ' ok in ' + format(seconds, '.1f') + 's')


# ----- public UDP behind UFW -----

def udp_release(label):
    document = fixture_udp.application(revision('udp-' + label))
    for service in document['workload']['services'].values():
        service['limits'] = runtime.limits(32, 100, 32)
    return document


def forward_rule(device, address, port):
    return ('-A ufw-before-forward -i ' + device + ' -p udp -m conntrack --ctstate DNAT --ctorigdst ' + address
        + ' --ctorigdstport ' + str(port) + ' -j ACCEPT')


def place_rule(text, rule):
    """The original before.rules with a marked UDP block inserted before its filter table's COMMIT."""
    lines = text.splitlines()
    index = max(i for i, line in enumerate(lines) if line.strip() == 'COMMIT')
    return '\n'.join(lines[:index] + ['# BEGIN ' + MARKER, rule, '# END ' + MARKER] + lines[index:]) + '\n'


def rules_test(path):
    """Load a rules file in test mode against the live tables; nothing is committed."""
    with open(path, 'rb') as rules:
        value = subprocess.run(['iptables-restore', '--test', '--noflush'], stdin=rules, capture_output=True, timeout=60)
    return {'code': value.returncode, 'output': (value.stdout + value.stderr).decode(errors='replace')[-512:]}


def ufw_reload():
    value = run(['ufw', 'reload'], ok=False, timeout=60)
    return {'code': value.returncode, 'output': (value.stdout + value.stderr).decode(errors='replace')[-1024:]}


def echo(port, seconds=10):
    payload = secrets.token_hex(8)
    reply = ask(port=port, payload=payload, seconds=seconds)['reply']
    return {'payload': payload, 'reply': reply, 'echoed': bool(reply) and reply.endswith(payload)}


def ssh_alive():
    return ask(probe='ssh')['ok']


def udp():
    device, address = fixture_udp.uplink()
    steps = []
    def step(name, **values):
        steps.append({'step': name, 'at': time.time(), **values})
        record('udp', {'device': device, 'address': address, 'steps': steps})
        note('udp: ' + name + ' ' + json.dumps(values)[:400])
    original = BEFORE_RULES.read_text()
    shutil.copyfile(BEFORE_RULES, ROOT / 'before.rules.original')
    name = registry_up('udp')
    value = policy(UDP, cpu=200, memory=64, pids=64)
    value['udp'] = {'public_addresses': [address], 'ports': [UDP_PORT]}
    value['previews'] = {'environment': 'preview', 'hostname_suffix': 'preview.localhost', 'max_instances': 1,
        'max_ttl_seconds': 3600, 'limits': runtime.limits(32, 100, 32),
        'readiness': [{'url': 'https://{instance}.preview.localhost/', 'status': 200},],
        'udp': {'public_addresses': [address], 'port_range': fixture_udp.POOL, 'max_ports_per_preview': 1}}
    write('/etc/komizo/apps/' + UDP + '.json', value)
    with Path('/etc/hosts').open('a') as output:
        output.write('127.0.0.1 ' + UDP_PREVIEW + '.preview.localhost\n')
    step('policy check with a UDP grant', check=policy_check())
    document = udp_release('first')
    _, deployed = runtime.deploy(document)
    if not deployed.get('ok') or deployed.get('phase') != 'ready':
        raise ValueError('UDP release failed: ' + json.dumps(deployed)[:4096])
    preview = fixture_udp.projected(document, UDP_PREVIEW)
    # The preview pool is small: half the production limits for each service.
    for service in preview['workload']['services'].values():
        service['limits'] = runtime.limits(16, 50, 16)
    previewed = runtime.submit(runtime.request(UDP, 'deploy', registry.digest(registry.canonical(preview)),
        instance=UDP_PREVIEW, release=preview, ttl_seconds=3600))
    fixture_tasks.stop(name)
    if not previewed.get('ok') or previewed.get('phase') != 'ready':
        raise ValueError('UDP preview failed: ' + json.dumps(previewed)[:4096])
    step('deployed', release_digest=deployed['release_digest'],
        dnat={' '.join(map(str, key)): value for key, value in fixture_udp.mappings().items()})
    # 1. UFW's default deny for routed traffic drops the datagram.
    step('no forward rule', echo=echo(UDP_PORT))
    # 2. A forward rule written as UFW's documented 'route allow' to the
    #    public address cannot match: the destination is rewritten before filtering.
    route = run(['ufw', 'route', 'allow', 'in', 'on', device, 'to', address, 'port', str(UDP_PORT), 'proto', 'udp'], ok=False)
    step('ufw route allow to the public address', code=route.returncode, echo=echo(UDP_PORT))
    run(['ufw', '--force', 'delete', 'route', 'allow', 'in', 'on', device, 'to', address, 'port', str(UDP_PORT), 'proto', 'udp'], ok=False)
    # 3. The working form: a conntrack match on the original destination in before.rules.
    rule = forward_rule(device, address, UDP_PORT)
    BEFORE_RULES.write_text(place_rule(original, rule))
    step('before.rules forward rule', rule=rule, reload=ufw_reload(), echo=echo(UDP_PORT), ssh=ssh_alive(),
        listing=run(['iptables', '-S', 'ufw-before-forward']).stdout.decode(errors='replace'))
    # 4. A broken before.rules: a test load finds it first; ufw reload refuses it. SSH must stay reachable.
    good_test = rules_test(BEFORE_RULES)
    BEFORE_RULES.write_text(place_rule(original, rule + '\n-A ufw-before-forward -p udp --no-such-option -j ACCEPT'))
    broken_test = rules_test(BEFORE_RULES)
    step('test load before reload', good=good_test, broken=broken_test)
    broken = ufw_reload()
    step('broken before.rules', reload=broken, ssh=ssh_alive(), echo=echo(UDP_PORT),
        status=run(['ufw', 'status'], ok=False).stdout.decode(errors='replace')[-1024:],
        input_policy=run(['iptables', '-S', 'INPUT'], ok=False).stdout.decode(errors='replace')[-1024:])
    # A failed reload leaves UFW half loaded and marked off; restore the file and enable it again.
    BEFORE_RULES.write_text(place_rule(original, rule))
    enabled = run(['ufw', '--force', 'enable'], ok=False, timeout=60)
    step('enabled after broken reload', enable={'code': enabled.returncode,
        'output': (enabled.stdout + enabled.stderr).decode(errors='replace')[-512:]}, ssh=ssh_alive(), echo=echo(UDP_PORT),
        forward=run(['iptables', '-S', 'ufw-before-forward'], ok=False).stdout.decode(errors='replace'))
    # The same restored file, reloaded once more.
    step('recover after broken reload', reload=ufw_reload(), ssh=ssh_alive(), echo=echo(UDP_PORT),
        status=run(['ufw', 'status'], ok=False).stdout.decode(errors='replace')[:200],
        forward=run(['iptables', '-S', 'ufw-before-forward'], ok=False).stdout.decode(errors='replace'))
    # 5. A valid rule for the wrong port: SSH stays, the datagram is dropped.
    BEFORE_RULES.write_text(place_rule(original, forward_rule(device, address, UDP_PORT + 1)))
    step('wrong port rule', reload=ufw_reload(), ssh=ssh_alive(), echo=echo(UDP_PORT))
    # 6. Back to the working rule; it must also survive a controller restart and a UFW restart.
    BEFORE_RULES.write_text(place_rule(original, rule))
    step('working rule again', reload=ufw_reload(), ssh=ssh_alive(), echo=echo(UDP_PORT))
    restarted = run(['rc-service', 'komizo-controller', 'restart'], ok=False, timeout=120)
    time.sleep(5)
    step('after controller restart', code=restarted.returncode, echo=echo(UDP_PORT, 30))
    restarted = run(['rc-service', 'ufw', 'restart'], ok=False, timeout=120)
    step('after ufw restart', code=restarted.returncode, echo=echo(UDP_PORT, 30), ssh=ssh_alive(),
        dnat={' '.join(map(str, key)): value for key, value in fixture_udp.mappings().items()})
    # 7. The same form for the preview pool, beside the production rule.
    BEFORE_RULES.write_text(place_rule(original, conntrack_rules(device, address)))
    step('before.rules preview pool', reload=ufw_reload(), ssh=ssh_alive(), echo=echo(UDP_PORT),
        preview_echo=echo(UDP_PREVIEW_PORT))
    final = steps
    required = {'no forward rule': False, 'ufw route allow to the public address': False,
        'before.rules forward rule': True, 'recover after broken reload': True, 'wrong port rule': False, 'working rule again': True,
        'after controller restart': True, 'after ufw restart': True}
    for row in final:
        if row['step'] in required and row['echo']['echoed'] != required[row['step']]:
            raise ValueError('UDP step did not behave as expected: ' + json.dumps(row)[:2048])
        if 'ssh' in row and not row['ssh']:
            raise ValueError('SSH was lost at UDP step: ' + row['step'])
    if not steps[-1]['preview_echo']['echoed']:
        raise ValueError('the preview port did not echo: ' + json.dumps(steps[-1])[:2048])


def conntrack_rules(device, address):
    low, high = fixture_udp.POOL[0], fixture_udp.POOL[-1]
    return forward_rule(device, address, UDP_PORT) + '\n' + forward_rule(device, address, str(low) + ':' + str(high))


def user_rule(device):
    # After translation the destination is the container address and the container port.
    return ['route', 'allow', 'in', 'on', device, 'out', 'on', 'podman+', 'proto', 'udp', 'to', 'any',
        'port', str(fixture_udp.CONTAINER_PORT), 'comment', 'public UDP to containers']


def udp_form(form):
    """Admit the forwarded datagrams with one form only, then check both ports, a reload and the removal."""
    device, address = fixture_udp.uplink()
    original = (ROOT / 'before.rules.original').read_text()
    rows = []
    def check(label, **values):
        rows.append({'step': label, 'ssh': ssh_alive(), 'echo': echo(UDP_PORT, 20),
            'preview_echo': echo(UDP_PREVIEW_PORT, 20), **values})
    run(['ufw', 'route', 'delete', *user_rule(device)[1:-2]], ok=False)
    if form == 'user':
        BEFORE_RULES.write_text(original)
        reload = ufw_reload()
        check('neither form', reload=reload)
        added = run(['ufw', *user_rule(device)], ok=False)
        check('user rule added', code=added.returncode, output=(added.stdout + added.stderr).decode(errors='replace')[-400:],
            listing=run(['iptables', '-S', 'ufw-user-forward']).stdout.decode(errors='replace'))
        check('user rule after reload', reload=ufw_reload())
    else:
        BEFORE_RULES.write_text(place_rule(original, conntrack_rules(device, address)))
        check('conntrack rule installed', reload=ufw_reload(),
            listing=run(['iptables', '-S', 'ufw-before-forward']).stdout.decode(errors='replace'))
        check('conntrack rule after reload', reload=ufw_reload())
    record('udp form ' + form, rows)
    note('udp form ' + form + ': ' + json.dumps([[r['step'], r['echo']['echoed'], r['preview_echo']['echoed']] for r in rows]))
    bad = [r for r in rows if not r['ssh'] or (r['step'] != 'neither form') != r['echo']['echoed']
        or (r['step'] != 'neither form') != r['preview_echo']['echoed']]
    if bad:
        raise ValueError('UDP form ' + form + ' did not behave as expected: ' + json.dumps(bad)[:3000])


def udp_remove(form):
    """Take one form away and show that both ports close."""
    device, _ = fixture_udp.uplink()
    if form == 'user':
        removed = run(['ufw', 'route', 'delete', *user_rule(device)[1:-2]], ok=False)
        value = {'code': removed.returncode, 'output': (removed.stdout + removed.stderr).decode(errors='replace')[-400:]}
    else:
        BEFORE_RULES.write_text((ROOT / 'before.rules.original').read_text())
        value = ufw_reload()
    row = {'step': 'removed ' + form, 'removal': value, 'ssh': ssh_alive(), 'echo': echo(UDP_PORT), 'preview_echo': echo(UDP_PREVIEW_PORT)}
    record('udp remove ' + form, row)
    if row['echo']['echoed'] or row['preview_echo']['echoed'] or not row['ssh']:
        raise ValueError('removing the ' + form + ' form left a port open or lost SSH: ' + json.dumps(row)[:2000])


def udp_check(label):
    """After a reboot: both ports answer through the installed form, and the services are back."""
    deadline = time.monotonic() + 240
    row = None
    while time.monotonic() < deadline:
        row = {'step': label, 'ssh': ssh_alive(), 'echo': echo(UDP_PORT, 10), 'preview_echo': echo(UDP_PREVIEW_PORT, 10),
            'ufw': run(['ufw', 'status'], ok=False).stdout.decode(errors='replace')[:200]}
        if row['echo']['echoed'] and row['preview_echo']['echoed']:
            break
        time.sleep(5)
    record('udp check ' + label, row)
    note('udp check ' + label + ': ' + json.dumps([row['echo']['echoed'], row['preview_echo']['echoed']]))
    if not (row['echo']['echoed'] and row['preview_echo']['echoed'] and row['ssh']):
        raise ValueError('UDP did not come back after ' + label + ': ' + json.dumps(row)[:2000])


def evidence():
    """Print every recorded observation for the driver."""
    value = report()
    value['host'] = {'ufw': run(['ufw', 'status', 'verbose'], ok=False).stdout.decode(errors='replace'),
        'blocked': blocked(), 'containers': run(['podman', '--remote=false', 'ps', '--all', '--format',
            '{{.Names}} {{.Status}}'], ok=False).stdout.decode(errors='replace')[-4096:], 'failures': {}}
    for path in sorted(Path('/var/lib/komizo/journal').glob('*/failure.json'))[-16:]:
        value['host']['failures'][path.parent.name] = json.loads(path.read_bytes())
    for path in sorted(Path('/var/lib/komizo/journal').glob('*/*-diagnostic.json'))[-8:]:
        value['host']['failures'][path.parent.name + ' ' + path.name] = json.loads(path.read_bytes())
    value['snapshot_files'] = {}
    for name in value.get('snapshots', []):
        value['snapshot_files'][name] = json.loads((ROOT / ('snapshot-' + name + '.json')).read_bytes())
    print(json.dumps(value, sort_keys=True))


if __name__ == '__main__':
    stage, arguments = sys.argv[1], sys.argv[2:]
    {'bootstrap': bootstrap, 'snapshot': snapshot, 'compare': compare, 'swap': swap,
     'restart-after-kill': restart_after_kill, 'request': request, 'settle': settle, 'backup': backup,
     'udp': udp, 'evidence': evidence, 'body': body, 'dns-stress': dns_stress,
     'udp-form': udp_form, 'udp-remove': udp_remove, 'udp-check': udp_check}[stage](*arguments)

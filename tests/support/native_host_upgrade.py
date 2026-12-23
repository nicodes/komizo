#!/usr/bin/env python3
"""Upgrade released Komizo Core in place on a disposable guest, roll it back, and upgrade again.

The guest is one pinned Alpine 3.24 image with one CPU and 1 GiB of memory,
behind UFW. It runs a static application and a PostgreSQL application with a
data volume, both installed by the older release. The trial measures what
the upgrade changes, whether the applications keep answering from outside the
guest while the controller restarts, and whether a rollback works.

Released executables are downloaded and checked against the release checksums
and build attestations. Nothing is built from source.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tarfile
import threading
import time

ROOT = Path(__file__).resolve().parents[2]
SUPPORT = ROOT / 'tests/support'
_spec = importlib.util.spec_from_file_location('native_host_vm', SUPPORT / 'native_host_vm.py')
vm = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(vm)
REPOSITORY = 'nicodes/komizo'
GUEST_FILES = {
    'native_host_upgrade_guest.py': 'upgrade.py', 'native_host_acceptance.py': 'acceptance.py',
    'native_host_fixture.py': 'fixture_tasks.py', 'native_host_runtime.py': 'fixture_runtime.py',
    'native_host_registry.py': 'fixture_registry.py', 'native_host_postgres.py': 'fixture_postgres.py',
    'native_host_backup.py': 'fixture_backup.py', 'native_host_udp.py': 'fixture_udp.py',
}
HOSTS = ('staticbox', 'pgbox')


def log(message):
    print(time.strftime('%H:%M:%S ') + message, flush=True)


def gh(*arguments, timeout=300):
    return subprocess.run(['gh', *arguments], check=True, capture_output=True, timeout=timeout, cwd='/')


def release_asset(directory, tag, name):
    """One release asset, checked against the release checksums and its build attestation."""
    target = directory / tag
    target.mkdir(parents=True, exist_ok=True)
    for asset in ['checksums.txt', name]:
        if not (target / asset).exists():
            gh('release', 'download', tag, '--repo', REPOSITORY, '--pattern', asset, '--dir', str(target))
    rows = [line.split() for line in (target / 'checksums.txt').read_text().splitlines()]
    expected = [row[0] for row in rows if len(row) == 2 and row[1].lstrip('*') == name]
    actual = hashlib.sha256((target / name).read_bytes()).hexdigest()
    if len(expected) != 1 or expected[0] != actual:
        raise ValueError(tag + ' ' + name + ' differs from its release checksum')
    gh('attestation', 'verify', str(target / name), '--repo', REPOSITORY,
       '--signer-workflow', REPOSITORY + '/.github/workflows/release.yml',
       '--source-ref', 'refs/heads/main', '--deny-self-hosted-runners')
    return target / name, actual


def owner_client(directory, tag):
    archive, digest = release_asset(directory, tag, 'komizo_Linux_x86_64.tar.gz')
    executable = directory / tag / 'komizo'
    with tarfile.open(archive) as package:
        member = package.getmember('komizo')
        if not member.isreg():
            raise ValueError('owner client archive lacks its regular executable')
        with package.extractfile(member) as source, executable.open('wb') as output:
            shutil.copyfileobj(source, output)
    executable.chmod(0o755)
    return executable, digest


class Client:
    """A released owner client that reaches the guest through an SSH wrapper."""
    def __init__(self, guest, directory, tag, executable):
        self.tag = tag
        self.executable = executable
        tools = directory / ('client-' + tag)
        tools.mkdir()
        wrapper = tools / 'ssh'
        arguments = ' '.join("'" + value + "'" for value in guest.arguments)
        wrapper.write_text('#!/bin/sh\nexec /usr/bin/ssh ' + arguments + ' "$@"\n')
        wrapper.chmod(0o755)
        self.environment = {'PATH': str(tools) + ':/usr/bin:/bin', 'HOME': str(directory), 'LANG': 'C.UTF-8'}

    def __call__(self, *arguments, timeout=900):
        began = time.monotonic()
        result = subprocess.run([str(self.executable), *arguments], capture_output=True, timeout=timeout, env=self.environment)
        value = {'client': self.tag, 'command': ' '.join(arguments), 'code': result.returncode,
            'seconds': round(time.monotonic() - began, 2), 'stderr': result.stderr.decode(errors='replace')[-2048:]}
        try:
            value['result'] = json.loads(result.stdout)
        except ValueError:
            value['stdout'] = result.stdout.decode(errors='replace')[-2048:]
        return value


class Poller:
    """Fetch every served page from outside the guest once a second."""
    def __init__(self, port, ca):
        self.port, self.ca = port, ca
        self.rows = []
        self.stopping = threading.Event()
        self.worker = threading.Thread(target=self.run, daemon=True)

    def fetch(self, host):
        began = time.time()
        result = subprocess.run(['curl', '-sS', '-o', '/dev/null', '-w', '%{http_code}', '--max-time', '3',
            '--cacert', str(self.ca), '--resolve', host + '.localhost:' + str(self.port) + ':127.0.0.1',
            'https://' + host + '.localhost:' + str(self.port) + '/'], capture_output=True, timeout=10)
        code = result.stdout.decode().strip()
        return {'at': round(began, 3), 'host': host, 'ok': result.returncode == 0 and code == '200',
            'status': code, 'error': result.stderr.decode(errors='replace')[-200:] if result.returncode else None}

    def run(self):
        due = time.monotonic()
        while not self.stopping.is_set():
            for host in HOSTS:
                self.rows.append(self.fetch(host))
            due += 1
            self.stopping.wait(max(0, due - time.monotonic()))

    def __enter__(self):
        self.worker.start()
        return self

    def __exit__(self, *_):
        self.stopping.set()
        self.worker.join(timeout=15)

    def summary(self):
        failed = [row for row in self.rows if not row['ok']]
        value = {'requests': len(self.rows), 'failed': len(failed), 'failures': failed[:120]}
        for host in HOSTS:
            times = [row['at'] for row in self.rows if row['host'] == host and not row['ok']]
            value[host + '_failed_span_seconds'] = round(max(times) - min(times) + 1, 3) if times else 0
        return value


# Runs one tag's delivery-action submission code, unchanged, against the guest.
ACTIONS_RUNNER = """
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import submission
body = json.loads(Path(sys.argv[3]).read_bytes())
try:
    result = submission.submit(sys.argv[2], body, timeout=900)
    print(json.dumps({'ok': True, 'receipt': result, 'diagnostic': getattr(result, 'diagnostic', None),
        'failure': submission.failure(result) if hasattr(submission, 'failure') else None}))
except Exception as error:
    print(json.dumps({'ok': False, 'error': type(error).__name__ + ': ' + str(error)[:2048]}))
"""


class Actions:
    """The delivery actions' submission scripts of one release, over a root SSH configuration."""
    def __init__(self, guest, directory, tag, ssh_port):
        self.tag = tag
        self.root = directory / ('actions-' + tag)
        self.root.mkdir()
        archive = subprocess.run(['git', '-C', str(ROOT), 'archive', tag, 'actions/scripts'], check=True,
            capture_output=True, timeout=60).stdout
        subprocess.run(['tar', '-x', '-C', str(self.root)], input=archive, check=True, timeout=60)
        self.config = self.root / 'ssh_config'
        known = guest.directory / 'known_hosts'
        self.config.write_text('Host deploy-target\n  HostName 127.0.0.1\n  Port ' + str(ssh_port) + '\n  User root\n'
            '  IdentityFile ' + str(guest.key) + '\n  IdentitiesOnly yes\n  IdentityAgent none\n'
            '  UserKnownHostsFile ' + str(known) + '\n  GlobalKnownHostsFile /dev/null\n  StrictHostKeyChecking yes\n')
        self.config.chmod(0o600)
        self.runner = self.root / 'runner.py'
        self.runner.write_text(ACTIONS_RUNNER)

    def __call__(self, body):
        began = time.monotonic()
        result = subprocess.run([sys.executable, '-I', '-B', str(self.runner), str(self.root / 'actions/scripts'),
            str(self.config), str(body)], capture_output=True, timeout=1000)
        try:
            value = json.loads(result.stdout)
        except ValueError:
            value = {'ok': False, 'error': 'runner: ' + result.stderr.decode(errors='replace')[-2048:]}
        value['seconds'] = round(time.monotonic() - began, 2)
        value['stderr'] = result.stderr.decode(errors='replace')[-2048:]
        return value


def outside(port, ca):
    rows = [Poller(port, ca).fetch(host) for host in HOSTS]
    if not all(row['ok'] for row in rows):
        raise ValueError('an application does not answer from outside the guest: ' + json.dumps(rows))
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--from', dest='old', default='v0.6.13', help='release installed first and rolled back to')
    parser.add_argument('--to', dest='new', default='v0.9.0', help='release upgraded to')
    parser.add_argument('--old-client', default='v0.8.3', help='an older owner client that applications pin')
    parser.add_argument('--old-actions', default='v0.8.2,v0.8.3', help='older delivery-action releases that applications pin')
    parser.add_argument('--output', type=Path, default=ROOT / '.artifacts/native-upgrade')
    args = parser.parse_args()
    if not Path('/dev/kvm').exists() or not os.access('/dev/kvm', os.R_OK | os.W_OK):
        raise ValueError('the upgrade trial requires accessible KVM')
    args.output.mkdir(parents=True, mode=0o700, exist_ok=False)
    evidence = {'kind': 'komizo.upgrade-trial-run', 'version': 1, 'from': args.old, 'to': args.new,
        'old_client': args.old_client, 'checks': {}, 'steps': []}
    def step(name, **values):
        evidence['steps'].append({'step': name, 'at': time.time(), **values})
        (args.output / 'evidence.json').write_text(json.dumps(evidence, sort_keys=True, indent=1) + '\n')
        log(name)
    def check(name, passed, *, fatal=True, **values):
        evidence['checks'][name] = 'passed' if passed else 'failed'
        step('check ' + name + ': ' + evidence['checks'][name], **values)
        if not passed and fatal:
            raise ValueError('upgrade trial check failed: ' + name)
    baseline = json.loads((vm.FIXTURES / 'baseline.json').read_text())
    image_record = vm.fixture_image_download_record(baseline)
    source = subprocess.check_output(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'], text=True).strip()
    recovery_spec = importlib.util.spec_from_file_location('native_recovery_sources', SUPPORT / 'native_host_recovery.py')
    recovery = importlib.util.module_from_spec(recovery_spec)
    recovery_spec.loader.exec_module(recovery)
    sources = recovery.Sources(ROOT, source=source, repository_id=os.environ.get('GITHUB_REPOSITORY_ID', ''))
    with vm.OwnedDirectory(args.output) as disposable:
        directory = disposable.path
        releases = directory / 'releases'
        binaries = {}
        for tag in [args.old, args.new]:
            path, digest = release_asset(releases, tag, 'komizo-box_Linux_x86_64')
            binaries[tag] = path
            evidence.setdefault('artifacts', {})[tag + ' komizo-box'] = digest
        caddy, caddy_digest = release_asset(releases, args.old, 'caddy_Linux_x86_64')
        receipt, _ = release_asset(releases, args.old, 'caddy_Linux_x86_64.json')
        new_caddy, new_caddy_digest = release_asset(releases, args.new, 'caddy_Linux_x86_64')
        new_receipt, _ = release_asset(releases, args.new, 'caddy_Linux_x86_64.json')
        check('caddy_unchanged', caddy_digest == new_caddy_digest and receipt.read_bytes() == new_receipt.read_bytes(),
              old=caddy_digest, new=new_caddy_digest)
        clients = {}
        for tag in [args.old_client, args.new]:
            executable, digest = owner_client(releases, tag)
            clients[tag] = executable
            evidence['artifacts'][tag + ' komizo client'] = digest
        owner = vm.key(directory, 'owner')
        submit = vm.key(directory, 'submission')
        host = vm.key(directory, 'host')
        base = directory / 'base.qcow2'
        log('Downloading and authenticating the signed pinned Alpine cloud image')
        vm.download(image_record, base)
        vm.authenticate_image(image_record, base, directory)
        recovery_key = directory / 'recipient.key'
        recipient = directory / 'recipient.crt'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(recovery_key),
            '-out', str(recipient), '-days', '2', '-subj', '/CN=disposable-native-owner'],
            check=True, capture_output=True, timeout=60)
        capture_bundle = sources.bundle(directory, recipient)
        profile = directory / 'profile.json'
        profile.write_text(json.dumps({**sources.profile('bounded'), 'source_candidate': False}))
        user_data = {**vm.fixture_cloud_options(),
            'users': [vm.fixture_root_user(owner.with_suffix('.pub').read_text().strip())],
            'ssh_keys': {'ed25519_private': host.read_text(), 'ed25519_public': host.with_suffix('.pub').read_text().strip()},
            **vm.fixture_package_bootstrap(baseline)}
        config = directory / 'user-data'
        config.write_text('#cloud-config\n' + json.dumps(user_data))
        config.chmod(0o600)
        metadata = directory / 'meta-data'
        metadata.write_text(json.dumps({'instance-id': 'komizo-upgrade-trial', 'local-hostname': 'upgrade-host'}))
        seed = directory / 'seed.iso'
        vm.run(['cloud-localds', str(seed), str(config), str(metadata)])
        overlay = directory / 'guest.qcow2'
        vm.run(['qemu-img', 'create', '-q', '-f', 'qcow2', '-F', 'qcow2', '-b', str(base), str(overlay), '16G'])
        ssh_port, https_port = vm.port(), vm.port()
        udp = vm.udp_ports()
        network = vm.user_network(ssh_port, udp) + ',hostfwd=tcp:127.0.0.1:' + str(https_port) + '-:443'
        guest = vm.Guest(directory, owner, host.with_suffix('.pub'), ssh_port)
        external = vm.External(udp)
        def answer(request):
            if request.get('probe') == 'ssh':
                alive = guest.command('true', timeout=20, check=False, capture_output=True).returncode == 0
                return {'ok': alive}
            return external(request)
        def stage(*words, timeout=900, check_name=None):
            """One guest stage. A named check records its failure and lets the trial go on."""
            began = time.monotonic()
            try:
                guest.converse('cd /root/native-host && python3 -B upgrade.py ' + ' '.join(words), answer, timeout=timeout)
            except (ValueError, OSError, subprocess.SubprocessError) as error:
                step('guest ' + ' '.join(words) + ' FAILED', seconds=round(time.monotonic() - began, 2), error=str(error)[:2048])
                if check_name is None:
                    raise
                evidence['checks'][check_name] = 'failed'
                return False
            step('guest ' + ' '.join(words), seconds=round(time.monotonic() - began, 2))
            if check_name is not None:
                evidence['checks'][check_name] = 'passed'
            return True
        console = args.output / 'console.log'
        with console.open('wb') as stream:
            owner_pid = os.getpid()
            process = subprocess.Popen(['qemu-system-x86_64', '-no-user-config', '-display', 'none',
                '-machine', 'q35,accel=kvm', '-cpu', 'host', '-m', '1024', '-smp', '1',
                '-drive', 'file=' + str(overlay) + ',if=virtio,format=qcow2',
                '-drive', 'file=' + str(seed) + ',if=virtio,format=raw,readonly=on',
                '-netdev', network, '-device', 'virtio-net-pci,netdev=net0', '-serial', 'stdio', '-monitor', 'none',
                '-device', 'virtio-rng-pci'], stdout=stream, stderr=stream, start_new_session=True,
                preexec_fn=lambda: vm.parent_lifetime(owner_pid))
            disposable.process = process
            try:
                log('Booting the disposable guest')
                guest.ready(process, time.monotonic() + 600, evidence=args.output / 'initial-ssh.json')
                guest.copy(SUPPORT / 'native_host_alpine.py', '/root/native-host/alpine-boot.py')
                guest.command('mountpoint -q /sys/kernel/security || mount -t securityfs securityfs /sys/kernel/security')
                guest.command('python3 -I -B /root/native-host/alpine-boot.py', timeout=30)
                guest.command('reboot', timeout=15, check=False)
                time.sleep(3)
                guest.ready(process, time.monotonic() + 240)
                guest.command('test "$(cat /sys/module/apparmor/parameters/enabled)" = Y && rc-service apparmor status')
                step('guest ready', memory=guest.command("awk '/MemTotal/{print $2}' /proc/meminfo", capture_output=True).stdout.decode().strip(),
                     cpus=guest.command('nproc', capture_output=True).stdout.decode().strip())
                guest.copy(binaries[args.old], '/usr/local/bin/komizo-box')
                for tag, path in binaries.items():
                    guest.copy(path, '/root/native-host/komizo-box-' + tag)
                guest.copy(caddy, '/usr/local/bin/caddy')
                guest.command('install -d -m 755 /etc/komizo-proxy')
                guest.copy(receipt, '/etc/komizo-proxy/binary.json')
                guest.command('chmod 644 /etc/komizo-proxy/binary.json; chmod 755 /usr/local /usr/local/bin /usr/local/bin/komizo-box /usr/local/bin/caddy')
                guest.copy(submit.with_suffix('.pub'), '/root/native-host/submission.pub')
                guest.copy(recipient, '/root/native-host/recipient.crt')
                guest.copy(capture_bundle, '/root/native-host/capture-pgbox.bundle')
                guest.command('chmod 600 /root/native-host/submission.pub; chmod 700 /root/native-host/capture-pgbox.bundle; install -d -m 700 /root/native-host/recovery')
                for name, body in sources.helpers.items():
                    path = directory / name
                    path.write_bytes(body)
                    guest.copy(path, '/root/native-host/recovery/' + name)
                guest.command('chmod 400 /root/native-host/recovery/*.py; chmod 500 /root/native-host/recovery')
                guest.copy(profile, '/root/native-host/profile.json')
                guest.copy(vm.FIXTURES / 'baseline.json', '/root/native-host/baseline.json')
                for name, target in GUEST_FILES.items():
                    guest.copy(SUPPORT / name, '/root/native-host/' + target)
                # 1. The older release, installed as its README says, with two applications.
                stage('bootstrap', timeout=1500)
                ca = directory / 'proxy-root.crt'
                guest.fetch('/var/lib/komizo-proxy/data/pki/authorities/local/root.crt', ca)
                check('answers_from_outside_' + args.old, True, rows=outside(https_port, ca))
                stage('backup', 'first-' + args.old, check_name='backup_' + args.old)
                old, new = Client(guest, directory, args.old_client, clients[args.old_client]), Client(guest, directory, args.new, clients[args.new])
                def projections(name):
                    value = {}
                    for client in (old, new):
                        value[client.tag] = {'status': client('status', '--host', '127.0.0.1')}
                        for app in HOSTS:
                            value[client.tag][app] = client('inspect', '--host', '127.0.0.1', '--application', app)
                    (args.output / ('client-' + name + '.json')).write_text(json.dumps(value, sort_keys=True, indent=1) + '\n')
                    failed = [key for key, row in value.items() for item in row.values() if item['code']]
                    step('client projections ' + name, failed=failed)
                    return value
                def same(first, second):
                    left = json.loads((args.output / ('client-' + first + '.json')).read_text())
                    right = json.loads((args.output / ('client-' + second + '.json')).read_text())
                    differences = {}
                    for tag in left:
                        for key in left[tag]:
                            a, b = left[tag][key].get('result'), right[tag][key].get('result')
                            if a != b:
                                differences[tag + ' ' + key] = {'before': a, 'after': b}
                    return differences
                def deploy_with(client, label):
                    # A stateful deploy needs a recent backup of the installed release.
                    stage('backup', label + '-before', check_name='backup_before_' + label)
                    stage('request', label, client.tag)
                    request = directory / ('request-' + client.tag + '.json')
                    guest.fetch('/root/native-host/client-request-' + client.tag + '.json', request)
                    value = client('request', '--host', '127.0.0.1', '--file', str(request))
                    request.unlink()
                    step('deploy with client ' + client.tag, code=value['code'], seconds=value['seconds'],
                         phase=value.get('result', {}).get('phase'), ok=value.get('result', {}).get('ok'), stderr=value['stderr'])
                    passed = value['code'] == 0 and value.get('result', {}).get('ok') is True
                    check('deploy_' + label + '_client_' + client.tag, passed, fatal=False, result=value.get('result'))
                    if passed:
                        stage('settle', client.tag, check_name='settle_' + label + '_client_' + client.tag)
                tags = list(dict.fromkeys([*args.old_actions.split(','), args.new]))
                actions = {tag: Actions(guest, directory, tag, ssh_port) for tag in tags}
                previews = iter(range(21, 99))
                def actions_pair(tag, phase):
                    """Deploy, inspect, back up, be refused and preview through one release's delivery actions."""
                    client = 'actions-' + tag
                    submit = actions[tag]
                    results = {}
                    def send(kind, path):
                        local = directory / ('body-' + client + '.json')
                        guest.fetch(path, local)
                        value = submit(local)
                        local.unlink()
                        results[kind] = value
                        return value
                    label = phase + '-' + tag.replace('.', '-')
                    stage('backup', label + '-before', check_name='backup_before_' + label)
                    stage('request', label, client)
                    deployed = send('deploy', '/root/native-host/client-request-' + client + '.json')
                    passed = deployed['ok'] and deployed['receipt'].get('ok') is True
                    if passed:
                        stage('settle', client, check_name='settle_actions_' + label)
                    for kind in ['inspect', 'backup', 'replay']:
                        stage('body', kind, client)
                        send(kind, '/root/native-host/actions-request-' + client + '.json')
                    instance = 'pr-' + str(next(previews))
                    stage('body', 'preview', client, instance)
                    send('preview', '/root/native-host/actions-request-' + client + '.json')
                    stage('body', 'preview-remove', client)
                    send('preview-remove', '/root/native-host/actions-request-' + client + '.json')
                    expected = {'deploy': True, 'inspect': True, 'backup': True, 'replay': False, 'preview': True, 'preview-remove': True}
                    outcome = {kind: results[kind]['ok'] and (kind == 'inspect' or results[kind]['receipt'].get('ok') is True)
                               for kind in expected}
                    evidence.setdefault('actions', {}).setdefault(phase, {})[tag] = results
                    check('actions_' + tag + '_against_' + phase, outcome == expected, fatal=False, outcome=outcome)
                def swap(tag, name, order='dns-first'):
                    with Poller(https_port, ca) as poller:
                        time.sleep(3)
                        stage('swap', 'komizo-box-' + tag, order)
                        time.sleep(10)
                    summary = poller.summary()
                    (args.output / ('poll-' + name + '.json')).write_text(json.dumps(poller.rows, indent=1) + '\n')
                    step('served pages during ' + name, **summary)
                    evidence.setdefault('downtime', {})[name] = summary
                def verify(name, tag, label):
                    stage('snapshot', name)
                    check('answers_from_outside_' + name, True, rows=outside(https_port, ca))
                    projections(name)
                    stage('restart-after-kill', 'pgbox', 'api', check_name='automatic_restart_' + name)
                    stage('backup', name, check_name='backup_' + name)
                    deploy_with(old, label + '-old-client')
                    deploy_with(new, label + '-new-client')
                    for tag in actions:
                        actions_pair(tag, name)
                    check('answers_from_outside_after_deploys_' + name, True, rows=outside(https_port, ca))
                for tag in actions:
                    actions_pair(tag, 'installed-' + args.old)
                stage('snapshot', 'installed-' + args.old)
                projections('installed-' + args.old)
                # 2. Upgrade in place while the applications run.
                swap(args.new, 'upgrade')
                stage('snapshot', 'upgraded')
                stage('compare', 'installed-' + args.old, 'upgraded')
                projections('upgraded')
                differences = same('installed-' + args.old, 'upgraded')
                (args.output / 'projection-differences-upgrade.json').write_text(json.dumps(differences, sort_keys=True, indent=1) + '\n')
                step('client projection differences after upgrade', count=len(differences), keys=sorted(differences))
                verify('after-upgrade', args.new, 'second')
                # 3. Roll back to the older release after deploys on the newer one.
                swap(args.old, 'rollback')
                stage('snapshot', 'rolled-back')
                stage('compare', 'after-upgrade', 'rolled-back')
                verify('after-rollback', args.old, 'third')
                # 4. Upgrade again, then public UDP behind UFW.
                swap(args.new, 'second-upgrade')
                # Repeat the rollback and the upgrade in the procedure's order.
                for number in range(1, 4):
                    swap(args.old, 'cycle-rollback-' + str(number))
                    swap(args.new, 'cycle-upgrade-' + str(number))
                with Poller(https_port, ca) as poller:
                    stage('dns-stress', '10', timeout=1800, check_name='dns_restart_meets_service_start')
                (args.output / 'poll-dns-stress.json').write_text(json.dumps(poller.rows, indent=1) + '\n')
                step('served pages during DNS stress', **poller.summary())
                evidence.setdefault('downtime', {})['dns-stress'] = poller.summary()
                stage('snapshot', 'upgraded-again')
                stage('compare', 'after-rollback', 'upgraded-again')
                check('answers_from_outside_upgraded_again', True, rows=outside(https_port, ca))
                stage('udp', timeout=1200, check_name='udp_behind_ufw')
                def reboot(label):
                    before = guest.command('cat /proc/sys/kernel/random/boot_id', capture_output=True).stdout.strip()
                    began = time.monotonic()
                    guest.command('reboot', timeout=15, check=False)
                    time.sleep(3)
                    guest.ready(process, time.monotonic() + 300)
                    after = guest.command('cat /proc/sys/kernel/random/boot_id', capture_output=True).stdout.strip()
                    check('rebooted_' + label, bool(before) and before != after, seconds=round(time.monotonic() - began, 1))
                # Both firewall forms: each alone admits both ports, survives a reboot and is removed cleanly.
                reboot('conntrack-form')
                stage('udp-check', 'reboot-with-conntrack-form', timeout=600, check_name='udp_conntrack_form_after_reboot')
                stage('udp-remove', 'conntrack', timeout=300, check_name='udp_conntrack_form_removed')
                stage('udp-form', 'user', timeout=600, check_name='udp_user_form')
                reboot('user-form')
                stage('udp-check', 'reboot-with-user-form', timeout=600, check_name='udp_user_form_after_reboot')
                stage('udp-remove', 'user', timeout=300, check_name='udp_user_form_removed')
                stage('udp-form', 'conntrack', timeout=600, check_name='udp_conntrack_form_again')
                check('answers_from_outside_after_reboots', True, rows=outside(https_port, ca))
                # 5. After a UDP release, the older release can no longer start: the point of no return.
                stage('swap', 'komizo-box-' + args.old, 'refused', check_name='rollback_refused_after_udp')
                swap(args.new, 'after-refused-rollback')
                stage('restart-after-kill', 'pgbox', 'api', check_name='automatic_restart_final')
                stage('snapshot', 'final')
                check('answers_from_outside_final', True, rows=outside(https_port, ca))
                # 6. The README's order alone: replace the file and restart only the controller.
                try:
                    swap(args.new, 'readme-only', 'readme')
                    check('readme_only_recovers', True)
                except Exception as error:
                    check('readme_only_recovers', False, fatal=False, error=str(error)[-2000:])
                failed = sorted(name for name, value in evidence['checks'].items() if value != 'passed' and not name.startswith('readme_only'))
                step('finished', failed=failed)
                evidence['ok'] = not failed
            finally:
                try:
                    body = guest.command('cd /root/native-host && python3 -B upgrade.py evidence', timeout=60, capture_output=True, check=False).stdout
                    (args.output / 'guest-report.json').write_bytes(body)
                    logs = guest.command('tail -c 262144 /var/log/messages; ls -la /var/log', timeout=30, capture_output=True, check=False).stdout
                    (args.output / 'guest-messages.log').write_bytes(logs)
                except (OSError, subprocess.SubprocessError):
                    pass
                (args.output / 'evidence.json').write_text(json.dumps(evidence, sort_keys=True, indent=1) + '\n')
                external.close()
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGTERM)
                    try:
                        process.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        os.killpg(process.pid, signal.SIGKILL)
                        process.wait(timeout=5)
    if not evidence.get('ok'):
        raise SystemExit('upgrade trial failed')
    log('upgrade trial passed')


if __name__ == '__main__':
    main()

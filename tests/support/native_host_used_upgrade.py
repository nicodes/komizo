#!/usr/bin/env python3
"""Upgrade Core on a small disposable guest with a long history, go back, and upgrade again.

The guest is the pinned Alpine 3.24 image with one CPU, 960 MiB of memory and no
swap. Its `control` group has 0.3 CPU and 128 MiB. It runs nine applications,
and its store is as large as the one of a server that ran for some months.
native_host_used_upgrade_guest.py has the stages, and scripts/replace-core.sh
replaces the program, as on a real host. This side asks for each
public page from outside the guest, two times each second.

The old version is a release, checked against its checksum and attestation.
The new version is a release too, or a file.
"""
import argparse
from contextlib import contextmanager
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import threading
import time

ROOT = Path(__file__).resolve().parents[2]
SUPPORT = ROOT / 'tests/support'
REPOSITORY = 'nicodes/komizo'


def module(name):
    spec = importlib.util.spec_from_file_location(name, SUPPORT / (name + '.py'))
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


vm = module('native_host_vm')
GUEST_FILES = {
    'native_host_used_upgrade_guest.py': 'used.py', 'native_host_acceptance.py': 'acceptance.py',
    'native_host_used_proxy.py': 'used-proxy.py',
    'native_host_fixture.py': 'fixture_tasks.py', 'native_host_runtime.py': 'fixture_runtime.py',
    'native_host_registry.py': 'fixture_registry.py', 'native_host_postgres.py': 'fixture_postgres.py',
    'native_host_backup.py': 'fixture_backup.py',
}
HOSTS = ['staticbox', 'filesbox', 'pgbox'] + ['app-' + str(number) for number in range(1, 7)]


def log(message):
    print(time.strftime('%H:%M:%S ') + message, flush=True)


def gh(*arguments):
    subprocess.run(['gh', *arguments], check=True, capture_output=True, timeout=300, cwd='/')


def released(directory, tag, name):
    """One file of a release, checked against the checksums and its build attestation."""
    target = directory / tag
    target.mkdir(parents=True, exist_ok=True)
    for asset in ['checksums.txt', name]:
        if not (target / asset).exists():
            gh('release', 'download', tag, '--repo', REPOSITORY, '--pattern', asset, '--dir', str(target))
    rows = [line.split() for line in (target / 'checksums.txt').read_text().splitlines()]
    expected = [row[0] for row in rows if len(row) == 2 and row[1].lstrip('*') == name]
    if expected != [hashlib.sha256((target / name).read_bytes()).hexdigest()]:
        raise ValueError(tag + ' ' + name + ' differs from its release checksum')
    gh('attestation', 'verify', str(target / name), '--repo', REPOSITORY,
        '--signer-workflow', REPOSITORY + '/.github/workflows/release.yml',
        '--source-ref', 'refs/heads/main', '--deny-self-hosted-runners')
    return target / name


class Poller:
    """Fetch one page from outside the guest, two times each second."""
    def __init__(self, port, ca, host):
        self.port, self.ca, self.host = port, ca, host + '.localhost'
        self.rows = []
        self.stopping = threading.Event()
        self.worker = threading.Thread(target=self.run, daemon=True)

    def fetch(self):
        started_at = time.time()
        result = subprocess.run(['curl', '-sS', '-o', '/dev/null', '-w', '%{http_code}', '--max-time', '5',
            '--cacert', str(self.ca), '--resolve', self.host + ':' + str(self.port) + ':127.0.0.1',
            'https://' + self.host + ':' + str(self.port) + '/'], capture_output=True, timeout=15)
        status = int(result.stdout) if len(result.stdout) == 3 and result.stdout.isdigit() else None
        return {'started_at': started_at, 'at': time.time(),
            'ok': result.returncode == 0 and result.stdout == b'200',
            'http_status': status, 'curl_exit_code': result.returncode}

    def run(self):
        while not self.stopping.is_set():
            self.rows.append(self.fetch())
            self.stopping.wait(.5)


class Pages:
    def __init__(self, port, ca):
        self.pollers = {host: Poller(port, ca, host) for host in HOSTS}

    def __enter__(self):
        for poller in self.pollers.values():
            poller.worker.start()
        return self

    def __exit__(self, *_):
        for poller in self.pollers.values():
            poller.stopping.set()
        for poller in self.pollers.values():
            poller.worker.join(timeout=20)

    def summary(self):
        rows = [row for poller in self.pollers.values() for row in poller.rows]
        failed = {host: [row for row in poller.rows if not row['ok']] for host, poller in self.pollers.items()}
        return {'requests': len(rows),
            'first_started_at': min((row['started_at'] for row in rows), default=None),
            'last_completed_at': max((row['at'] for row in rows), default=None),
            'failed': sum(map(len, failed.values())), 'failures': {host: rows[:20] for host, rows in failed.items() if rows}}


@contextmanager
def proxy_watch(guest, title, report):
    """Collect read-only guest diagnostics without changing probe acceptance."""
    if title not in ('second-upgrade', 'refused start'):
        yield
        return
    observations = report.setdefault('proxy_telemetry', {})
    process = None
    ready = False
    clock = {'host_started_at': time.time()}
    try:
        process = subprocess.Popen(['ssh', *guest.arguments, 'root@127.0.0.1',
            'python3 -I -B /root/native-host/used-proxy.py'], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        ready = bool(select.select([process.stdout], [], [], 5)[0]) and process.stdout.readline(16) == b'ready\n'
        if ready:
            clock['host_ready_at'] = time.time()
    except (OSError, ValueError):
        pass
    try:
        yield
    finally:
        clock['host_stop_at'] = time.time()
        record = {'state': 'unavailable', 'reason': 'capture' if ready else 'startup', 'clock': clock}
        observations[title] = record
        if process is not None:
            try:
                if not ready and process.poll() is None:
                    process.terminate()
                body, _ = process.communicate(timeout=6)
                if ready and process.returncode == 0 and len(body) <= 1 << 20:
                    evidence = json.loads(body)
                    if isinstance(evidence, dict) and type(evidence.get('version')) is int and evidence['version'] == 1:
                        record.update(evidence, state='observed')
                        del record['reason']
            except (OSError, ValueError, subprocess.SubprocessError):
                pass
            finally:
                if process.poll() is None:
                    try:
                        process.kill()
                        process.communicate(timeout=5)
                    except (OSError, subprocess.SubprocessError):
                        record['cleanup'] = 'unverified'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--from', dest='old', default='v0.9.0', help='release that is installed first, and that the way back installs')
    parser.add_argument('--to', dest='new', required=True, help='release to upgrade to, or the path of a komizo-box')
    parser.add_argument('--output', type=Path, default=ROOT / '.artifacts/native-used-upgrade')
    args = parser.parse_args()
    if not os.access('/dev/kvm', os.R_OK | os.W_OK):
        raise ValueError('the upgrade trial requires accessible KVM')
    args.output.mkdir(parents=True, mode=0o700, exist_ok=False)
    baseline = json.loads((vm.FIXTURES / 'baseline.json').read_text())
    image_record = vm.fixture_image_download_record(baseline)
    source = subprocess.check_output(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'], text=True).strip()
    sources = module('native_host_recovery').Sources(ROOT, source=source, repository_id=os.environ.get('GITHUB_REPOSITORY_ID', ''))
    report = {'from': args.old, 'to': args.new, 'source': source, 'pages': {}, 'stages': {}}
    with vm.OwnedDirectory(args.output) as disposable:
        directory = disposable.path
        name = 'komizo-box_Linux_x86_64'
        binaries = {'old': released(directory / 'releases', args.old, name),
            'new': Path(args.new).resolve() if '/' in args.new else released(directory / 'releases', args.new, name)}
        report['sha256'] = {key: hashlib.sha256(path.read_bytes()).hexdigest() for key, path in binaries.items()}
        proxy = [released(directory / 'releases', args.old, item) for item in ['caddy_Linux_x86_64', 'caddy_Linux_x86_64.json']]
        report['caddy_sha256'] = hashlib.sha256(proxy[0].read_bytes()).hexdigest()
        # The upgrade replaces only komizo-box, so both versions must accept the same Caddy.
        if report['caddy_sha256'] not in json.dumps(baseline):
            raise ValueError('the old release has another Caddy than this source')
        owner, submit, host = (vm.key(directory, key) for key in ['owner', 'submission', 'host'])
        base = directory / 'base.qcow2'
        log('Downloading and authenticating the signed pinned Alpine cloud image')
        vm.download(image_record, base)
        vm.authenticate_image(image_record, base, directory)
        recipient = directory / 'recipient.crt'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(directory / 'recipient.key'),
            '-out', str(recipient), '-days', '2', '-subj', '/CN=disposable-native-owner'], check=True, capture_output=True, timeout=60)
        bundle = sources.bundle(directory, recipient)
        profile = directory / 'profile.json'
        profile.write_text(json.dumps({**sources.profile('bounded'), 'source_candidate': False}))
        config, metadata, seed = directory / 'user-data', directory / 'meta-data', directory / 'seed.iso'
        config.write_text('#cloud-config\n' + json.dumps({**vm.fixture_cloud_options(),
            'users': [vm.fixture_root_user(owner.with_suffix('.pub').read_text().strip())],
            'ssh_keys': {'ed25519_private': host.read_text(), 'ed25519_public': host.with_suffix('.pub').read_text().strip()},
            **vm.fixture_package_bootstrap(baseline)}))
        config.chmod(0o600)
        metadata.write_text(json.dumps({'instance-id': 'komizo-used-upgrade', 'local-hostname': 'used-host'}))
        vm.run(['cloud-localds', str(seed), str(config), str(metadata)])
        overlay = directory / 'guest.qcow2'
        vm.run(['qemu-img', 'create', '-q', '-f', 'qcow2', '-F', 'qcow2', '-b', str(base), str(overlay), '16G'])
        ssh_port, https_port = vm.port(), vm.port()
        network = vm.user_network(ssh_port, {}) + ',hostfwd=tcp:127.0.0.1:' + str(https_port) + '-:443'
        guest = vm.Guest(directory, owner, host.with_suffix('.pub'), ssh_port)

        def stage(*words, timeout=1800):
            log('Stage ' + ' '.join(words))
            began = time.monotonic()
            guest.command('cd /root/native-host && python3 -B used.py ' + ' '.join(words), timeout=timeout)
            report['stages'][' '.join(words)] = round(time.monotonic() - began, 1)

        def watched(title, *words):
            """One stage in which each public page must answer all the time."""
            pages = Pages(https_port, ca)
            try:
                with proxy_watch(guest, title, report), pages:
                    time.sleep(5)
                    stage(*words)
                    time.sleep(10)
            finally:
                report['pages'][title] = pages.summary()
                log('Pages during ' + title + ': ' + json.dumps(report['pages'][title])[:1500])
            if report['pages'][title]['failed']:
                problems.append(title + ': a public page did not answer')

        problems = []
        with (args.output / 'console.log').open('wb') as stream:
            driver = os.getpid()
            process = subprocess.Popen(['qemu-system-x86_64', '-no-user-config', '-display', 'none',
                '-machine', 'q35,accel=kvm', '-cpu', 'host', '-m', '960', '-smp', '1',
                '-drive', 'file=' + str(overlay) + ',if=virtio,format=qcow2',
                '-drive', 'file=' + str(seed) + ',if=virtio,format=raw,readonly=on',
                '-netdev', network, '-device', 'virtio-net-pci,netdev=net0', '-serial', 'stdio', '-monitor', 'none',
                '-device', 'virtio-rng-pci'], stdout=stream, stderr=stream, start_new_session=True,
                preexec_fn=lambda: vm.parent_lifetime(driver))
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
                report['guest'] = guest.command('nproc; grep -E "MemTotal|SwapTotal" /proc/meminfo', capture_output=True).stdout.decode().split('\n')
                guest.copy(binaries['old'], '/usr/local/bin/komizo-box')
                guest.command('install -d -m 700 /root/replace-core')
                guest.copy(ROOT / 'scripts/replace-core.sh', '/root/replace-core/replace-core.sh')
                guest.command('chmod 600 /root/replace-core/replace-core.sh')
                for key, path in binaries.items():
                    guest.copy(path, '/root/replace-core/komizo-box-' + key)
                guest.copy(proxy[0], '/usr/local/bin/caddy')
                guest.command('install -d -m 755 /etc/komizo-proxy')
                guest.copy(proxy[1], '/etc/komizo-proxy/binary.json')
                guest.copy(submit.with_suffix('.pub'), '/root/native-host/submission.pub')
                guest.copy(recipient, '/root/native-host/recipient.crt')
                guest.copy(bundle, '/root/native-host/capture-pgbox.bundle')
                guest.command('chmod 644 /etc/komizo-proxy/binary.json; chmod 755 /usr/local /usr/local/bin /usr/local/bin/komizo-box '
                    '/usr/local/bin/caddy; chmod 600 /root/native-host/submission.pub; chmod 700 /root/native-host/capture-pgbox.bundle; '
                    'install -d -m 700 /root/native-host/recovery')
                for key, body in sources.helpers.items():
                    path = directory / key
                    path.write_bytes(body)
                    guest.copy(path, '/root/native-host/recovery/' + key)
                guest.command('chmod 400 /root/native-host/recovery/*.py; chmod 500 /root/native-host/recovery')
                guest.copy(profile, '/root/native-host/profile.json')
                guest.copy(vm.FIXTURES / 'baseline.json', '/root/native-host/baseline.json')
                for key, target in GUEST_FILES.items():
                    guest.copy(SUPPORT / key, '/root/native-host/' + target)
                stage('bootstrap')
                ca = directory / 'proxy-root.crt'
                guest.fetch('/var/lib/komizo-proxy/data/pki/authorities/local/root.crt', ca)
                stage('seed')
                # The old version with the long history is the comparison.
                watched('old restart', 'swap', 'old', 'old-restart')
                stage('checks', 'old')
                for title, version in [('upgrade', 'new'), ('way-back', 'old'), ('second-upgrade', 'new')]:
                    stage('block')
                    watched(title, 'swap', version, title)
                    stage('checks', title)
                watched('interrupted restart', 'interrupted')
                stage('checks', 'after-interrupted-restart')
                watched('refused start', 'refused')
                stage('checks', 'after-refused-start')
                watched('last upgrade', 'swap', 'new', 'last-upgrade')
            except (ValueError, OSError, subprocess.SubprocessError) as error:
                problems.append(str(error)[:2000])
                log('FAILED ' + str(error)[:2000])
            finally:
                try:
                    body = guest.command('cd /root/native-host && python3 -B used.py evidence', timeout=60, capture_output=True).stdout
                    report['guest_report'] = json.loads(body)
                    logs = guest.command('tail -c 524288 /var/log/messages', timeout=30, capture_output=True, check=False).stdout
                    (args.output / 'guest-messages.log').write_bytes(logs)
                except (OSError, ValueError, subprocess.SubprocessError) as error:
                    log('The evidence could not be read: ' + type(error).__name__)
                report['problems'] = problems
                (args.output / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=1) + '\n')
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGTERM)
                    try:
                        process.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        os.killpg(process.pid, signal.SIGKILL)
                        process.wait(timeout=5)
    if problems:
        raise SystemExit('upgrade trial failed: ' + '; '.join(problems)[:3000])
    log('upgrade trial passed')


if __name__ == '__main__':
    main()

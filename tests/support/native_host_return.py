#!/usr/bin/env python3
"""Fail deployments on a disposable guest and show that the old release returns.

The guest is the pinned Alpine 3.24 image with two CPUs and 2 GiB of memory. It
runs a static application, one with a service and no data, and one with
PostgreSQL. native_host_return_guest.py lists the cases. This side asks for
each public page from outside the guest and counts the seconds away.

Core must be built with the feature `fault-injection`. Such a build can fail at
named points. A release cannot, and tests/fault_injection.rs proves that.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shlex
import signal
import subprocess
import threading
import time

ROOT = Path(__file__).resolve().parents[2]
SUPPORT = ROOT / 'tests/support'


def module(name):
    spec = importlib.util.spec_from_file_location(name, SUPPORT / (name + '.py'))
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


vm = module('native_host_vm')
GUEST_FILES = {
    'native_host_return_guest.py': 'returns.py', 'native_host_return_restart_guest.py': 'restarts.py',
    'native_host_acceptance.py': 'acceptance.py',
    'native_host_fixture.py': 'fixture_tasks.py', 'native_host_runtime.py': 'fixture_runtime.py',
    'native_host_registry.py': 'fixture_registry.py', 'native_host_postgres.py': 'fixture_postgres.py',
}
HOSTS = {'staticbox': 'staticbox.localhost', 'plainbox': 'plainbox.localhost', 'pgbox': 'pgbox.localhost',
    'freshbox': 'freshbox.localhost', 'lastbox': 'lastbox.localhost', 'preview': 'pr-61.preview.localhost'}
RETURNS, RESTARTS = 'returns.py', 'restarts.py'
GROUP_PROGRAMS = {'failures': RETURNS, 'stop': RESTARTS, 'reset': RESTARTS}
# Move these cases from the longest job without changing their guest stages.
TRANSFERRED = {
    'stop': ('plain-stop', 'plain-new-network', 'plain-crash', 'plain-job-created', 'plain-unhealthy', 'plain-proxy-once',
        'plain-not-ready', 'plain-capacity-settle', 'plain-ready-record', 'plain-deadline'),
    'reset': ('static-stop', 'static-not-ready'),
}


def partition_cases(catalogs):
    """Keep each group's original order and append failures in source order."""
    failures = catalogs['failures']
    moved = [name for names in TRANSFERRED.values() for name in names]
    originals = [name for cases in catalogs.values() for name in cases]
    if len(originals) != len(set(originals)):
        raise ValueError('the original Return case groups have duplicate names')
    if len(moved) != len(set(moved)) or not set(moved) <= failures.keys():
        raise ValueError('a transferred Return case is repeated or absent from the failures')
    return {
        'failures': ({name: case for name, case in failures.items() if name not in moved}, {}),
        **{group: (catalogs[group], {name: case for name, case in failures.items() if name in TRANSFERRED[group]})
            for group in ('stop', 'reset')},
    }


def log(message):
    print(time.strftime('%H:%M:%S ') + message, flush=True)


class Poller:
    """Fetch one page from outside the guest, two times each second."""
    PAUSE = .5

    def __init__(self, port, ca, host):
        self.port, self.ca, self.host = port, ca, host
        self.rows = []
        self.stopping = threading.Event()
        self.worker = threading.Thread(target=self.run, daemon=True)

    def fetch(self):
        began = time.monotonic()
        result = subprocess.run(['curl', '-sS', '-o', '/dev/null', '-w', '%{http_code}', '--max-time', '3',
            '--cacert', str(self.ca), '--resolve', self.host + ':' + str(self.port) + ':127.0.0.1',
            'https://' + self.host + ':' + str(self.port) + '/'], capture_output=True, timeout=10)
        status = result.stdout.decode().strip()
        return {'at': round(began, 3), 'ok': result.returncode == 0 and status == '200', 'status': status}

    def run(self):
        while not self.stopping.is_set():
            self.rows.append(self.fetch())
            self.stopping.wait(self.PAUSE)

    def __enter__(self):
        self.worker.start()
        return self

    def __exit__(self, *_):
        self.stopping.set()
        self.worker.join(timeout=15)

    def away(self):
        """The seconds from the first failed answer to the next correct one, for each gap."""
        self.stopping.set()
        self.worker.join(timeout=15)
        self.rows.append(self.fetch())
        gaps, began = [], None
        for row in self.rows:
            if not row['ok'] and began is None:
                began = row['at']
            elif row['ok'] and began is not None:
                gaps.append(round(row['at'] - began, 1))
                began = None
        if began is not None:
            gaps.append(None)
        return {'requests': len(self.rows), 'failed': sum(not row['ok'] for row in self.rows),
            'gaps': gaps, 'seconds': None if None in gaps else round(sum(gaps), 1)}


def table(report, away):
    lines = ['| Row | Application | How | Expected | Phase | Return | Seconds of the operation | Seconds away | Volumes and rows | Next |',
        '| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |']
    for name, value in report['cases'].items():
        record = value.get('return') or {}
        seconds = away.get(name, {}).get('seconds')
        lines.append('| ' + ' | '.join([value['row'], value['application'] + (' preview' if value['instance'] != 'production' else ''),
            name + ': ' + value['how'], value['expected'], str(value['result'].get('phase') or value['result'].get('kind') or value['result'].get('error', ''))[:60],
            str(record.get('state', '-')) + (' (' + record['reason'] + ')' if record.get('reason') else ''),
            str(value['seconds']), 'stays away' if seconds is None else str(seconds),
            'PROBLEM: ' + '; '.join(value['problems'])[:300] if value.get('problems')
                else 'not compared' if 'problems' not in value
                else 'old rows kept, one new row of the job' if value.get('rows_added') else 'equal',
            'passed' if value.get('next') else 'FAILED']) + ' |')
    return '\n'.join(lines) + '\n'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True, help='komizo-box, built with the feature fault-injection')
    parser.add_argument('--client', type=Path, required=True, help='komizo, the client that the owner uses')
    parser.add_argument('--proxy-binary', type=Path, required=True)
    parser.add_argument('--proxy-receipt', type=Path, required=True)
    parser.add_argument('--only', default='', help='run only the cases whose names have one of these words, separated by commas')
    parser.add_argument('--group', default='failures', choices=GROUP_PROGRAMS,
        help='trial partition: deployment failures, controller stops, or guest resets')
    parser.add_argument('--output', type=Path, default=ROOT / '.artifacts/native-return')
    args = parser.parse_args()
    if not os.access('/dev/kvm', os.R_OK | os.W_OK):
        raise ValueError('the return trial requires accessible KVM')
    if b'KOMIZO-FAULT-INJECTION' not in args.binary.read_bytes():
        raise ValueError('the return trial requires a build with fault points')
    args.output.mkdir(parents=True, mode=0o700, exist_ok=False)
    baseline = json.loads((vm.FIXTURES / 'baseline.json').read_text())
    image_record = vm.fixture_image_download_record(baseline)
    source = subprocess.check_output(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'], text=True).strip()
    sources = module('native_host_recovery').Sources(ROOT, source=source, repository_id=os.environ.get('GITHUB_REPOSITORY_ID', ''))
    away, failed, handoff = {}, [], {}
    report = None
    with vm.OwnedDirectory(args.output) as disposable:
        directory = disposable.path
        owner, submit, host = (vm.key(directory, name) for name in ['owner', 'submission', 'host'])
        base = directory / 'base.qcow2'
        log('Downloading and authenticating the signed pinned Alpine cloud image')
        vm.download(image_record, base)
        vm.authenticate_image(image_record, base, directory)
        recipient = directory / 'recipient.crt'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(directory / 'recipient.key'),
            '-out', str(recipient), '-days', '2', '-subj', '/CN=disposable-native-owner'], check=True, capture_output=True, timeout=60)
        bundle = sources.bundle(directory, recipient)
        profile = directory / 'profile.json'
        profile.write_text(json.dumps({**sources.profile('functional'), 'source_candidate': False}))
        config, metadata, seed = directory / 'user-data', directory / 'meta-data', directory / 'seed.iso'
        config.write_text('#cloud-config\n' + json.dumps({**vm.fixture_cloud_options(),
            'users': [vm.fixture_root_user(owner.with_suffix('.pub').read_text().strip())],
            'ssh_keys': {'ed25519_private': host.read_text(), 'ed25519_public': host.with_suffix('.pub').read_text().strip()},
            **vm.fixture_package_bootstrap(baseline)}))
        config.chmod(0o600)
        metadata.write_text(json.dumps({'instance-id': 'komizo-return-trial', 'local-hostname': 'return-host'}))
        vm.run(['cloud-localds', str(seed), str(config), str(metadata)])
        overlay = directory / 'guest.qcow2'
        vm.run(['qemu-img', 'create', '-q', '-f', 'qcow2', '-F', 'qcow2', '-b', str(base), str(overlay), '16G'])
        ssh_port, https_port = vm.port(), vm.port()
        network = vm.user_network(ssh_port, {}) + ',hostfwd=tcp:127.0.0.1:' + str(https_port) + '-:443'
        guest = vm.Guest(directory, owner, host.with_suffix('.pub'), ssh_port)

        def command(program, *words):
            return 'cd /root/native-host && ' + shlex.join(['python3', '-B', program, *words])

        def stage(program, *words):
            guest.command(command(program, *words), timeout=1500)

        def read(program, *words):
            return json.loads(guest.command(command(program, *words), timeout=60, capture_output=True).stdout)

        def cut_off(program, name):
            """The guest resets during this stage, so nobody closes the connection."""
            result = vm.run(['ssh', '-o', 'ServerAliveInterval=3', '-o', 'ServerAliveCountMax=4', *guest.arguments,
                'root@127.0.0.1', command(program, 'execute', name)], timeout=600, check=False)
            if result.returncode != 255:
                raise ValueError('the guest did not reset: ' + str(result.returncode))
            guest.ready(process, time.monotonic() + 240)

        def attempt(program, name, selected):
            app = selected['app']
            if selected['stopped']:
                stage(program, 'base', app, 'stopped')
            page = HOSTS['preview' if selected['instance'] != 'production' else app]
            with Poller(https_port, ca, page) as poller:
                time.sleep(2)
                try:
                    if selected.get('kill') == 'reset':
                        cut_off(program, name)
                    else:
                        stage(program, 'execute', name)
                    if selected.get('kill'):
                        stage(program, 'resumed', name)
                    if selected.get('again'):
                        stage(program, 'again', name)
                finally:
                    time.sleep(2)
                    away[name] = poller.away()
            if selected['end'] == 'interrupted':
                stage(program, 'interrupted', name)
            stage(program, 'after', name)

        def run_cases(program, cases):
            for name, selected in cases.items():
                log('Case ' + name + ' (row ' + selected['row'] + ')')
                try:
                    attempt(program, name, selected)
                except (ValueError, OSError, subprocess.SubprocessError) as error:
                    failed.append(name)
                    log('FAILED ' + name + ': ' + type(error).__name__)
                    try:
                        stage(program, 'reset', selected['app'])
                    except (ValueError, OSError, subprocess.SubprocessError):
                        log('The application ' + selected['app'] + ' could not be reset')

        with (args.output / 'console.log').open('wb') as stream:
            driver = os.getpid()
            process = subprocess.Popen(['qemu-system-x86_64', '-no-user-config', '-display', 'none',
                '-machine', 'q35,accel=kvm', '-cpu', 'host', '-m', '2048', '-smp', '2',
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
                guest.copy(args.binary, '/usr/local/bin/komizo-box')
                guest.copy(args.client, '/usr/local/bin/komizo')
                guest.copy(args.proxy_binary, '/usr/local/bin/caddy')
                guest.command('install -d -m 755 /etc/komizo-proxy')
                guest.copy(args.proxy_receipt, '/etc/komizo-proxy/binary.json')
                guest.copy(submit.with_suffix('.pub'), '/root/native-host/submission.pub')
                guest.copy(recipient, '/root/native-host/recipient.crt')
                guest.copy(bundle, '/root/native-host/capture-pgbox.bundle')
                guest.command('chmod 644 /etc/komizo-proxy/binary.json; chmod 755 /usr/local /usr/local/bin /usr/local/bin/komizo-box /usr/local/bin/komizo '
                    '/usr/local/bin/caddy; chmod 600 /root/native-host/submission.pub; chmod 700 /root/native-host/capture-pgbox.bundle; '
                    'install -d -m 700 /root/native-host/recovery')
                for name, body in sources.helpers.items():
                    path = directory / name
                    path.write_bytes(body)
                    guest.copy(path, '/root/native-host/recovery/' + name)
                guest.command('chmod 400 /root/native-host/recovery/*.py; chmod 500 /root/native-host/recovery')
                guest.copy(profile, '/root/native-host/profile.json')
                guest.copy(vm.FIXTURES / 'baseline.json', '/root/native-host/baseline.json')
                for name, target in GUEST_FILES.items():
                    guest.copy(SUPPORT / name, '/root/native-host/' + target)
                log('Installing Core and the applications')
                stage(RETURNS, 'bootstrap')
                ca = directory / 'proxy-root.crt'
                guest.fetch('/var/lib/komizo-proxy/data/pki/authorities/local/root.crt', ca)
                catalogs = {group: read(program, 'cases', group) for group, program in GROUP_PROGRAMS.items()}
                words = [word for word in args.only.split(',') if word]
                original, appended = (
                    {name: case for name, case in cases.items() if not words or any(word in name for word in words)}
                    for cases in partition_cases(catalogs)[args.group]
                )
                run_cases(GROUP_PROGRAMS[args.group], original)
                for app in dict.fromkeys(case['app'] for case in appended.values()):
                    log('Checking the ' + app + ' fixture before the appended failure cases')
                    handoff[app] = read(RETURNS, 'fixture-ready', app)
                run_cases(RETURNS, appended)
            finally:
                try:
                    report = read(RETURNS, 'evidence')
                    (args.output / 'report.json').write_text(json.dumps({**report, 'away': away, 'failed': failed,
                        'handoff': handoff}, sort_keys=True, indent=1) + '\n')
                    text = table(report, away)
                    (args.output / 'table.md').write_text(text)
                    print(text, flush=True)
                    if summary := os.environ.get('GITHUB_STEP_SUMMARY'):
                        with open(summary, 'a') as output:
                            output.write(text)
                    logs = guest.command('tail -c 262144 /var/log/messages', timeout=30, capture_output=True, check=False).stdout
                    (args.output / 'guest-messages.log').write_bytes(logs)
                except (OSError, ValueError, subprocess.SubprocessError) as error:
                    log('The evidence could not be read: ' + type(error).__name__)
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGTERM)
                    try:
                        process.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        os.killpg(process.pid, signal.SIGKILL)
                        process.wait(timeout=5)
    if failed:
        raise SystemExit('return trial failed: ' + ', '.join(failed))
    if report is None or report['cases'].keys() != original.keys() | appended.keys() or any(
            not case.get('next') for case in report['cases'].values()):
        raise SystemExit('the Return report does not prove a next operation for each selected case')
    log('return trial passed')


if __name__ == '__main__':
    main()

"""Boot the signed Alpine fixture and prove backup settlement on the exact candidate."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time

import native_host_vm as vm
from native_host_recovery import Sources


SUPPORT = Path(__file__).resolve().parent
GUEST_ROOT = '/root/native-host/'
GUEST_FILES = {
    'native_host_acceptance.py': 'acceptance.py',
    'native_host_backup.py': 'fixture_backup.py',
    'native_host_backup_limit.py': 'fixture_backup_limit.py',
    'native_host_fixture.py': 'fixture_tasks.py',
    'native_host_postgres.py': 'fixture_postgres.py',
    'native_host_registry.py': 'fixture_registry.py',
    'native_host_runtime.py': 'fixture_runtime.py',
    'backup_deadline_guest_case.py': 'backup_deadline_guest_case.py',
}
CHECKS = [
    'stopped_backup_settles',
    'stopped_backup_settles_with_a_full_disk',
    'stopped_backup_cleanup_after_the_deadline',
    'stopped_backup_foreign_file_blocks',
    'stopped_backup_changed_record_blocks',
    'stopped_dump_leaves_no_session',
    'backup_after_a_stopped_dump',
    'interrupted_backup_repaired_after_restart',
    'interrupted_backup_foreign_file_blocks',
    'interrupted_backup_keeps_a_finished_export',
    'interrupted_backup_repaired_after_reboot',
    'deployment_after_a_stopped_backup',
    'deployment_after_a_stopped_backup_survives_reboot',
]


def boot_id(guest):
    return guest.command('cat /proc/sys/kernel/random/boot_id', capture_output=True).stdout.strip()


def reboot(guest, process):
    previous = boot_id(guest)
    guest.command('reboot', timeout=15, check=False)
    time.sleep(3)
    guest.ready(process, time.monotonic() + 240)
    current = boot_id(guest)
    if not current or current == previous:
        raise ValueError('the guest did not perform a real reboot')


def provision(guest, directory, baseline, sources, args, submit, bundle, recipient):
    guest.copy(args.binary, '/usr/local/bin/komizo-box')
    binary_sha = hashlib.sha256(args.binary.read_bytes()).hexdigest()
    installed = guest.command('sha256sum /usr/local/bin/komizo-box', capture_output=True).stdout
    if installed.decode().split()[0] != binary_sha:
        raise ValueError('guest Core differs from the candidate binary')
    guest.copy(args.proxy_binary, '/usr/local/bin/caddy')
    guest.command('install -d -m 755 /etc/komizo-proxy')
    guest.copy(args.proxy_receipt, '/etc/komizo-proxy/binary.json')
    guest.copy(submit.with_suffix('.pub'), GUEST_ROOT + 'submission.pub')
    guest.copy(recipient, GUEST_ROOT + 'recipient.crt')
    guest.copy(bundle, GUEST_ROOT + 'capture-pgbox.bundle')
    bundle_digest = hashlib.sha256(bundle.read_bytes()).hexdigest()
    installed = guest.command('sha256sum /root/native-host/capture-pgbox.bundle', capture_output=True).stdout
    if installed.decode().split()[0] != bundle_digest:
        raise ValueError('guest capture bundle differs from the candidate source bundle')
    guest.command('install -d -m 700 /root/native-host/recovery')
    for name, body in sources.helpers.items():
        path = directory / name
        path.write_bytes(body)
        guest.copy(path, GUEST_ROOT + 'recovery/' + name)
    guest.command('chmod 400 /root/native-host/recovery/*.py; chmod 500 /root/native-host/recovery')
    profile = directory / 'profile.json'
    profile.write_text(json.dumps({**sources.profile('functional'), 'source_candidate': False}))
    guest.copy(profile, GUEST_ROOT + 'profile.json')
    guest.copy(baseline, GUEST_ROOT + 'baseline.json')
    for name, target in GUEST_FILES.items():
        guest.copy(SUPPORT / name, GUEST_ROOT + target)
    guest.command('chmod 755 /usr/local /usr/local/bin /usr/local/bin/komizo-box /usr/local/bin/caddy; '
                  'chmod 644 /etc/komizo-proxy/binary.json; chmod 600 /root/native-host/submission.pub; '
                  'chmod 700 /root/native-host/capture-pgbox.bundle')
    guest.command('python3 /root/native-host/acceptance.py bootstrap', timeout=300)
    return binary_sha


def evidence(guest, revision, binary_sha):
    report = json.loads(guest.command('cat /root/native-host/report.json', capture_output=True).stdout)
    return {
        'source': {'revision': revision, 'binary_sha256': binary_sha},
        'checks': {name: report['checks'][name] for name in CHECKS if name in report['checks']},
        'deployment_after_timeout': report.get('deployment_after_timeout'),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--proxy-binary', type=Path, required=True)
    parser.add_argument('--proxy-receipt', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if not os.access('/dev/kvm', os.R_OK | os.W_OK):
        raise ValueError('the proof requires accessible KVM')
    baseline = vm.FIXTURES / 'baseline.json'
    fixture = json.loads(baseline.read_text())
    sources = Sources(vm.ROOT, source=os.environ['NATIVE_HOST_SOURCE'],
                      repository_id=os.environ['GITHUB_REPOSITORY_ID'])
    args.output.mkdir(parents=True, mode=0o700)
    with vm.OwnedDirectory(args.output) as owned:
        directory = owned.path
        owner, submit, host = (vm.key(directory, name) for name in ['owner', 'submission', 'host'])
        base = directory / 'base.qcow2'
        image = vm.fixture_image_download_record(fixture)
        vm.download(image, base)
        vm.authenticate_image(image, base, directory)
        recipient = directory / 'recipient.crt'
        vm.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                '-keyout', str(directory / 'recipient.key'), '-out', str(recipient),
                '-days', '2', '-subj', '/CN=disposable-native-owner'], capture_output=True)
        bundle = sources.bundle(directory, recipient)
        config, metadata, seed = (directory / name for name in ['user-data', 'meta-data', 'seed.iso'])
        config.write_text('#cloud-config\n' + json.dumps({
            **vm.fixture_cloud_options(),
            'users': [vm.fixture_root_user(owner.with_suffix('.pub').read_text().strip())],
            'ssh_keys': {'ed25519_private': host.read_text(), 'ed25519_public': host.with_suffix('.pub').read_text().strip()},
            **vm.fixture_package_bootstrap(fixture),
        }))
        config.chmod(0o600)
        metadata.write_text(json.dumps({'instance-id': 'backup-deadline-proof', 'local-hostname': 'backup-proof'}))
        vm.run(['cloud-localds', str(seed), str(config), str(metadata)])
        disk = directory / 'guest.qcow2'
        vm.run(['qemu-img', 'create', '-q', '-f', 'qcow2', '-F', 'qcow2', '-b', str(base), str(disk), '16G'])
        port = vm.port()
        guest = vm.Guest(directory, owner, host.with_suffix('.pub'), port)
        parent = os.getpid()
        with (directory / 'console.log').open('wb') as console:
            process = subprocess.Popen([
                'qemu-system-x86_64', '-no-user-config', '-display', 'none',
                '-machine', 'q35,accel=kvm', '-cpu', 'host', '-m', '2048', '-smp', '2',
                '-drive', f'file={disk},if=virtio,format=qcow2',
                '-drive', f'file={seed},if=virtio,format=raw,readonly=on',
                '-netdev', vm.user_network(port, {}), '-device', 'virtio-net-pci,netdev=net0',
                '-serial', 'stdio', '-monitor', 'none', '-device', 'virtio-rng-pci',
            ], stdout=console, stderr=console, start_new_session=True,
                preexec_fn=lambda: vm.parent_lifetime(parent))
            owned.process = process
            print('Booting the pinned Alpine guest', flush=True)
            guest.ready(process, time.monotonic() + 600)
            guest.copy(SUPPORT / 'native_host_alpine.py', GUEST_ROOT + 'alpine-boot.py')
            guest.command('mountpoint -q /sys/kernel/security || mount -t securityfs securityfs /sys/kernel/security')
            guest.command('python3 -I -B /root/native-host/alpine-boot.py')
            reboot(guest, process)
            binary_sha = provision(guest, directory, baseline, sources, args, submit, bundle, recipient)
            try:
                print('Testing hung backups and Core restart', flush=True)
                guest.command('python3 -B /root/native-host/backup_deadline_guest_case.py exercise', timeout=600)
                print('Rebooting during a backup with the fixture registry offline', flush=True)
                reboot(guest, process)
                guest.command('python3 -B /root/native-host/backup_deadline_guest_case.py verify-reboot', timeout=180)
            except (OSError, ValueError, subprocess.SubprocessError):
                try:
                    partial = evidence(guest, sources.revision, binary_sha)
                    (args.output / 'backup-deadline-partial.json').write_text(json.dumps(partial, indent=2) + '\n')
                except (OSError, ValueError, subprocess.SubprocessError) as error:
                    print('Could not preserve partial guest evidence: ' + type(error).__name__, flush=True)
                raise
            proof = evidence(guest, sources.revision, binary_sha)
            if proof['checks'] != dict.fromkeys(CHECKS, 'passed') or not proof['deployment_after_timeout']:
                raise ValueError(proof)
            result = json.dumps(proof, indent=2) + '\n'
            print(result, end='')
    (args.output / 'backup-deadline-proof.json').write_text(result)


if __name__ == '__main__':
    main()

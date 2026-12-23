#!/usr/bin/env python3
"""Prove granted public UDP ports on the real guest, behind an owner firewall.

The driver outside the guest runs `scenario` before the final reboot and `boot`
after it. Each external datagram is requested as one JSON line on stdout and its
observation returns as one JSON line on stdin, so a packet always enters through
the guest's network device. Numbers in comments are the request's criteria.
"""
from collections import namedtuple
from concurrent.futures import ThreadPoolExecutor
import copy
import json
import os
from pathlib import Path
import secrets
import socket
import struct
import sys
import time

from acceptance import ROOT, BINARY, run, write, service_active
import fixture_registry as registry
import fixture_runtime as runtime
import fixture_tasks

APP = 'udpbox'
NAME = 'echo-main'
PREFIX = 'KOMIZO_UDP_ECHO_MAIN_'
CONTAINER_PORT = 7000
PRODUCTION = 24100
POOL = [24200, 24201]  # Exactly two ports; a third preview must be refused.
STATE = Path('/var/lib/komizo')
LEDGER = STATE / 'udp-ports.json'
OBSERVATION = ROOT / 'udp-observation.json'
OWNER = 'native-fixture-owner-firewall'
OWNER_RULES = Path('/etc/' + OWNER + '.nft')
OWNER_LISTING = ROOT / 'udp-owner-table'
BORROWER = 'native-fixture-udp-borrower'
# Every reply names the port injected into the answering container, one identity
# per container start, and the sender that the container's own kernel reports
# for the connected socket. One dd reads one datagram and one printf writes one;
# the listener then opens again.
ECHO = ('launch=$(/bin/busybox cat /proc/sys/kernel/random/uuid); export launch; '
        'while :; do /bin/busybox nc -u -l -p ' + str(CONTAINER_PORT) + ' -e /bin/busybox sh -c '
        '\'body=$(/bin/busybox dd bs=2048 count=1 2>/dev/null); peer=; '
        'for table in udp udp6; do while read -r slot local remote rest; do case $local in *:' + format(CONTAINER_PORT, '04X') + ') peer=$remote;; esac; '
        'done </proc/net/$table; done; printf "%s %s %s %s" "$' + PREFIX + 'PUBLIC_PORT" "$launch" "$peer" "$body"\''
        ' || /bin/busybox sleep 1; done')
Answer = namedtuple('Answer', 'port launch sender payload')
Datagram = namedtuple('Datagram', 'source destination body')


def require(value, message):
    if not value:
        raise ValueError(message)


def answer(text):
    """Decode one echo; the kernel prints IPv4 addresses in host byte order.

    The listener is a dual-stack socket, which reports an IPv4-mapped address.
    """
    fields = (text or '').split(' ')
    require(len(fields) == 4 and all(fields), 'external UDP echo did not return: ' + repr(text))
    address, port = fields[2].split(':')
    address = address.removeprefix('0000000000000000FFFF0000')
    require(len(address) == 8, 'container reported a sender that is not IPv4: ' + fields[2])
    return Answer(int(fields[0]), fields[1], (socket.inet_ntoa(bytes.fromhex(address)[::-1]), int(port, 16)), fields[3])


def datagram(packet):
    """The UDP datagram in one captured IPv4 packet, or nothing."""
    if len(packet) < 28 or packet[0] >> 4 != 4 or packet[9] != socket.IPPROTO_UDP:
        return None
    start = (packet[0] & 15) * 4
    if len(packet) < start + 8 or struct.unpack('!H', packet[6:8])[0] & 0x3fff:
        return None
    source, destination, size = struct.unpack('!HHH', packet[start:start + 6])
    return Datagram((socket.inet_ntoa(packet[12:16]), source), (socket.inet_ntoa(packet[16:20]), destination),
                    packet[start + 8:start + size].decode(errors='replace'))


class Tap:
    """Watch UDP on one guest device, or on every device inside one container."""
    def __init__(self, *, device=None, pid=None):
        everything = 3  # ETH_P_ALL also shows what this side transmits.
        with open('/proc/thread-self/ns/net') as home:
            try:
                if pid is not None:
                    with open('/proc/' + str(pid) + '/ns/net') as target:
                        os.setns(target.fileno(), os.CLONE_NEWNET)
                self.socket = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(everything))
            finally:
                os.setns(home.fileno(), os.CLONE_NEWNET)
        if device is not None:
            self.socket.bind((device, everything))
        self.socket.setblocking(False)
        self.seen = []

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.socket.close()

    def datagrams(self):
        while True:
            try:
                value = datagram(self.socket.recv(65535))
            except BlockingIOError:
                return self.seen
            if value is not None:
                self.seen.append(value)


def uplink():
    """The guest's device and address on the route towards the outside."""
    rows = [line.split() for line in Path('/proc/net/route').read_text().splitlines()[1:]]
    devices = {row[0] for row in rows if row[1] == '00000000' and int(row[3], 16) & 2}
    require(len(devices) == 1, 'guest lacks one unambiguous external device')
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.connect(('192.0.2.1', 9))  # Selects a route; no datagram is sent.
        return devices.pop(), probe.getsockname()[0]


def owner_rules(device, address, allowed):
    """An owner's default-deny for routed UDP, plus one allowance per grant.

    Scoped to UDP crossing the external device, so other fixtures are unaffected.
    No rule has a counter: traffic alone must not change the listing.
    """
    allowances = ''.join('\t\tiifname "' + device + '" meta l4proto udp ct status dnat ct original ip daddr '
        + address + ' ct original proto-dst ' + ports + ' accept\n' for ports in allowed)
    return ('table inet owner_fixture\ndelete table inet owner_fixture\n'
        'table inet owner_fixture {\n'
        '\tchain sentinel {\n\t\tip saddr 192.0.2.1 tcp dport 9 drop comment "owner sentinel"\n\t}\n'
        '\tchain forward {\n\t\ttype filter hook forward priority filter; policy accept;\n'
        '\t\tmeta l4proto != udp accept\n'
        '\t\tct state established,related accept\n' + allowances +
        '\t\tiifname "' + device + '" drop\n'
        '\t\toifname "' + device + '" drop\n\t}\n}\n')


def owner_listing(*flags):
    return run(['nft', *flags, 'list', 'table', 'inet', 'owner_fixture']).stdout


def mappings(document=None):
    """Every DNAT rule in Netavark's table: (address, port, protocol) to target."""
    if document is None:
        listing = run(['nft', '-j', 'list', 'table', 'inet', 'netavark'], ok=False)
        if listing.returncode:
            require(b'No such file or directory' in listing.stderr, 'Netavark table could not be read')
            return {}
        document = json.loads(listing.stdout)
    result = {}
    for row in document['nftables']:
        expressions = row.get('rule', {}).get('expr', [])
        target = next((value['dnat'] for value in expressions if 'dnat' in value), None)
        if target is None:
            continue
        address = port = protocol = None
        for value in expressions:
            payload = value.get('match', {}).get('left', {}).get('payload', {})
            if payload.get('field') == 'daddr':
                address = value['match']['right']
            elif payload.get('field') == 'dport':
                port, protocol = value['match']['right'], payload['protocol']
        require((address, port, protocol) not in result, 'one public port has several DNAT rules')
        result[address, port, protocol] = (target['addr'], target['port'])
    return result


class Trial:
    def __init__(self):
        self.device, self.address = uplink()
        self.started = time.monotonic()
        self.steps = json.loads(OBSERVATION.read_bytes())['steps'] if OBSERVATION.exists() else []
        self.owner = None

    def note(self, step, **values):
        self.steps.append({'step': step, 'elapsed_seconds': round(time.monotonic() - self.started, 1), **values})
        write(OBSERVATION, {'version': 1, 'steps': self.steps[-128:]})

    # Datagrams.
    def ask(self, **request):
        print(json.dumps(request), flush=True)
        line = sys.stdin.readline()
        require(line, 'external datagram driver disappeared')
        return json.loads(line)

    def outside(self, port, *, seconds):
        payload = secrets.token_hex(8)
        with Tap(device=self.device) as wire:
            reply = self.ask(port=port, payload=payload, seconds=seconds)['reply']
            seen = wire.datagrams()
        self.note('external datagram', port=port, answered=reply is not None)
        return payload, reply, seen

    def reaches(self, port, *, seconds=15):
        """1: the echo returns, and both ends see each other's real endpoints."""
        payload, reply, seen = self.outside(port, seconds=seconds)
        actual = answer(reply)
        require((actual.port, actual.payload) == (port, payload),
                'external UDP echo came from another container than the owner of port ' + str(port) + ': ' + repr(reply))
        public = (self.address, port)
        require(Datagram(actual.sender, public, payload) in seen,
                'container did not see the real sender: ' + repr(actual.sender))
        require(Datagram(public, actual.sender, reply) in seen,
                'reply did not leave from the public address and granted port')
        return actual

    def silent(self, port):
        payload, reply, seen = self.outside(port, seconds=1.5)
        require(reply is None, 'external datagram was answered on a closed port ' + str(port))
        require(any(value.body == payload for value in seen), 'external datagram never arrived at the guest')

    def local(self, port):
        # Host-local delivery uses the output hook and never the forward hook, so
        # this proves the mapping and the listener without the owner's allowance.
        def answered():
            payload = secrets.token_hex(8)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.settimeout(.5)
                client.sendto(payload.encode(), (self.address, port))
                actual = answer(client.recv(2048).decode())
                return (actual.port, actual.payload) == (port, payload)
        runtime.until(answered, seconds=15)

    def follow(self, step, previous=None):
        """11: one unchanged sender is answered within five seconds of now.

        Only a datagram that the driver sends after this question counts.
        """
        started = time.monotonic()
        text = self.ask(stream='answer', seconds=4.5)['reply']
        elapsed = time.monotonic() - started
        require(text is not None and elapsed <= 5, 'continuous sender was not answered in time after ' + step)
        actual = answer(text)
        if previous is not None:
            require(actual.sender == previous.sender, 'continuous sender changed its guest-visible source')
            require(actual.launch != previous.launch, 'continuous sender was answered by the replaced service after ' + step)
        self.note('continuous sender after ' + step, seconds=round(elapsed, 2))
        return actual

    def unreached(self, port, sender, borrowed):
        """12: a live flow to a stopped service enters the host and no container.

        The dangerous case is staged: another container on the same network now
        holds the bridge address to which the flow was translated.
        """
        network, image, address = borrowed
        run(['podman', '--remote=false', 'run', '--detach', '--name', BORROWER, '--network', network, '--ip', address,
             '--entrypoint=/bin/busybox', image, 'sleep', '120'])
        taps = {}
        try:
            identities = run(['podman', '--remote=false', 'ps', '--quiet', '--no-trunc']).stdout.decode().split()
            containers = json.loads(run(['podman', '--remote=false', 'container', 'inspect', *identities]).stdout)
            for value in containers:
                taps[value['Name']] = Tap(pid=value['State']['Pid'])
            with Tap(device=self.device) as wire:
                def arrived():
                    rows = [value for value in wire.datagrams() if value.source == sender
                            and value.destination == (self.address, port)]
                    return len(rows) >= 3 and rows
                # Prove that the borrowed address works and that its tap sees traffic.
                control = secrets.token_hex(8)
                def observed():
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                        client.sendto(control.encode(), (address, CONTAINER_PORT))
                    time.sleep(.2)
                    return any(value.body == control for value in taps[BORROWER].datagrams())
                runtime.until(observed, seconds=10)
                rows = runtime.until(arrived, seconds=10)
                time.sleep(.2)
            seen = {name: {value.body for value in tap.datagrams()} for name, tap in taps.items()}
        finally:
            for tap in taps.values():
                tap.socket.close()
            run(['podman', '--remote=false', 'rm', '--force', '--time', '0', BORROWER])
        reached = [name for name, bodies in seen.items() if bodies & {row.body for row in rows}]
        require(not reached, 'datagrams for a stopped service reached: ' + repr(reached))
        self.note('stopped port unreached', containers=len(seen), datagrams=len(rows))

    # Owner firewall.
    def allow(self, *ports):
        """Only the synthetic owner edits this table, between Komizo operations."""
        write(OWNER_RULES, owner_rules(self.device, self.address, ports).encode())
        run(['nft', '-f', str(OWNER_RULES)])
        self.owner = owner_listing('-a')
        write(OWNER_LISTING, owner_listing())

    def settled(self, step, ports):
        """7: owner bytes and handles are unchanged; exactly these ports are mapped."""
        require(owner_listing('-a') == self.owner, 'owner firewall changed during: ' + step)
        actual = mappings()
        expected = {(self.address, port, 'udp') for port in ports}
        require(set(actual) == expected, 'public mappings differ after ' + step + ': ' + repr(sorted(actual)))
        self.note(step, ports=sorted(ports))
        return actual

    # Product state.
    def record(self, instance='production'):
        return json.loads((STATE / 'instances' / (APP + '--' + instance + '.json')).read_bytes())

    def submit(self, action, instance='production', identity=None, **fields):
        identity = identity or self.record(instance)['release_digest']
        return runtime.submit(runtime.request(APP, action, identity, instance=instance, **fields))

    def accepted(self, action, instance='production', phase=None, **fields):
        receipt = self.submit(action, instance, **fields)
        require(receipt.get('ok') is True and (phase is None or receipt.get('phase') == phase),
                APP + ' ' + action + ' of ' + instance + ' failed: ' + json.dumps(receipt))
        return receipt

    def preview(self, instance, ttl, document=None):
        document = projected(document or self.document, instance)
        return self.submit('deploy', instance, registry.digest(registry.canonical(document)),
                           release=document, ttl_seconds=ttl)

    def ready_preview(self, instance, ttl):
        receipt = self.preview(instance, ttl)
        require(receipt.get('ok') is True and receipt.get('phase') == 'ready',
                'UDP preview ' + instance + ' failed: ' + json.dumps(receipt))

    def ledger(self):
        value = json.loads(LEDGER.read_bytes())
        require(value['kind'] == 'komizo.udp-ports' and value['version'] == 1, 'UDP ledger identity differs')
        for port, holder in value['ports'].items():
            require(holder == {'application': APP, 'instance': holder['instance'], 'name': NAME},
                    'UDP ledger holds an inexact claim on ' + port)
        return {int(port): holder['instance'] for port, holder in value['ports'].items()}

    def holds(self, expected):
        actual = self.ledger()
        require(actual == expected, 'UDP ledger differs: ' + repr(actual))

    def container(self, service='api', instance='production'):
        return runtime.container(self.record(instance)['resources']['containers'][service])


def application(revision):
    document = runtime.release(APP, revision, dynamic=True, graph=False)
    workload = document['workload']
    # The realistic shape: one reachable network beside one internal network.
    workload['networks'] = {'app': {}, 'private': {'internal': True}}
    api = workload['services']['api']
    peer = copy.deepcopy(api)
    peer['networks'] = ['private']
    api['networks'] = ['app', 'private']
    api['command'] = ['sh', '-c', ECHO + ' & exec /bin/busybox-extras httpd -f -p 8080 -h /www']
    api['udp'] = {NAME: {'container_port': CONTAINER_PORT}}
    workload['services']['peer'] = peer
    return document


def projected(document, instance):
    value = copy.deepcopy(document)
    hostname = instance + '.preview.localhost'
    value['workload']['routes'][0]['host'] = hostname
    value['workload']['readiness'][0]['url'] = 'https://' + hostname + '/'
    return value


def unhealthy(document):
    """The same release, except that the declaring service never becomes healthy.

    Three failures three seconds apart leave time to observe it while it runs.
    """
    value = copy.deepcopy(document)
    value['workload']['services']['api']['health'] = {'command': ['/bin/busybox', 'false'],
        'interval_seconds': 3, 'timeout_seconds': 2, 'retries': 3}
    return value


def grant(address, port=PRODUCTION):
    path = Path('/etc/komizo/apps/' + APP + '.json')
    policy = json.loads(path.read_bytes())
    policy['udp'] = {'public_addresses': [address], 'ports': [port]}
    policy['previews']['udp'] = {'public_addresses': [address], 'port_range': POOL, 'max_ports_per_preview': 1}
    write(path, policy)


def enroll():
    with Path('/etc/hosts').open('a') as output:
        output.write('127.0.0.1 ' + APP + '.localhost ' + ' '.join(
            'pr-' + str(number) + '.preview.localhost' for number in (41, 42, 43, 44)) + '\n')
    policy = runtime.host_policy(APP)
    policy['limits'] = runtime.limits(64, 500, 96)
    # One instance more than the pool has ports: only the pool can refuse it.
    policy['previews'] = {'environment': 'preview', 'hostname_suffix': 'preview.localhost', 'max_instances': 3,
        'max_ttl_seconds': 1800, 'limits': runtime.limits(64, 500, 64),
        'readiness': [{'url': 'https://{instance}.preview.localhost/', 'status': 200}]}
    write('/etc/komizo/apps/' + APP + '.json', policy)


def install_owner_firewall():
    script = Path('/etc/init.d/' + OWNER)
    write(script, ('#!/sbin/openrc-run\ndescription="Synthetic owner firewall"\n'
        'depend() {\n\tneed localmount\n\tbefore komizo-controller\n}\n'
        'start() {\n\tebegin "Loading the synthetic owner firewall"\n\t/usr/sbin/nft -f ' + str(OWNER_RULES) + '\n\teend $?\n}\n'
        'stop() {\n\treturn 0\n}\n').encode(), 0o755)
    run(['rc-update', 'add', OWNER, 'boot'])


def variables(container):
    pid = container['State']['Pid']
    rows = Path('/proc', str(pid), 'environ').read_bytes().decode().split('\0')
    return dict(row.split('=', 1) for row in rows if row.startswith('KOMIZO_UDP_'))


def refused_without_grant(trial):
    """2: a protected refusal before any allocation, container or firewall effect."""
    allocations = (STATE / 'allocations.json').read_bytes()
    _, receipt = runtime.deploy(trial.document)
    require(receipt.get('ok') is not True, 'ungranted UDP entry was deployed: ' + json.dumps(receipt))
    require(not (STATE / 'instances' / (APP + '--production.json')).exists() and not LEDGER.exists()
            and (STATE / 'allocations.json').read_bytes() == allocations,
            'ungranted UDP refusal left protected state behind')
    names = run(['podman', '--remote=false', 'ps', '--all', '--filter', 'label=io.komizo.application=' + APP,
                 '--format={{.ID}}']).stdout
    require(not names.strip(), 'ungranted UDP refusal created a container')
    trial.settled('ungranted refusal', [])


def projections(trial, previews=()):
    """8 and 9: exact variables in one service, and the owner's view of the mapping.

    Only the named previews may also show a mapping; one of them may expire now.
    """
    require(variables(trial.container()) == {PREFIX + 'CONTAINER_PORT': str(CONTAINER_PORT),
            PREFIX + 'PUBLIC_PORT': str(PRODUCTION), PREFIX + 'PUBLIC_ADDRESSES': trial.address},
            'declaring service lacks its exact UDP variables')
    require(variables(trial.container('peer')) == {}, 'another service received UDP variables')
    require(not any(trial.container('peer')['HostConfig'].get('PortBindings') or {}),
            'another service published a port')
    expected = {NAME: {'service': 'api', 'container_port': CONTAINER_PORT, 'public_port': PRODUCTION,
                       'public_addresses': [trial.address]}}
    inspected = runtime.submit(runtime.request(APP, 'inspect'))
    require(inspected.get('kind') == 'komizo.instance' and inspected['installed'].get('udp') == expected,
            'inspect lacks the exact UDP mapping: ' + json.dumps(inspected))
    status = json.loads(run([BINARY, 'status']).stdout)
    seen = {(row['application'], row['instance']): row['udp'] for row in status['instances'] if 'udp' in row}
    require(seen.pop((APP, 'production'), None) == expected and set(seen) <= {(APP, name) for name in previews},
            'status lacks the exact UDP mapping: ' + repr(seen))


def revoked_grant(trial):
    """A stopped instance does not start on a port that policy no longer grants."""
    policy = Path('/etc/komizo/apps/' + APP + '.json')
    granted = policy.read_bytes()
    grant(trial.address, PRODUCTION + 1)
    refused = trial.submit('start')
    require(refused.get('ok') is False and refused.get('phase') == 'failed',
            'start on a revoked UDP port was not refused cleanly: ' + json.dumps(refused))
    failure = json.loads((STATE / 'journal' / refused['operation_id'] / 'failure.json').read_bytes())
    require('no longer granted' in failure['context'], 'revoked UDP port was refused for another reason: ' + failure['context'])
    require(failure.get('reason') == 'unclassified' and failure.get('facts') == {},
            'revoked UDP port failure lacks its typed reason: ' + json.dumps(failure))
    require([(d.get('operation_id'), d.get('code')) for d in runtime.LAST_DIAGNOSTICS]
            == [(refused['operation_id'], failure['code'])],
            'revoked UDP port refusal sent no matching diagnostic: ' + json.dumps(runtime.LAST_DIAGNOSTICS))
    require('no longer granted' not in json.dumps(runtime.LAST_DIAGNOSTICS), 'diagnostic disclosed error text')
    require(not trial.container()['State']['Running'], 'refused start left the service running')
    write(policy, granted)


def failed_start(trial):
    """A service that starts and then fails its health check leaves nothing reachable.

    A continuous sender reaches the service while it runs, so both the mapping
    and the tracked flow exist before the failure.
    """
    port = POOL[0]
    trial.ask(stream='start', port=port)
    with ThreadPoolExecutor(1) as pool:
        deployment = pool.submit(trial.preview, 'pr-44', 1800, unhealthy(trial.document))
        target = runtime.until(lambda: mappings().get((trial.address, port, 'udp')), seconds=60)
        flow = trial.follow('start of an unhealthy service')
        failed = deployment.result()
    require(failed.get('ok') is False and failed.get('phase') == 'failed' and not trial.record('pr-44')['resources']['containers'],
            'unhealthy first preview did not end without its containers: ' + json.dumps(failed))
    trial.settled('failed preview start', [PRODUCTION, POOL[1]])
    # The failed instance keeps its record, so nobody else may take its port yet.
    trial.holds({PRODUCTION: 'production', port: 'pr-44', POOL[1]: 'pr-42'})
    trial.unreached(port, flow.sender, (trial.record('pr-44')['resources']['networks']['app']['name'],
                                        trial.container()['Image'], target[0]))
    trial.ask(stream='stop')
    trial.silent(port)
    trial.accepted('remove', 'pr-44')
    trial.settled('failed preview removal', [PRODUCTION, POOL[1]])
    trial.holds({PRODUCTION: 'production', POOL[1]: 'pr-42'})


def scenario():
    trial = Trial()
    install_owner_firewall()
    trial.allow()
    runtime.start_registry('native-fixture-udp-registry')
    enroll()
    trial.document = application('a' * 40)
    refused_without_grant(trial)
    grant(trial.address)

    # 1 and 7: the mapping alone does not pass the owner's routed-deny.
    _, receipt = runtime.deploy(trial.document)
    require(receipt.get('ok') is True and receipt.get('phase') == 'ready',
            'granted UDP release failed: ' + json.dumps(receipt))
    original = trial.settled('production deployment', [PRODUCTION])
    trial.holds({PRODUCTION: 'production'})
    networks = trial.container()['NetworkSettings']['Networks']
    reachable = networks[trial.record()['resources']['networks']['app']['name']]['IPAddress']
    require(original[trial.address, PRODUCTION, 'udp'] == (reachable, CONTAINER_PORT),
            'mapping does not target the service on its reachable network')
    trial.local(PRODUCTION)
    trial.silent(PRODUCTION)
    trial.allow(str(PRODUCTION))
    trial.reaches(PRODUCTION)
    projections(trial)

    # 4: two live previews hold different ports; 7: the production allowance opens neither.
    # The first must outlive the pool refusal below, and then expire by itself.
    trial.ready_preview('pr-41', 150)
    trial.ready_preview('pr-42', 1800)
    both = trial.settled('concurrent previews', [PRODUCTION, *POOL])
    trial.holds({PRODUCTION: 'production', POOL[0]: 'pr-41', POOL[1]: 'pr-42'})
    trial.local(POOL[0])
    trial.silent(POOL[0])
    trial.allow(str(PRODUCTION), '-'.join(map(str, POOL)))
    for port in [*POOL, PRODUCTION]:
        trial.reaches(port)
    denied = trial.preview('pr-43', 60)
    trial.note('exhausted pool receipt', phase=denied.get('phase'), kind=denied.get('kind'))
    require(denied.get('ok') is False and denied.get('phase') != 'needs_reconciliation',
            'exhausted UDP pool was not refused cleanly: ' + json.dumps(denied))
    require(trial.settled('exhausted pool refusal', [PRODUCTION, *POOL]) == both,
            'exhausted pool refusal changed a live mapping')
    trial.holds({PRODUCTION: 'production', POOL[0]: 'pr-41', POOL[1]: 'pr-42'})

    # 5: the mapping follows the running container, and the port outlives it.
    # The short-lived preview expires meanwhile, so only later steps count it.
    def production_mapped(step, present):
        require(owner_listing('-a') == trial.owner, 'owner firewall changed during: ' + step)
        require(((trial.address, PRODUCTION, 'udp') in mappings()) == present, 'wrong production mapping after ' + step)
        require(trial.ledger().get(PRODUCTION) == 'production', step + ' lost the production port claim')
        trial.note(step)
    # Stop and start keep the recorded container; only a redeployment replaces it.
    previous = trial.container()['Id']
    started = trial.container()['State']['StartedAt']
    # 11 and 12: this sender never pauses and never changes its source port.
    trial.ask(stream='start', port=PRODUCTION)
    flow = trial.follow('first contact')
    borrowed = (trial.record()['resources']['networks']['app']['name'], trial.container()['Image'],
                mappings()[trial.address, PRODUCTION, 'udp'][0])
    trial.accepted('stop', phase='prepared_stopped')
    production_mapped('stop', False)
    trial.unreached(PRODUCTION, flow.sender, borrowed)
    trial.silent(PRODUCTION)
    trial.reaches(POOL[1])
    revoked_grant(trial)
    production_mapped('refused start', False)
    for action in ['start', 'restart']:
        trial.accepted(action, phase='ready')
        flow = trial.follow(action, flow)
        current = trial.container()['State']
        require(current['Running'] and current['StartedAt'] != started, action + ' did not start the service again')
        started = current['StartedAt']
        production_mapped(action, True)
        trial.reaches(PRODUCTION)
    _, redeployed = runtime.deploy(application('b' * 40))
    require(redeployed.get('ok') is True and redeployed.get('phase') == 'ready',
            'UDP redeployment failed: ' + json.dumps(redeployed))
    trial.follow('redeployment', flow)
    trial.ask(stream='stop')
    require(trial.container()['Id'] != previous, 'redeployment kept the previous container')
    production_mapped('redeployment', True)
    trial.reaches(PRODUCTION)
    # A release that is deployed while stopped takes over the same port at Start.
    previous = trial.container()['Id']
    trial.accepted('stop', phase='prepared_stopped')
    prepared = application('c' * 40)
    _, receipt = runtime.deploy(prepared)
    require(receipt.get('ok') is True and receipt.get('phase') == 'prepared_stopped',
            'deployment to a stopped instance did not stay stopped: ' + json.dumps(receipt))
    production_mapped('prepared deployment', False)
    trial.accepted('start', phase='ready', identity=registry.digest(registry.canonical(prepared)))
    require(trial.container()['Id'] != previous, 'prepared start kept the previous container')
    production_mapped('prepared start', True)
    trial.reaches(PRODUCTION)
    projections(trial, ['pr-41', 'pr-42'])

    # 4: the shipped expiry loop releases one port and deletes only its mapping.
    require(service_active('komizo-expiry'), 'independent expiry loop is not supervised')
    runtime.until(lambda: trial.record('pr-41').get('removed'), seconds=220)
    runtime.until(lambda: POOL[0] not in trial.ledger(), seconds=10)
    remaining = trial.settled('preview expiry', [PRODUCTION, POOL[1]])
    require(remaining[trial.address, POOL[1], 'udp'] == both[trial.address, POOL[1], 'udp'],
            'preview expiry changed another preview mapping')
    require(not trial.record('pr-41')['resources'].get('udp'), 'expired preview kept its UDP binding')
    trial.holds({PRODUCTION: 'production', POOL[1]: 'pr-42'})
    trial.silent(POOL[0])
    trial.reaches(POOL[1])
    failed_start(trial)
    trial.ready_preview('pr-43', 1800)  # Also proves that the earlier refusal left no fence.
    trial.settled('released port reuse', [PRODUCTION, *POOL])
    trial.holds({PRODUCTION: 'production', POOL[0]: 'pr-43', POOL[1]: 'pr-42'})
    trial.reaches(POOL[0])
    trial.accepted('remove', 'pr-43')
    trial.settled('preview removal', [PRODUCTION, POOL[1]])
    trial.holds({PRODUCTION: 'production', POOL[1]: 'pr-42'})
    trial.silent(POOL[0])
    trial.reaches(POOL[1])

    # 6: leave one deliberately stopped instance beside the running one.
    trial.accepted('stop', 'pr-42', phase='prepared_stopped')
    trial.settled('preview stop', [PRODUCTION])
    fixture_tasks.stop('native-fixture-udp-registry')
    finish({'udp_ungranted_refused', 'udp_external_echo', 'udp_owner_allowance_exact', 'udp_owner_firewall_preserved',
        'udp_variables_scoped', 'udp_owner_projection', 'udp_preview_ports_isolated', 'udp_preview_pool_refused',
        'udp_preview_release_exact', 'udp_lifecycle_mapping', 'udp_redeploy_keeps_port',
        'udp_sender_preserved', 'udp_continuous_sender_recovers', 'udp_stopped_port_unreached',
        'udp_revoked_grant_refused', 'udp_prepared_start_keeps_port', 'udp_failed_start_unmapped'})


def boot():
    """6: a real boot restores the running mapping only; the registry stays offline."""
    trial = Trial()
    trial.owner = owner_listing('-a')
    require(owner_listing() == OWNER_LISTING.read_bytes(), 'boot recovery changed the owner firewall')
    runtime.until(lambda: service_active('komizo-controller') and trial.container()['State']['Running'], seconds=60)
    trial.reaches(PRODUCTION, seconds=60)
    trial.settled('boot recovery', [PRODUCTION])
    trial.silent(POOL[1])
    require(not trial.record('pr-42')['desired_running'], 'boot recovery changed a deliberate stop')
    trial.holds({PRODUCTION: 'production', POOL[1]: 'pr-42'})
    trial.accepted('start', 'pr-42', phase='ready')
    trial.settled('stopped preview start', [PRODUCTION, POOL[1]])
    trial.reaches(POOL[1])
    trial.accepted('remove', 'pr-42')
    # Return the reservation before the remaining offline boot checks.
    trial.accepted('stop', phase='prepared_stopped')
    trial.settled('final stop', [])
    trial.holds({PRODUCTION: 'production'})
    finish({'udp_reboot_restores_running_only'})


def finish(names):
    report = json.loads((ROOT / 'report.json').read_bytes())
    report['checks'].update(dict.fromkeys(names, 'passed'))
    write(ROOT / 'report.json', report)


if __name__ == '__main__':
    {'scenario': scenario, 'boot': boot}[sys.argv[1]]()

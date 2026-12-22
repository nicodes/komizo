"""Check the public UDP scenario's pure helpers without a guest."""
import importlib.util
import json
from pathlib import Path
import socket
import struct
import subprocess
import sys
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ENGINE = Path(__file__).resolve().parent
SUPPORT = ENGINE.parent / 'support'
sys.path.insert(0, str(ENGINE))
from release_acceptance import REQUIRED_STEPS


def load(name, **stubs):
    spec = importlib.util.spec_from_file_location(name, SUPPORT / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    with patch.dict(sys.modules, stubs):
        spec.loader.exec_module(module)
    return module


driver = load('native_host_vm')


class ExternalDatagrams(unittest.TestCase):
    def setUp(self):
        self.server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(self.server.close)
        self.server.bind(('127.0.0.1', 0))
        self.udp = {24100: self.server.getsockname()[1]}

    def test_dropped_first_datagram_is_retried_from_a_fresh_flow(self):
        sources = []
        def serve():
            for index in range(2):
                body, source = self.server.recvfrom(2048)
                sources.append(source)
                if index: self.server.sendto(b'24100 ' + body, source)
        worker = threading.Thread(target=serve); worker.start()
        reply = driver.udp_echo(self.udp, {'port': 24100, 'payload': 'abc', 'seconds': 5})
        worker.join(timeout=5)
        self.assertEqual(reply, {'reply': '24100 abc'})
        self.assertEqual(len(sources), 2)

    def test_silence_and_a_closed_port_are_reported_as_no_reply(self):
        request = {'port': 24100, 'payload': 'abc', 'seconds': .2}
        self.assertEqual(driver.udp_echo(self.udp, request), {'reply': None})
        self.server.close()
        self.assertEqual(driver.udp_echo(self.udp, request), {'reply': None})

    def test_guest_can_select_only_a_declared_forward_and_bounded_time(self):
        for change in [{'port': 22}, {'seconds': 61}, {'host': '192.0.2.1'}]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                driver.udp_echo(self.udp, {'port': 24100, 'payload': 'abc', 'seconds': 1, **change})

    def test_stream_keeps_one_source_and_counts_only_later_datagrams(self):
        sources = set()
        def serve():
            for index in range(3):
                body, source = self.server.recvfrom(2048)
                sources.add(source)
                if index == 2: self.server.sendto(b'24100 launch peer ' + body, source)
        worker = threading.Thread(target=serve); worker.start()
        external = driver.External(self.udp); self.addCleanup(external.close)
        self.assertEqual(external({'stream': 'start', 'port': 24100}), {'started': True})
        self.assertTrue(external({'stream': 'answer', 'seconds': 5})['reply'].endswith('-2'))
        worker.join(timeout=5)
        self.assertEqual(len(sources), 1)
        self.assertEqual(external({'stream': 'answer', 'seconds': .1}), {'reply': None})
        for request in [{'stream': 'start', 'port': 24100}, {'stream': 'answer', 'seconds': 61}, {'stream': 'other'}]:
            with self.subTest(request=request), self.assertRaises(ValueError): external(request)
        self.assertEqual(external({'stream': 'stop'}), {'stopped': True})
        with self.assertRaises(ValueError): external({'stream': 'answer', 'seconds': 1})

    def test_forwards_are_distinct_loopback_ports_beside_the_ssh_forward(self):
        udp = driver.udp_ports()
        self.assertEqual(tuple(udp), driver.UDP_PORTS)
        self.assertEqual(len(set(udp.values())), len(udp))
        self.assertEqual(driver.user_network(2222, {}), 'user,id=net0,hostfwd=tcp:127.0.0.1:2222-:22')
        self.assertEqual(driver.user_network(2222, {24100: 5000}),
            'user,id=net0,hostfwd=tcp:127.0.0.1:2222-:22,hostfwd=udp:127.0.0.1:5000-:24100')

    def converse(self, program, answer=lambda request: {'reply': request['port']}, timeout=10):
        guest = object.__new__(driver.Guest); guest.arguments = []
        launch = subprocess.Popen
        with patch.object(driver.subprocess, 'Popen',
                lambda argv, **options: launch([sys.executable, '-I', '-c', argv[-1]], **options)):
            guest.converse(program, answer, timeout=timeout)

    def test_conversation_answers_each_request_and_keeps_the_guest_result(self):
        ask = 'import json,sys;print(json.dumps({"port":7}),flush=True);reply=json.loads(sys.stdin.readline());'
        self.converse(ask + 'sys.exit(reply!={"reply":7})')
        with self.assertRaisesRegex(ValueError, 'interactive guest acceptance failed'):
            self.converse(ask + 'sys.exit(3)')
        with self.assertRaisesRegex(ValueError, 'interactive guest acceptance failed'):
            self.converse('import time;time.sleep(30)', timeout=.2)


class GuestScenario(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        acceptance = SimpleNamespace(ROOT=Path('/fixture'), BINARY='/fixture/box', run=Mock(), write=Mock(), service_active=Mock())
        cls.fixture = load('native_host_udp', acceptance=acceptance, fixture_registry=SimpleNamespace(),
                           fixture_runtime=SimpleNamespace(), fixture_tasks=SimpleNamespace())

    def test_guest_and_driver_agree_on_ports_and_evidence_names(self):
        self.assertEqual(driver.UDP_PORTS, (self.fixture.PRODUCTION, *self.fixture.POOL))
        source = (SUPPORT / 'native_host_udp.py').read_text()
        for name in REQUIRED_STEPS:
            if name.startswith('udp_'):
                self.assertIn("'" + name + "'", source)

    def test_declaring_service_has_one_reachable_network(self):
        service = {'networks': ['app'], 'health': {'command': ['true'], 'retries': 3}}
        base = {'workload': {'services': {'api': service}, 'networks': {'app': {}}}}
        with patch.object(self.fixture, 'runtime', SimpleNamespace(release=lambda *_, **__: base)):
            workload = self.fixture.application('a' * 40)['workload']
        declaring = [value for value in workload['services'].values() if 'udp' in value]
        self.assertEqual(len(declaring), 1)
        self.assertEqual([name for name in declaring[0]['networks'] if not workload['networks'][name].get('internal')], ['app'])
        failing = self.fixture.unhealthy({'workload': workload})['workload']['services']['api']
        self.assertEqual(failing.pop('health')['command'], ['/bin/busybox', 'false'])
        self.assertEqual(declaring[0], failing | {'health': service['health']})

    def test_projections_accept_the_exact_mapping_and_only_named_previews(self):
        fixture = self.fixture
        mapping = {fixture.NAME: {'service': 'api', 'container_port': 7000, 'public_port': 24100, 'public_addresses': ['10.0.2.15']}}
        exact = {fixture.PREFIX + 'CONTAINER_PORT': '7000', fixture.PREFIX + 'PUBLIC_PORT': '24100',
                 fixture.PREFIX + 'PUBLIC_ADDRESSES': '10.0.2.15'}
        trial = SimpleNamespace(address='10.0.2.15', container=lambda service='api': {'service': service, 'HostConfig': {}})
        def check(instances, previews=()):
            rows = [{'application': fixture.APP, 'instance': name, 'udp': value} for name, value in instances.items()]
            with patch.object(fixture, 'variables', lambda container: exact if container['service'] == 'api' else {}), \
                    patch.object(fixture, 'run', return_value=SimpleNamespace(stdout=json.dumps({'instances': rows}))), \
                    patch.object(fixture, 'runtime', SimpleNamespace(request=Mock(), submit=lambda _: {
                        'kind': 'komizo.instance', 'installed': {'udp': mapping}})):
                fixture.projections(trial, previews)
        check({'production': mapping})
        check({'production': mapping, 'pr-42': mapping}, ['pr-41', 'pr-42'])
        for instances in [{}, {'production': {}}, {'production': mapping, 'pr-42': mapping}]:
            with self.subTest(instances=instances), self.assertRaisesRegex(ValueError, 'status lacks'):
                check(instances)

    def test_owner_table_opens_only_the_translated_public_port(self):
        closed = self.fixture.owner_rules('eth0', '10.0.2.15', [])
        opened = self.fixture.owner_rules('eth0', '10.0.2.15', ['24100'])
        added = [line.strip() for line in opened.splitlines() if line not in closed.splitlines()]
        self.assertEqual(added, ['iifname "eth0" meta l4proto udp ct status dnat ct original ip daddr 10.0.2.15 '
                                 'ct original proto-dst 24100 accept'])
        self.assertLess(opened.index(added[0]), opened.index('iifname "eth0" drop'))
        self.assertIn('meta l4proto != udp accept', closed)
        self.assertNotIn('counter', opened)
        self.assertNotIn(str(self.fixture.CONTAINER_PORT), opened)

    def test_echo_names_the_sender_that_the_container_kernel_reports(self):
        actual = self.fixture.answer('24100 one 0202000A:15B3 abc')
        self.assertEqual(actual, (24100, 'one', ('10.0.2.2', 5555), 'abc'))
        self.assertEqual(self.fixture.answer('24100 one 0000000000000000FFFF00000202000A:15B3 abc'), actual)
        for text in [None, '', '24100 one  abc', '24100 abc', '24100 one ' + '0' * 31 + '1:15B3 abc']:
            with self.subTest(text=text), self.assertRaises(ValueError): self.fixture.answer(text)

    def test_captured_packets_yield_only_whole_udp_datagrams(self):
        def packet(protocol=17, fragment=0, options=b''):
            header = struct.pack('!BBHHHBBH4s4s', 0x45 + len(options) // 4, 0, 0, 0, fragment, 64, protocol, 0,
                socket.inet_aton('192.0.2.7'), socket.inet_aton('203.0.113.10'))
            return header + options + struct.pack('!HHHH', 5555, 24100, 11, 0) + b'abc' + b'padding'
        expected = (('192.0.2.7', 5555), ('203.0.113.10', 24100), 'abc')
        self.assertEqual(self.fixture.datagram(packet()), expected)
        self.assertEqual(self.fixture.datagram(packet(fragment=0x4000, options=b'\0' * 4)), expected)
        for other in [packet(protocol=6), packet(fragment=0x2000), packet(fragment=5), packet()[:24], b'']:
            self.assertIsNone(self.fixture.datagram(other))

    def test_mappings_read_the_translation_and_refuse_a_duplicate(self):
        def match(protocol, field, value):
            return {'match': {'op': '==', 'left': {'payload': {'protocol': protocol, 'field': field}}, 'right': value}}
        where = [match('ip', 'daddr', '10.0.2.15'), match('udp', 'dport', 24100)]
        dnat = {'rule': {'expr': [*where, {'dnat': {'family': 'ip', 'addr': '10.89.2.10', 'port': 7000}}]}}
        jump = {'rule': {'expr': [*where, {'jump': {'target': 'other'}}]}}
        rows = [{'metainfo': {}}, {'chain': {}}, jump, dnat]
        self.assertEqual(self.fixture.mappings({'nftables': rows}), {('10.0.2.15', 24100, 'udp'): ('10.89.2.10', 7000)})
        self.assertEqual(self.fixture.mappings({'nftables': rows[:3]}), {})
        with self.assertRaisesRegex(ValueError, 'several DNAT rules'):
            self.fixture.mappings({'nftables': [*rows, dnat]})


if __name__ == '__main__':
    unittest.main()

"""Prove the preview source and authority remain exact across protected stages."""
from copy import deepcopy
from pathlib import Path
import json
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import packet_preview
import packet_preview_effects


REPO = 'example/fixture'
MAIN = 'a' * 40
HEAD = 'b' * 40
REPOSITORY = {'full_name': REPO, 'id': 42}
ENV = {
    'GITHUB_SERVER_URL': 'https://github.com',
    'GITHUB_REPOSITORY': REPO,
    'GITHUB_REPOSITORY_ID': '42',
    'GITHUB_REF': 'refs/heads/main',
    'GITHUB_SHA': MAIN,
    'GITHUB_WORKFLOW_SHA': MAIN,
    'GITHUB_WORKFLOW_REF': f'{REPO}/.github/workflows/preview.yml@refs/heads/main',
    'GITHUB_EVENT_NAME': 'workflow_dispatch',
    'GITHUB_ACTOR': 'github-actions[bot]',
    'GITHUB_RUN_ID': '31',
    'GITHUB_RUN_ATTEMPT': '2',
}
EVENT = {'inputs': {'action': 'up', 'pr': '7', 'expected-head': HEAD}}
PULL = {
    'number': 7, 'draft': False, 'state': 'open', 'author_association': 'MEMBER',
    'user': {'login': 'maintainer'}, 'labels': [{'name': 'preview'}],
    'head': {'repo': REPOSITORY, 'sha': HEAD, 'ref': 'test'},
    'base': {'repo': REPOSITORY, 'sha': MAIN, 'ref': 'main'},
}


class PacketPreviewTests(unittest.TestCase):
    def setUp(self):
        self.pull = deepcopy(PULL)
        self.environment = dict(ENV)
        self.event = deepcopy(EVENT)
        self.main = MAIN

    def lookup(self, path):
        if path == f'repos/{REPO}/pulls/7':
            return self.pull
        if path == f'repos/{REPO}/git/ref/heads/main':
            return {'object': {'sha': self.main}}
        if path == f'repos/{REPO}/actions/runs/31/attempts/2':
            return {'id': 31, 'run_attempt': 2, 'event': self.environment['GITHUB_EVENT_NAME'],
                    'path': '.github/workflows/preview.yml', 'repository': REPOSITORY,
                    'head_repository': REPOSITORY, 'head_sha': MAIN,
                    'actor': {'login': self.environment['GITHUB_ACTOR']}}
        if path == f'repos/{REPO}/actions/runs/31/attempts/2/jobs?per_page=100':
            return {'total_count': 1, 'jobs': [{'id': 55, 'run_id': 31, 'run_attempt': 2, 'head_sha': MAIN}]}
        raise AssertionError(f'Unexpected endpoint {path}')

    def select(self):
        return packet_preview.select('fixture', self.environment, self.event, self.lookup)

    def test_bot_activation_and_closed_teardown_bind_exact_run(self):
        plan = self.select()
        self.assertEqual((plan['head'], plan['base'], plan['controller']), (HEAD, MAIN, MAIN))
        self.assertEqual((plan['trigger'], plan['pr'], plan['run_attempt']), ('pull_request', 7, '2'))
        self.event['inputs']['action'] = 'down'
        with self.assertRaisesRegex(ValueError, 'closed pull request'):
            self.select()
        self.pull['state'] = 'closed'
        self.assertEqual(self.select()['action'], 'down')

    def test_stale_head_main_and_label_cannot_activate(self):
        plan = self.select()
        self.pull['labels'] = []
        with self.assertRaisesRegex(ValueError, 'opted-in head'):
            self.select()
        self.pull['labels'] = [{'name': 'preview'}]
        self.pull['head']['sha'] = 'c' * 40
        with self.assertRaisesRegex(ValueError, 'stale pull request head'):
            packet_preview.recheck(plan, self.environment, self.event, self.lookup)
        self.pull['head']['sha'] = HEAD
        self.main = 'd' * 40
        with self.assertRaisesRegex(ValueError, 'no longer main'):
            self.select()

    def test_comment_authority_never_uses_fork_or_draft_source(self):
        self.environment.update(GITHUB_EVENT_NAME='issue_comment', GITHUB_ACTOR='maintainer')
        self.event = {'action': 'created', 'issue': {'number': 7, 'pull_request': {'url': 'fixture'}},
                      'comment': {'body': '/preview', 'author_association': 'MEMBER'}}
        self.assertEqual(self.select()['trigger'], 'issue_comment')
        self.event['comment']['author_association'] = 'CONTRIBUTOR'
        self.assertIsNone(self.select())
        self.event['comment']['author_association'] = 'MEMBER'
        self.pull['draft'] = True
        self.assertIsNone(self.select())
        self.pull['draft'] = False
        self.pull['head']['repo'] = {'id': 99, 'full_name': 'example/fork'}
        self.assertIsNone(self.select())

    def test_package_paths_and_routes_are_exact(self):
        descriptor = {'artifacts': {'app': {
            'reference': 'ghcr.io/example/fixture-web@sha256:' + '8' * 64}},
            'workload': {'routes': [{'host': 'pr-7.example.test', 'path': '/',
                                     'target': {'kind': 'asset'}}]}}
        plan = self.select()
        packet_preview.require_registry(descriptor, 'ghcr.io/example/fixture-web')
        self.assertEqual(packet_preview_effects.routes(plan, descriptor, 'example.test', 'none')['app']['url'],
                         'https://pr-7.example.test')
        with self.assertRaisesRegex(ValueError, 'trusted controller'):
            packet_preview.require_registry(descriptor, 'ghcr.io/example/other')
        with self.assertRaisesRegex(ValueError, 'admitted instance hostnames'):
            packet_preview_effects.routes(plan, descriptor, 'different.test', 'none')
        with self.assertRaisesRegex(ValueError, 'admitted origin'):
            packet_preview_effects.health_path('//example.test/../../secret')

    def test_native_inspection_admits_only_exact_instance_removal(self):
        digest = 'sha256:' + '8' * 64
        environment = dict(self.environment, KOMIZO_SSH_CONFIG='test', KOMIZO_REGISTRY_TOKEN='unused')
        plan = dict(self.select(), action='down')
        native_inspection = {'kind': 'komizo.instance', 'version': 1, 'application': 'fixture',
                             'instance': 'pr-7', 'installed': None}

        def request(application, instance, action, values, *, release_digest):
            self.assertEqual((application, instance), ('fixture', 'pr-7'))
            self.assertNotIn('KOMIZO_REGISTRY_TOKEN', values)
            return (action, release_digest)

        with patch.object(packet_preview_effects.submission, 'request', side_effect=request):
            self.assertIsNone(packet_preview_effects.apply(plan, environment, submit=lambda *_: native_inspection))
            receipt = {'ok': True, 'phase': 'prepared_stopped', 'release_digest': digest}
            live = {**native_inspection, 'installed': {
                'release_digest': digest, 'desired_running': True, 'operation_id': 'a' * 32,
            }}
            submitted = []

            def submit(config, body):
                submitted.append(body)
                return live if body[0] == 'inspect' else receipt

            self.assertEqual(packet_preview_effects.apply(plan, environment, submit=submit), receipt)
            self.assertEqual(submitted, [('inspect', 'current'), ('remove', digest)])

            # The real receipt check also admits an instance with a public UDP port.
            live['installed']['udp'] = {'realtime': {'service': 'api', 'container_port': 7000, 'public_port': 24200,
                                                     'public_addresses': ['203.0.113.10']}}
            submitted.clear()

            def checked(config, body):
                if body[0] != 'inspect':
                    return submit(config, body)
                return packet_preview_effects.submission.receipt(json.dumps(submit(config, body)).encode(), {
                    'action': 'inspect', 'release_digest': body[1], 'application': 'fixture', 'instance': 'pr-7'})

            self.assertEqual(packet_preview_effects.apply(plan, environment, submit=checked), receipt)
            self.assertEqual(submitted, [('inspect', 'current'), ('remove', digest)])

    def test_failed_removal_names_the_host_reason_only_when_the_host_gave_one(self):
        digest = 'sha256:' + '8' * 64
        environment = dict(self.environment, KOMIZO_SSH_CONFIG='test')
        plan = dict(self.select(), action='down')
        live = {'kind': 'komizo.instance', 'version': 1, 'application': 'fixture', 'instance': 'pr-7',
                'installed': {'release_digest': digest, 'desired_running': True, 'operation_id': 'a' * 32}}
        failed = packet_preview_effects.submission.Receipt(
            {'ok': False, 'phase': 'failed', 'release_digest': digest, 'operation_id': 'c' * 32})

        def submit(config, body):
            return live if body[0] == 'inspect' else failed

        with patch.object(packet_preview_effects.submission, 'request',
                          side_effect=lambda application, instance, action, values, **options:
                          (action, options['release_digest'])):
            with self.assertRaisesRegex(ValueError, '^Preview removal did not complete$'):
                packet_preview_effects.apply(plan, environment, submit=submit)
            failed.diagnostic = {'kind': 'komizo.diagnostic', 'version': 1, 'code': 'operation_failed',
                                 'phase': 'installing', 'reason': 'capacity',
                                 'facts': {'pool': 'disk', 'required_bytes': 9, 'available_bytes': 2}}
            with self.assertRaisesRegex(ValueError, '^Preview removal did not complete; Operation ' + 'c' * 32
                                        + r' failed in installing: capacity \(pool=disk, required_bytes=9, '
                                        r'available_bytes=2\) \[code operation_failed\]$'):
                packet_preview_effects.apply(plan, environment, submit=submit)


if __name__ == '__main__':
    unittest.main()

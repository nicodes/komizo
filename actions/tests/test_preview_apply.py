"""Validate the application's declared isolation and HTTPS routes."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import preview


class PreviewRoutes(unittest.TestCase):
    def test_target_validation_rejects_nonconcrete_or_control_character_hosts(self):
        plan = {'pr': 42, 'policy': {'backend': True}}
        for host in ['pr-42.*.test', 'pr-42.example..test', 'pr-42.example.test\n',
                     'pr-42.example.test\t', '-pr-42.example.test']:
            with self.subTest(host=host), self.assertRaises(ValueError):
                preview.targets(plan, 'https://' + host, 'https://pr-42-api.example.test')

    def test_public_api_must_use_the_declared_application_host_and_path(self):
        plan = {'pr': 42, 'policy': {'backend': True, 'public_same_origin_api': True}}
        host = 'pr-42.example.dev'
        routes = [{'host': host, 'path': path, 'target': {'kind': kind}}
                  for path, kind in [('/', 'asset'), ('/api/*', 'service')]]
        routes[1]['strip_prefix'] = True
        descriptor = {'workload': {'routes': routes}}
        self.assertEqual(preview.deployment_targets(plan, descriptor)['api']['url'], 'https://' + host + '/api')
        routes[1]['host'] = 'pr-42-api.example.dev'
        with self.assertRaisesRegex(ValueError, 'application-host /api'):
            preview.deployment_targets(plan, descriptor)

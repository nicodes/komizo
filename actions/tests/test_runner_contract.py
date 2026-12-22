"""Exercise the caller runner contract for packet delivery workflows."""
from pathlib import Path
import unittest

import yaml

WORKFLOWS = Path(__file__).resolve().parents[2] / '.github' / 'workflows'


def workflow(name):
    return yaml.load((WORKFLOWS / f'{name}.yml').read_text(), Loader=yaml.BaseLoader)


class RunnerContract(unittest.TestCase):
    def test_delivery_jobs_default_to_github_with_explicit_runner_input(self):
        for name, job in {
            'publish-packet': 'publish',
            'deploy-packet': 'deliver',
            'operations-packet': 'backup',
            'accept-packet-preview': 'accept',
            'dispatch-packet-preview': 'dispatch',
            'publish-preview-packet': 'publish',
            'preview-packet-effects': 'apply',
        }.items():
            with self.subTest(workflow=name):
                document = workflow(name)
                runner_input = document['on']['workflow_call']['inputs']['runner']
                self.assertEqual(runner_input['type'], 'string')
                self.assertEqual(runner_input['default'], 'ubuntu-24.04')
                self.assertEqual(document['jobs'][job]['runs-on'], '${{ inputs.runner }}')

    def test_private_packet_signer_runner_cannot_be_selected_by_caller(self):
        document = workflow('attest-packet-private')
        self.assertEqual(set(document['on']['workflow_call']['inputs']),
                         {'komizo-ref', 'packet-artifact-id', 'preview'})
        self.assertEqual(document['jobs']['attest']['runs-on'], 'ubuntu-24.04')

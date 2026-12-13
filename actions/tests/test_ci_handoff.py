"""Bind host CI to the exact current-attempt native producer."""
import os
from pathlib import Path
import subprocess
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[2]


class CIHandoff(unittest.TestCase):
    def setUp(self):
        workflow = (ROOT / '.github/workflows/ci.yml').read_text()
        self.jobs = yaml.load(workflow, Loader=yaml.BaseLoader)['jobs']
        self.integration = self.jobs['build-test-host']
        self.producer = self.jobs['build-test-linux-x86-64']

    def test_integration_depends_on_the_linux_x86_64_producer_only(self):
        self.assertEqual(self.integration['needs'], 'build-test-linux-x86-64')
        platforms = self.producer['strategy']['matrix']['include']
        self.assertEqual([(p['platform'], p['arch']) for p in platforms], [('Linux', 'x86_64')])
        self.assertEqual(self.producer['steps'], self.jobs['build-test']['steps'])

    def test_integration_downloads_the_successful_producers_exact_artifact(self):
        outputs = self.producer['outputs']
        self.assertEqual(outputs['artifact-id'], '${{ steps.native.outputs.artifact-id }}')
        self.assertEqual(outputs['attempt'], '${{ steps.native-attempt.outputs.attempt }}')
        gate = self.integration['steps'][1]
        download = next(step for step in self.integration['steps']
                        if step.get('uses', '').startswith('actions/download-artifact@'))
        self.assertEqual(gate['env']['NATIVE_ATTEMPT'],
                         '${{ needs.build-test-linux-x86-64.outputs.attempt }}')
        self.assertEqual(gate['env']['NATIVE_ARTIFACT_ID'],
                         '${{ needs.build-test-linux-x86-64.outputs.artifact-id }}')
        self.assertEqual(download['with']['artifact-ids'], gate['env']['NATIVE_ARTIFACT_ID'])
        for attempt, artifact_id, expected in [('2', '123', 0), ('1', '123', 1),
                                               ('2', '', 1), ('2', '12,34', 1)]:
            with self.subTest(attempt=attempt, artifact_id=artifact_id):
                result = subprocess.run(
                    ['bash', '-c', gate['run']], check=False,
                    env={**os.environ, 'GITHUB_RUN_ATTEMPT': '2', 'NATIVE_ATTEMPT': attempt,
                         'NATIVE_ARTIFACT_ID': artifact_id},
                )
                self.assertEqual(result.returncode, expected)

    def test_dependency_merge_dispatch_keeps_the_exact_tree_receipt(self):
        expression = ' '.join(self.integration['name'].split())
        self.assertIn(
            "github.event_name == 'workflow_dispatch' && inputs.head != '' && 'Validate dependency merge'",
            expression,
        )
        self.assertIn("'Draft - Build and test (integration)' || 'Build and test (integration)'", expression)
        steps = self.integration['steps']
        merge = next(step for step in steps if step.get('id') == 'merge')
        receipt = next(step for step in steps if step.get('name', '').startswith('Validated tree '))
        self.assertEqual(receipt['name'], 'Validated tree ${{ steps.merge.outputs.tree }}')
        self.assertEqual(merge['if'], "inputs.head != ''")
        self.assertEqual(receipt['if'], merge['if'])
        self.assertEqual(receipt['env']['AKROS_TREE'], '${{ steps.merge.outputs.tree }}')
        self.assertIn('git diff --quiet HEAD --', receipt['run'])

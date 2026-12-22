"""Bind host CI to the successful native producer of the same run."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location('native_producer', ROOT / 'tests/support/native_producer.py')
producer = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(producer)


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
        self.assertEqual(self.integration['permissions'], {'actions': 'read', 'contents': 'read'})
        gate = self.integration['steps'][1]
        download = next(step for step in self.integration['steps']
                        if step.get('uses', '').startswith('actions/download-artifact@'))
        self.assertEqual(gate['env']['NATIVE_ATTEMPT'],
                         '${{ needs.build-test-linux-x86-64.outputs.attempt }}')
        self.assertEqual(gate['env']['NATIVE_ARTIFACT_ID'],
                         '${{ needs.build-test-linux-x86-64.outputs.artifact-id }}')
        self.assertEqual(gate['env']['GH_TOKEN'], '${{ github.token }}')
        self.assertEqual(gate['run'], 'python3 -I -B tests/support/native_producer.py')
        self.assertEqual(download['with']['artifact-ids'], gate['env']['NATIVE_ARTIFACT_ID'])
        self.assertEqual(download['with']['run-id'], '${{ github.run_id }}')
        self.assertEqual(download['with']['github-token'], '${{ github.token }}')
        self.assertNotIn('digest-mismatch', download['with'])
        self.assertEqual(producer.ARTIFACT, 'native-Linux_x86_64')
        self.assertIn(f"name: native-${{{{ inputs.platform }}}}_${{{{ inputs.arch }}}}", (
            ROOT / '.github/actions/build-native/action.yml').read_text())

    def test_the_attempt_output_proves_the_build_and_tests_passed(self):
        # The gate trusts the attempt output instead of reading the job list: the producer
        # writes it in its last step, after the build and every test, and the integration job
        # runs only when the producer succeeded.
        steps = self.producer['steps']
        native = next(i for i, step in enumerate(steps) if step.get('id') == 'native')
        self.assertEqual(steps[native]['uses'], './.github/actions/build-native')
        self.assertEqual(steps[-1]['id'], 'native-attempt')
        self.assertNotIn('if', steps[-1])
        self.assertNotIn('continue-on-error', steps[native])
        self.assertNotIn('continue-on-error', steps[-1])
        self.assertNotIn('continue-on-error', self.producer)
        self.assertEqual(steps[-1]['run'], 'printf \'attempt=%s\\n\' "$GITHUB_RUN_ATTEMPT" >> "$GITHUB_OUTPUT"')
        self.assertEqual(self.integration['if'], 'github.event.pull_request.draft != true')

    def test_the_gate_admits_an_inherited_producer_and_refuses_others(self):
        gate = self.integration['steps'][1]
        cases = [
            ('2', '2', {}, 0, ''),
            ('2', '1', {}, 0, 'did not re-run the Linux x86_64 build'),
            ('1', '2', {}, 1, 'later than this attempt 1'),
            ('2', '1', {'artifact': None}, 1, 'from attempt 1 no longer exists. A later attempt replaced it or it expired. Re-run all jobs'),
            ('2', '1', {'run': 99}, 1, 'is not the native-Linux_x86_64 handoff of run 42'),
            ('2', '1', {'raw': 'not json'}, 1, 'returned invalid JSON. Re-run all jobs'),
            ('2', '1', {'fail': 'gh: Server Error (HTTP 502)'}, 1, 'failed: gh: Server Error (HTTP 502). Re-run all jobs'),
        ]
        for current, native, change, expected, message in cases:
            with self.subTest(current=current, native=native, change=change), \
                    tempfile.TemporaryDirectory() as directory:
                (Path(directory) / 'fixtures.json').write_text(json.dumps(api(**change)))
                fake = Path(directory) / 'gh'
                fake.write_text(FAKE_GH)
                fake.chmod(0o755)
                result = subprocess.run(
                    ['bash', '-c', gate['run']], check=False, cwd=ROOT, capture_output=True, text=True,
                    env={**os.environ, 'PATH': f"{directory}:{os.environ['PATH']}",
                         'FAKE_GH_FIXTURES': str(Path(directory) / 'fixtures.json'),
                         'GITHUB_REPOSITORY': 'owner/repo', 'GITHUB_RUN_ID': '42',
                         'GITHUB_RUN_ATTEMPT': current, 'NATIVE_ATTEMPT': native,
                         'NATIVE_ARTIFACT_ID': '123'},
                )
                self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
                self.assertIn(message, result.stdout)
                self.assertEqual(result.stderr, '')
                if expected:
                    self.assertEqual(len(result.stdout.splitlines()), 1)
                    self.assertTrue(result.stdout.startswith('::error::'))

    def test_a_missing_or_slow_github_cli_fails_with_one_message(self):
        for error, message in [(FileNotFoundError('gh'), 'GitHub CLI is not installed'),
                               (subprocess.TimeoutExpired('gh', 60), 'timed out after 60 seconds. Re-run all jobs')]:
            with self.subTest(error=type(error).__name__), \
                    mock.patch.object(producer.subprocess, 'run', side_effect=error):
                with self.assertRaises(producer.Refused) as raised:
                    producer.github('repos/owner/repo/actions/artifacts/123')
                self.assertIn(message, str(raised.exception))

    def test_admission_rules(self):
        environment = {'GITHUB_REPOSITORY': 'owner/repo', 'GITHUB_RUN_ID': '42', 'GITHUB_RUN_ATTEMPT': '3',
                       'NATIVE_ATTEMPT': '2', 'NATIVE_ARTIFACT_ID': '123'}
        self.assertEqual(producer.admit(environment, lookup(api())), 2)
        self.assertEqual(producer.admit({**environment, 'NATIVE_ATTEMPT': '3'}, lookup(api())), 3)
        self.assertEqual(producer.admit({**environment, 'NATIVE_ATTEMPT': '1'}, lookup(api())), 1)
        refused = [
            ({'NATIVE_ATTEMPT': '4'}, {}),
            ({'NATIVE_ATTEMPT': ''}, {}),
            ({'NATIVE_ATTEMPT': '0'}, {}),
            ({'NATIVE_ATTEMPT': '2 '}, {}),
            ({'NATIVE_ARTIFACT_ID': ''}, {}),
            ({'NATIVE_ARTIFACT_ID': '12,34'}, {}),
            ({'NATIVE_ARTIFACT_ID': '0123'}, {}),
            ({'GITHUB_RUN_ATTEMPT': 'x'}, {}),
            ({'GITHUB_RUN_ID': ''}, {}),
            ({}, {'artifact': None}),
            ({}, {'artifact': []}),
            ({}, {'run': 41}),
            ({}, {'run': '42'}),
            ({}, {'origin': None}),
            ({}, {'id': 124}),
            ({}, {'name': 'native-Linux_arm64'}),
            ({}, {'expired': True}),
            ({}, {'expired': None}),
        ]
        for override, change in refused:
            with self.subTest(override=override, change=change):
                with self.assertRaises(producer.Refused):
                    producer.admit({**environment, **override}, lookup(api(**change)))
        for repository in ['owner/repo/extra', 'owner/repo?x=1', '']:
            with self.subTest(repository=repository):
                with self.assertRaises(producer.Refused):
                    producer.admit({**environment, 'GITHUB_REPOSITORY': repository}, unexpected_lookup)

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


FAKE_GH = """#!/usr/bin/env python3
import json, os, sys
fixtures = json.load(open(os.environ['FAKE_GH_FIXTURES']))
assert sys.argv[1] == 'api' and len(sys.argv) == 3, sys.argv
if 'fail' in fixtures:
    print(fixtures['fail'], file=sys.stderr)
    sys.exit(1)
if 'raw' in fixtures:
    print(fixtures['raw'])
    sys.exit(0)
if sys.argv[2] not in fixtures:
    print('gh: Not Found (HTTP 404)', file=sys.stderr)
    sys.exit(1)
print(json.dumps(fixtures[sys.argv[2]]))
"""

MISSING = object()


def api(artifact=MISSING, run=42, id=123, name='native-Linux_x86_64', expired=False, origin=MISSING,
        raw=None, fail=None):
    if raw is not None:
        return {'raw': raw}
    if fail is not None:
        return {'fail': fail}
    if artifact is MISSING:
        artifact = {'id': id, 'name': name, 'expired': expired,
                    'workflow_run': {'id': run, 'head_sha': 'a' * 40} if origin is MISSING else origin}
    return {} if artifact is None else {'repos/owner/repo/actions/artifacts/123': artifact}


def lookup(fixtures):
    return lambda path: fixtures.get(path)


def unexpected_lookup(path):
    raise AssertionError(f'refused input must not reach GitHub: {path}')

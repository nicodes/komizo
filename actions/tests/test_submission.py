import copy
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
import runpy
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import oci_registry as registry
import submission
from unittest.mock import patch
from test_release_packet import descriptor

ENV = {'GITHUB_SERVER_URL': 'https://github.com', 'GITHUB_REPOSITORY': 'example/mailroom',
       'GITHUB_REPOSITORY_ID': '123', 'GITHUB_SHA': 'a'*40, 'GITHUB_RUN_ID': '456',
       'GITHUB_RUN_ATTEMPT': '1', 'GITHUB_REF': 'refs/heads/main', 'GITHUB_EVENT_NAME': 'push'}


def receipt(body, **fields):
    return {'kind': 'komizo.operation', 'version': 1, 'operation_id': submission.proposed_operation(body),
            **{key: body[key] for key in ['application', 'instance', 'release_digest']},
            'phase': 'ready', 'ok': True, 'reconciliation_required': False, **fields}


class FixedSubmission(unittest.TestCase):
    def request(self, **values):
        return submission.request('mailroom', 'production', 'deploy', ENV,
                                  descriptor=descriptor(), now=100, nonce='b'*32,
                                  token_request=lambda env, aud: 'header.payload.signature', **values)

    def test_audience_binds_exact_release_action_nonce_and_private_registry_authority(self):
        seen = []
        env = ENV | {'KOMIZO_REGISTRY_USER': 'example', 'KOMIZO_REGISTRY_TOKEN': 'private-token'}
        body = submission.request('mailroom', 'production', 'deploy', env, descriptor=descriptor(),
                                  now=100, nonce='b'*32, token_request=lambda env, aud: seen.append(aud) or 'a.b.c')
        proof = body.pop('proof')
        self.assertEqual(seen, ['komizo-request:sha256:' + hashlib.sha256(registry.canonical(body)).hexdigest()])
        self.assertEqual(body['authority'], 'github')
        self.assertEqual(body['registry']['token'], 'private-token')
        self.assertEqual(body['expires_at'], 220)
        self.assertEqual(proof, 'a.b.c')

    def test_source_app_authority_and_freshness_cannot_be_relabeled(self):
        for key, value in [('GITHUB_SHA', 'c'*40), ('GITHUB_REF', 'refs/pull/1/merge'),
                           ('GITHUB_REPOSITORY_ID', '321'), ('GITHUB_EVENT_NAME', 'pull_request')]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                submission.request('mailroom', 'production', 'deploy', ENV | {key: value}, descriptor=descriptor())
        for values in [{'validity': 301}, {'release_digest': 'sha256:'+'c'*64}]:
            with self.assertRaises(ValueError): self.request(**values)

    def test_preview_preserves_selected_source_and_independent_publisher(self):
        release = descriptor(revision='c'*40); digest = registry.digest(registry.canonical(release))
        proof = {'kind': 'komizo.release-proof', 'version': 1, 'release_digest': digest,
                 'source_revision': 'c'*40, 'run_id': '456', 'run_attempt': '1',
                 'workflow_ref': 'example/mailroom/.github/workflows/pr-preview.yml@refs/heads/main',
                 'workflow_sha': 'a'*40, 'proof': 'a.b.c'}
        body = submission.request('mailroom', 'pr-1', 'deploy', ENV, descriptor=release,
                                  release_proof=proof, ttl_seconds=3600, token_request=lambda *_: 'a.b.c')
        self.assertEqual(body['release']['source']['revision'], 'c'*40)
        self.assertEqual(body['release_proof']['workflow_sha'], 'a'*40)
        self.assertEqual(body['ttl_seconds'], 3600)
        with self.assertRaises(ValueError):
            submission.request('mailroom', 'pr-1', 'deploy', ENV, descriptor=release, token_request=lambda *_: 'a.b.c')
        with self.assertRaises(ValueError): submission.producer_proof(proof | {'source_revision': 'a'*40}, digest, 'c'*40)

    def test_receipt_must_prove_exact_terminal_operation(self):
        body = self.request(); valid = receipt(body)
        self.assertEqual(submission.receipt(registry.canonical(valid), body), valid)
        for change in [{'application': 'another'}, {'release_digest': 'sha256:'+'c'*64},
                       {'phase': 'admitted'}, {'ok': False}, {'operation_id': ''},
                       {'phase': 'needs_reconciliation', 'ok': False, 'reconciliation_required': False},
                       {'debug': 'untyped output'}]:
            with self.subTest(change=change), self.assertRaises(ValueError): submission.receipt(registry.canonical(valid | change), body)
        with self.assertRaises(ValueError): submission.receipt(b'not a receipt', body)

    def test_inspection_preserves_distinct_stopped_installed_and_prepared_identities(self):
        body = {'action': 'inspect', 'release_digest': 'current', 'application': 'mailroom', 'instance': 'production'}
        installed = {'release_digest': 'sha256:'+'a'*64, 'desired_running': False, 'operation_id': 'b'*32}
        prepared = {'release_digest': 'sha256:'+'c'*64, 'operation_id': 'd'*32}
        inspection = {'kind': 'komizo.instance', 'version': 1, 'application': 'mailroom', 'instance': 'production',
                      'installed': installed, 'prepared': prepared}
        self.assertEqual(submission.receipt(registry.canonical(inspection), body), inspection)
        for candidate in [None, 'untyped', prepared | {'release_digest': 'current'}, prepared | {'operation_id': 'short'},
                          prepared | {'release_digest': True}, prepared | {'desired_running': True}]:
            with self.subTest(prepared=candidate), self.assertRaises(ValueError):
                submission.receipt(registry.canonical(inspection | {'prepared': candidate}), body)
        for candidate in [None, installed | {'desired_running': True}]:
            with self.subTest(installed=candidate), self.assertRaises(ValueError):
                submission.receipt(registry.canonical(inspection | {'installed': candidate}), body)

    def test_inspection_accepts_only_the_exact_public_udp_mapping_shape(self):
        body = {'action': 'inspect', 'release_digest': 'current', 'application': 'mailroom', 'instance': 'production'}
        mapping = {'service': 'api', 'container_port': 7000, 'public_port': 24100, 'public_addresses': ['203.0.113.10']}

        def inspection(udp):
            return {'kind': 'komizo.instance', 'version': 1, 'application': 'mailroom', 'instance': 'production',
                    'installed': {'release_digest': 'sha256:'+'a'*64, 'desired_running': True,
                                  'operation_id': 'b'*32, 'udp': udp}}

        for accepted in [{'realtime': mapping},
                         {'r' + 'a'*30: mapping | {'public_addresses': ['203.0.113.10', '198.51.100.7']}},
                         {'entry-' + str(number): mapping for number in range(16)}]:
            with self.subTest(accepted=accepted):
                self.assertEqual(submission.receipt(registry.canonical(inspection(accepted)), body), inspection(accepted))
        refused = [None, {}, [], 'realtime', {'realtime': None}, {'realtime': {}},
                   {'entry-' + str(number): mapping for number in range(17)},
                   {'Realtime': mapping}, {'1st': mapping}, {'r' + 'a'*31: mapping}, {'realtime\n': mapping},
                   {'realtime': mapping | {'protocol': 'udp'}}]
        refused += [{'realtime': {key: value for key, value in mapping.items() if key != missing}} for missing in mapping]
        refused += [{'realtime': mapping | change} for change in [
            {'service': 'Api'}, {'service': None}, {'service': ''},
            *[{key: value} for key in ['container_port', 'public_port'] for value in [1023, 65536, True, '7000', 7000.0, None]],
            *[{'public_addresses': value} for value in [
                [], None, '203.0.113.10', ['203.0.113.10']*2, ['203.0.113.' + str(n) for n in range(5)], ['203.0.113.010'],
                ['203.0.113'], ['2001:db8::10'], ['example.test'], ['203.0.113.10 '], [3405803786], [True], [None]]]]]
        for udp in refused:
            with self.subTest(refused=udp), self.assertRaisesRegex(ValueError, 'invalid installed state'):
                submission.receipt(registry.canonical(inspection(udp)), body)

    def test_ssh_uses_fixed_command_stdin_private_config_and_never_retries(self):
        body = self.request(); calls = []
        def execute(arguments, **options):
            calls.append((arguments, options)); return registry.canonical(receipt(body))
        with tempfile.TemporaryDirectory() as temp:
            config = Path(temp) / 'config'; config.write_text('Host deploy-target\n'); config.chmod(0o600)
            submission.submit(config, body, execute=execute)
            arguments, options = calls[0]
            self.assertEqual(arguments[-2:], ['deploy-target', 'komizo-box submit'])
            self.assertNotIn('a.b.c', ' '.join(arguments))
            self.assertEqual(json.loads(options['input']), body)
            self.assertEqual(options['timeout'], 1500)
            config.chmod(0o644)
            with self.assertRaises(ValueError): submission.submit(config, body, execute=execute)
        self.assertEqual(len(calls), 1)

    def test_disconnect_retains_proposed_identity_without_claiming_admission(self):
        body=self.request();proposed=submission.proposed_operation(body)
        self.assertEqual(proposed,'3a136f1b4cdd49cd0c83b4231129a21f')
        with tempfile.TemporaryDirectory() as temp:
            config=Path(temp)/'config';config.write_text('Host deploy-target\n');config.chmod(0o600)
            output=Path(temp)/'output'
            def uncertain(*args,**options): raise TimeoutError('no completion response')
            with patch.dict(os.environ,{'GITHUB_OUTPUT':str(output)}), self.assertRaisesRegex(ValueError,proposed+' is not confirmed admitted'):
                submission.submit(config,body,execute=uncertain)
            self.assertEqual(output.read_text(),'proposed-operation-id='+proposed+'\n')
        with self.assertRaises(ValueError):
            submission.receipt(registry.canonical(receipt(body,operation_id='c'*32)),body)

    def test_native_transport_bounds_stdout_stderr_and_failure(self):
        self.assertEqual(submission.transport([sys.executable, '-c', 'import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())'], input=b'bounded', timeout=5), b'bounded')
        for script in ['import sys; sys.stdout.buffer.write(b"a" * 5000000)',
                       'import sys; sys.stderr.buffer.write(b"a" * 70000)', 'raise SystemExit(1)']:
            with self.assertRaises(ValueError): submission.transport([sys.executable, '-c', script], input=b'{}', timeout=5)


class RefusalReports(unittest.TestCase):
    FIRST = 'Fresh release authorization refused; no host mutation submitted.'

    def test_a_plain_value_error_reports_its_author_written_message(self):
        self.assertEqual(submission.refusal_report(ValueError('production source advanced\nbefore   release')),
                         ['Reason: production source advanced before release'])

    def test_value_error_subclasses_report_only_their_class(self):
        for error in [json.JSONDecodeError('secret-token', 'secret-token', 3), UnicodeDecodeError('utf-8', b'x', 0, 1, 'secret-token')]:
            report = ' '.join(submission.refusal_report(error))
            self.assertIn(type(error).__name__, report); self.assertNotIn('secret-token', report)

    def test_other_exceptions_report_a_category_without_their_content(self):
        for error in [OSError('secret-token'), KeyError('secret-token'), TypeError('secret-token')]:
            self.assertEqual(submission.refusal_report(error), ['Cause: ' + type(error).__name__])

    def test_subprocess_failures_report_two_command_words_and_status_never_output(self):
        failed = subprocess.CalledProcessError(4, ['gh', 'api', 'repos/x/y/branches/main', '--token', 'secret-token'],
                                               output=b'secret-token', stderr=b'secret-token')
        timed = subprocess.TimeoutExpired(['git', 'rev-parse', 'secret-token'], 30, output=b'secret-token')
        self.assertEqual(submission.refusal_report(failed), ['Cause may be transient: CalledProcessError: gh api exited with status 4'])
        self.assertEqual(submission.refusal_report(timed), ['Cause looks transient: TimeoutExpired: git rev-parse timed out after 30s'])
        self.assertEqual(submission.refusal_report(subprocess.SubprocessError('secret-token')), ['Cause may be transient: SubprocessError'])

    def test_a_failed_lookup_is_reported_as_transient(self):
        error = submission.TransientLookupError('GitHub lookup failed after 3 attempts: submission exceeded its completion deadline')
        self.assertTrue(submission.refusal_report(error)[0].startswith('Cause looks transient'))

    def test_a_lookup_is_retried_a_bounded_number_of_times_and_returns_a_later_success(self):
        calls = []
        def flaky(arguments, **_):
            calls.append(arguments)
            if len(calls) < 3: raise ValueError('submission did not return an authenticated completion')
            return b'{}'
        sleeps = []
        with patch.object(submission, 'transport', flaky):
            self.assertEqual(submission.lookup('repos/x/y', sleep=sleeps.append), b'{}')
        self.assertEqual(len(calls), 3); self.assertEqual(sleeps, [2, 2])

    def test_a_lookup_that_keeps_failing_is_refused_after_three_attempts(self):
        with patch.object(submission, 'transport', side_effect=ValueError('submission exceeded its completion deadline')) as transport:
            with self.assertRaisesRegex(submission.TransientLookupError, 'after 3 attempts: submission exceeded'):
                submission.lookup('repos/x/y', sleep=lambda _: None)
        self.assertEqual(transport.call_count, 3)


def diagnostic(**fields):
    value = {'kind': 'komizo.diagnostic', 'version': 1, 'code': 'request_refused', 'reason': 'disk_reserve',
             'facts': {'required_bytes': 10, 'artifact': 'web'}, **fields}
    return json.dumps({key: item for key, item in value.items() if item is not None}).encode()


class HostDiagnostics(unittest.TestCase):
    UNKNOWN = 'submission outcome is unknown; inspect before retrying; proposed operation {} is not confirmed admitted'

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.config = Path(self.temp.name) / 'config'
        self.config.write_text('Host deploy-target\n'); self.config.chmod(0o600)
        self.body = FixedSubmission.request(self)
        self.proposed = submission.proposed_operation(self.body)

    def submit(self, status, stdout, stderr=b'', body=None):
        return submission.submit(self.config, body or self.body, execute=lambda *_, **__: (status, stdout, stderr))

    def refusal(self, stderr, body=None):
        with self.assertRaises(submission.HostRefusal) as raised:
            self.submit(1, submission.REFUSAL, stderr, body)
        self.assertIsInstance(raised.exception, ValueError)
        return str(raised.exception)

    def test_a_refusal_names_the_host_reason_and_keeps_the_admission_warning(self):
        stderr = b'komizo-box: private detail secret-token\n' + diagnostic() + b'\n'
        self.assertEqual(self.refusal(stderr),
                         'Host refused: disk_reserve (required_bytes=10, artifact=web) '
                         '[code request_refused]; proposed operation ' + self.proposed
                         + ' is not confirmed admitted; inspect before retrying')

    def test_a_refusal_without_a_diagnostic_is_still_told_apart_from_a_lost_answer(self):
        # A mutation's bare frame may also follow an admitted operation that lost its acknowledgment.
        message = self.refusal(b'komizo-box: host refused submission secret-token\n')
        self.assertEqual(message, 'Host refused the request or lost its acknowledgment; proposed operation '
                         + self.proposed + ' is not confirmed admitted; inspect before retrying')
        for status, stdout in [(1, b''), (255, b''), (1, submission.REFUSAL + b'x'), (0, submission.REFUSAL)]:
            with self.subTest(status=status, stdout=stdout), \
                    self.assertRaisesRegex(ValueError, '^' + self.UNKNOWN.format(self.proposed) + '$'):
                self.submit(status, stdout, diagnostic())

    def test_a_host_that_answers_after_the_deadline_leaves_an_unknown_outcome_with_its_operation(self):
        # After a failed deployment the host returns to the previous release before it answers.
        late = [sys.executable, '-c', 'import time; time.sleep(30)']
        body = {**self.body, 'timeout_seconds': 1}
        with self.assertRaisesRegex(ValueError, '^' + self.UNKNOWN.format(submission.proposed_operation(body)) + '$'):
            submission.submit(self.config, body, execute=lambda _, **fields: submission.exchange(late, **fields))

    def test_an_inspection_refusal_is_definite_and_names_its_reason(self):
        inspect = {'action': 'inspect', 'release_digest': 'current', 'application': 'mailroom',
                   'instance': 'production', 'timeout_seconds': 60}
        self.assertEqual(self.refusal(diagnostic(reason='capacity', code='capacity', facts={}), inspect),
                         'Host refused: capacity')
        self.assertEqual(self.refusal(b'', inspect), 'Host refused without a reason')
        # An inspection proposes no operation, so a top-level id never reads as a failure.
        self.assertEqual(self.refusal(diagnostic(operation_id='c'*32, phase='jobs', facts={}), inspect),
                         'Host refused: disk_reserve [code request_refused]')

    def test_a_refusal_naming_the_proposed_operation_says_it_may_have_been_admitted(self):
        stderr = diagnostic(operation_id=self.proposed, phase='staging', reason='acknowledgment_uncertain',
                            facts={})
        self.assertEqual(self.refusal(stderr), f'Operation {self.proposed} may have been admitted or may still be '
                         'in admission, and the host returned no receipt: acknowledgment_uncertain in staging '
                         '[code request_refused]; inspect it before retrying')
        self.assertEqual(self.refusal(diagnostic(operation_id=self.proposed, reason='acknowledgment_uncertain',
                                                 facts={})),
                         f'Operation {self.proposed} may have been admitted or may still be in admission, and the '
                         'host returned no receipt: acknowledgment_uncertain [code request_refused]; '
                         'inspect it before retrying')

    def test_a_refusal_naming_another_operation_ignores_that_id(self):
        message = self.refusal(diagnostic(operation_id='c'*32, phase='jobs'))
        self.assertEqual(message, 'Host refused: disk_reserve (required_bytes=10, artifact=web) '
                         '[code request_refused]; proposed operation ' + self.proposed
                         + ' is not confirmed admitted; inspect before retrying')
        self.assertNotIn('c'*32, message); self.assertNotIn('failed', message)

    def test_a_line_is_read_only_up_to_its_bound_and_only_as_utf8(self):
        def sized(size):
            line = diagnostic()[:-1] + b' ' * (size - len(diagnostic())) + b'}'
            self.assertEqual(len(line), size)
            return line
        self.assertEqual(submission.diagnostic(sized(submission.MAX_DIAGNOSTIC))['reason'], 'disk_reserve')
        self.assertIsNone(submission.diagnostic(sized(submission.MAX_DIAGNOSTIC + 1)))
        for encoding in ['utf-16-le', 'utf-32-le']:
            with self.subTest(encoding=encoding):
                line = diagnostic().decode().encode(encoding)
                self.assertTrue(line.startswith(b'{'))
                self.assertEqual(json.loads(line)['reason'], 'disk_reserve')
                self.assertIsNone(submission.diagnostic(line))

    def test_a_failed_operation_carries_its_reason_without_changing_the_receipt(self):
        failed = receipt(self.body, phase='failed', ok=False)
        stderr = diagnostic(operation_id=self.proposed, phase='jobs', code='operation_failed', reason='task_failed',
                            facts={'task': 'migrate', 'exit_code': 3})
        result = self.submit(0, registry.canonical(failed), stderr)
        self.assertEqual(result, failed)
        self.assertEqual(registry.canonical(result), registry.canonical(failed))
        self.assertEqual(submission.failure(result), f'Operation {self.proposed} failed in jobs: '
                         'task_failed (task=migrate, exit_code=3) [code operation_failed]')
        stuck = receipt(self.body, phase='needs_reconciliation', ok=False, reconciliation_required=True)
        without_phase = self.submit(0, registry.canonical(stuck), diagnostic(reason='unclassified', facts={}))
        self.assertEqual(submission.failure(without_phase), f'Operation {self.proposed} failed: '
                         'unclassified [code request_refused]; it ended needs_reconciliation')

    def test_without_a_matching_diagnostic_a_receipt_explains_nothing(self):
        failed = receipt(self.body, phase='failed', ok=False)
        for status, stdout, stderr in [(0, registry.canonical(failed), b''),
                                       (0, registry.canonical(failed), diagnostic(operation_id='c'*32)),
                                       (0, registry.canonical(receipt(self.body)), diagnostic())]:
            with self.subTest(stderr=stderr):
                self.assertIsNone(submission.failure(self.submit(status, stdout, stderr)))
        self.assertIsNone(submission.failure(failed))

    def test_an_unknown_reason_from_a_newer_host_prints_as_sent(self):
        stderr = diagnostic(code='future_code', reason='future_reason', facts={'new_fact': 7, 'pool': 'disk.v2'})
        self.assertTrue(self.refusal(stderr).startswith(
            'Host refused: future_reason (new_fact=7, pool=disk.v2) [code future_code];'))

    def test_anything_but_one_exact_diagnostic_line_is_ignored(self):
        many = {f'fact_{n}': n for n in range(17)}
        malformed = [
            b'not json secret-token', b'{"kind":"komizo.diagnostic"', diagnostic()[:-1] + b',"extra":1}',
            diagnostic(kind='komizo.other'), diagnostic(version=2), diagnostic(version=True), diagnostic(version='1'),
            diagnostic(reason='Disk reserve'), diagnostic(reason='disk\nreserve'), diagnostic(reason=''),
            diagnostic(code=None), diagnostic(reason=None), diagnostic(facts=None), diagnostic(code=7),
            diagnostic(phase='Staging'), diagnostic(operation_id='short'), diagnostic(operation_id='A'*32),
            diagnostic(facts=[]), diagnostic(facts=many), diagnostic(facts={'Bytes': 1}),
            diagnostic(facts={'bytes': 1.5}), diagnostic(facts={'bytes': -1}), diagnostic(facts={'bytes': 1 << 64}),
            diagnostic(facts={'bytes': True}), diagnostic(facts={'bytes': None}), diagnostic(facts={'bytes': [1]}),
            diagnostic(facts={'path': '/var/lib/secret-token'}), diagnostic(facts={'note': 'two words'}),
            diagnostic(facts={'name': 'a' * 65}), diagnostic(facts={'name': 'Web'}),
            diagnostic()[:-1] + b',"reason":"capacity"}',
            diagnostic()[:-1] + b' ' * submission.MAX_DIAGNOSTIC + b'}',
            diagnostic() + b'\n' + diagnostic(reason='capacity'),
            b'\xff' + diagnostic(), b' ' + diagnostic(),
        ]
        self.assertGreater(len(malformed[-4]), submission.MAX_DIAGNOSTIC)
        for stderr in malformed:
            with self.subTest(stderr=stderr[:80]):
                self.assertIsNone(submission.diagnostic(stderr))
                message = self.refusal(stderr)
                self.assertTrue(message.startswith('Host refused the request or lost its acknowledgment;'))
                self.assertNotIn('secret-token', message)
        self.assertIsNone(submission.diagnostic(None))
        self.assertEqual(submission.diagnostic(b'\r\nssh: warning\n' + diagnostic() + b'\n')['reason'], 'disk_reserve')

    def test_the_native_exchange_keeps_bounded_stderr_and_the_exit_status(self):
        script = ('import sys; sys.stdin.buffer.read(); sys.stdout.buffer.write(%r); '
                  'sys.stderr.buffer.write(b"komizo-box: refused\\n" + %r + b"\\n"); raise SystemExit(1)'
                  % (submission.REFUSAL, diagnostic()))
        status, stdout, stderr = submission.exchange([sys.executable, '-c', script], input=b'{}', timeout=5)
        self.assertEqual((status, stdout), (1, submission.REFUSAL))
        with self.assertRaises(submission.HostRefusal):
            submission.submit(self.config, self.body, execute=lambda _, **options: submission.exchange(
                [sys.executable, '-c', script], **options))
        oversized = 'import sys; sys.stdin.buffer.read(); sys.stderr.buffer.write(b"a" * 65537)'
        with self.assertRaisesRegex(ValueError, 'error response exceeds its bound'):
            submission.exchange([sys.executable, '-c', oversized], input=b'{}', timeout=5)
        self.assertEqual(len(submission.exchange([sys.executable, '-c', 'import sys; sys.stderr.buffer.write(b"a" * 65536)'],
                                                 input=b'{}', timeout=5)[2]), 65536)
        with self.assertRaisesRegex(ValueError, '^' + self.UNKNOWN.format(self.proposed) + '$'):
            submission.submit(self.config, self.body, execute=lambda _, **options: submission.exchange(
                [sys.executable, '-c', oversized], **options))

    def main(self, outcome):
        arguments = ['submission.py', '--application', 'mailroom', '--action', 'restart',
                     '--release-digest', 'sha256:' + 'a'*64, '--ssh-config', str(self.config)]
        cwd = os.getcwd(); os.chdir(self.temp.name); self.addCleanup(os.chdir, cwd)
        stderr = io.StringIO()
        with patch.object(sys, 'argv', arguments), patch.object(submission, 'request', return_value=self.body), \
                patch.object(submission, 'submit', side_effect=outcome), patch.dict(os.environ, {}, clear=False), \
                redirect_stdout(io.StringIO()), redirect_stderr(stderr), self.assertRaises(SystemExit) as exited:
            os.environ.pop('GITHUB_OUTPUT', None)
            submission.main()
        return exited.exception.code, stderr.getvalue()

    def test_main_prints_the_host_reason_and_keeps_its_exit_status(self):
        refused = submission.HostRefusal(submission.refusal(json.loads(diagnostic()), self.proposed))
        self.assertEqual(self.main(refused), (1, str(refused) + '.\n'))
        failed = submission.Receipt(receipt(self.body, phase='failed', ok=False))
        failed.diagnostic = json.loads(diagnostic(phase='staging'))
        self.assertEqual(self.main([failed]), (1, submission.failure(failed) + '.\n'))
        Path(self.temp.name, '.artifacts/komizo-operation.json').unlink()
        self.assertEqual(self.main([receipt(self.body, phase='failed', ok=False)]), (1, ''))
        unknown = ValueError(self.UNKNOWN.format(self.proposed))
        self.assertEqual(submission.refusal_report(refused), ['Reason: ' + str(refused)])
        self.assertEqual(self.main(unknown), (1, 'Komizo submission refused or outcome unknown; inspect before retrying.'
                                              ' Proposed operation ' + self.proposed + ' is not confirmed admitted.\n'))

    def held(self, **facts):
        value = submission.Receipt(receipt(self.body, phase='needs_reconciliation', ok=False, reconciliation_required=True))
        value.diagnostic = json.loads(diagnostic(phase='jobs', code='jobs_failed', reason='unclassified', operation_id=self.proposed,
            facts={'held': 'job_failed', 'recover': 'evidence', 'then': 'deploy', 'job': 'migrate', **facts}))
        return value

    def test_main_says_why_an_instance_is_held_and_which_command_explains_it(self):
        value = self.held(job_end='failed', job_exit_code=7)
        code, text = self.main([value])
        self.assertEqual(code, 1)
        first, *rest = text.splitlines()
        self.assertEqual(first, submission.failure(value) + '.')
        self.assertEqual(rest, [
            'The instance is held: it is stopped, and its data is kept.',
            'Reason: a job of the new release failed, so the data may have changed.',
            'The job "migrate" ended with exit code 7.',
            f'The owner of the host runs this command to see what to do: komizo operation show {self.proposed} --host HOST'])

    def test_a_job_without_an_exit_code_and_an_unknown_reason_are_told_as_they_are(self):
        lines = submission.explanation(self.held(job_end='no_exit_code', held='new_reason').diagnostic, self.proposed)
        self.assertIn('Reason: new_reason.', lines)
        self.assertIn('The job "migrate" started and has no exit code.', lines)
        self.assertNotIn('255', ''.join(lines))

    def test_a_release_with_the_same_failed_job_and_a_blocked_instance_say_what_to_do(self):
        lines = submission.explanation(json.loads(diagnostic(reason='job_must_change', facts={'job': 'migrate'})), self.proposed)
        self.assertEqual(len(lines), 1)
        self.assertIn('The job "migrate" of this release already ended without success', lines[0])
        refused = submission.HostRefusal('Host refused')
        refused.diagnostic = json.loads(diagnostic(reason='instance_needs_reconciliation', facts={'operation_id': 'c'*32}))
        self.assertIn(f'komizo operation show {"c"*32} --host HOST', self.main(refused)[1])
        self.assertEqual(submission.explanation(json.loads(diagnostic()), self.proposed), [])

    def test_main_reports_an_inspection_refusal_end_to_end(self):
        inspect = {'action': 'inspect', 'release_digest': 'current', 'application': 'mailroom',
                   'instance': 'production', 'timeout_seconds': 60}
        host = ('import sys; sys.stdin.buffer.read(); sys.stdout.buffer.write(%r); '
                'sys.stderr.buffer.write(b"komizo-box: private secret-token\\n" + %r + b"\\n"); raise SystemExit(1)'
                % (submission.REFUSAL, diagnostic(reason='capacity', code='capacity', facts={'pool': 'previews', 'required_bytes': 9})))
        arguments = ['submission.py', '--application', 'mailroom', '--action', 'inspect',
                     '--release-digest', 'current', '--ssh-config', str(self.config)]
        cwd = os.getcwd(); os.chdir(self.temp.name); self.addCleanup(os.chdir, cwd)
        output = Path(self.temp.name) / 'github-output'; output.touch()
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(sys, 'argv', arguments), patch.object(submission, 'request', return_value=inspect), \
                patch.object(submission, 'ssh_arguments', return_value=[sys.executable, '-c', host]), \
                patch.dict(os.environ, {'GITHUB_OUTPUT': str(output)}), \
                redirect_stdout(stdout), redirect_stderr(stderr), self.assertRaises(SystemExit) as exited:
            submission.main()
        self.assertEqual(exited.exception.code, 1)
        self.assertEqual(stdout.getvalue(), '')
        self.assertEqual(stderr.getvalue(), 'Host refused: capacity (pool=previews, required_bytes=9).\n')
        self.assertEqual(output.read_text(), '')
        self.assertFalse(Path(self.temp.name, '.artifacts').exists())


class ScriptRefusals(unittest.TestCase):
    """Scripts that call `submit()` print a refusal's typed text through their own refusal line."""

    def test_packet_scripts_print_a_host_refusal(self):
        refused = submission.HostRefusal('Host refused: capacity (pool=previews, required_bytes=9); proposed operation ' + 'b'*32
                                         + ' is not confirmed admitted; inspect before retrying')
        scripts = Path(__file__).resolve().parents[1] / 'scripts'
        for name, prefix in [('packet_backup.py', 'Packet backup refused: '),
                             ('packet_preview_effects.py', 'Preview effects refused: ')]:
            with self.subTest(script=name), patch('argparse.ArgumentParser.parse_args', side_effect=refused), \
                    self.assertRaises(SystemExit) as exited:
                runpy.run_path(str(scripts / name), run_name='__main__')
            self.assertEqual(exited.exception.code, prefix + str(refused))


if __name__ == '__main__': unittest.main()

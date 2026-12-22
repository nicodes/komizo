"""Prove the preview source and authority remain exact across protected stages."""
from copy import deepcopy
from pathlib import Path
import base64
import json
import sys
import unittest
from unittest.mock import patch
import unicodedata

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import packet_preview
import packet_preview_effects


REPO = 'example/fixture'
MAIN = 'a' * 40
HEAD = 'b' * 40
NEWER = 'e' * 40
QUEUED_CALLER = '\n'.join([
    '# Each pull request runs one dispatch at a time.', *packet_preview.QUEUE, '', 'name: Preview', "'on':",
    '  workflow_dispatch:', '    inputs:', '      pr:', '        type: string', 'permissions: {}', 'jobs:',
    '  plan:', '    concurrency: job-level-groups-add-to-the-queue', '    runs-on: ubuntu-24.04', '',
])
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
        self.lookups = []
        self.caller = QUEUED_CALLER
        self.comparison = {'status': 'behind', 'ahead_by': 0, 'behind_by': 1, 'merge_base_commit': {'sha': HEAD}}

    def lookup(self, path):
        self.lookups.append(path)
        if path == f'repos/{REPO}/pulls/7':
            return self.pull
        if path == f'repos/{REPO}/git/ref/heads/main':
            return {'object': {'sha': self.main}}
        attempt = self.environment['GITHUB_RUN_ATTEMPT']
        if path == f'repos/{REPO}/actions/runs/31/attempts/{attempt}':
            return {'id': 31, 'run_attempt': int(attempt), 'event': self.environment['GITHUB_EVENT_NAME'],
                    'path': '.github/workflows/preview.yml', 'repository': REPOSITORY,
                    'head_repository': REPOSITORY, 'head_sha': MAIN,
                    'actor': {'login': self.environment['GITHUB_ACTOR']}}
        if path == f'repos/{REPO}/contents/.github/workflows/preview.yml?ref={MAIN}':
            if isinstance(self.caller, Exception):
                raise self.caller
            return {'type': 'file', 'path': '.github/workflows/preview.yml', 'encoding': 'base64',
                    'content': base64.encodebytes(self.caller if isinstance(self.caller, bytes)
                                                  else self.caller.encode()).decode()}
        if path == f'repos/{REPO}/compare/{self.pull["head"]["sha"]}...{HEAD}?per_page=1':
            if isinstance(self.comparison, Exception):
                raise self.comparison
            return self.comparison
        if path == f'repos/{REPO}/actions/runs/31/attempts/{attempt}/jobs?per_page=100':
            return {'total_count': 1, 'jobs': [{'id': 55, 'run_id': 31, 'run_attempt': int(attempt), 'head_sha': MAIN}]}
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

    def comment_request(self):
        self.environment.update(GITHUB_EVENT_NAME='issue_comment', GITHUB_ACTOR='maintainer')
        self.event = {'action': 'created', 'issue': {'number': 7, 'pull_request': {'url': 'fixture'}},
                      'comment': {'body': '/preview', 'author_association': 'MEMBER'}}

    def recheck(self, plan):
        return packet_preview.recheck(plan, self.environment, self.event, self.lookup)

    def refusal(self, call, *args):
        with self.assertRaises(ValueError) as caught:
            call(*args)
        return str(caught.exception)

    def assertPrintable(self, message):
        # No control character (C0, DEL, C1 including ESC and NEL) nor a line or paragraph separator.
        self.assertEqual([char for char in message
                          if unicodedata.category(char) in {'Cc', 'Zl', 'Zp'}], [], message)
        self.assertNotIn('::', message)
        self.assertNotIn('error', message)
        self.assertLess(len(message), 400)

    def test_recheck_names_a_head_that_moved_during_the_build(self):
        self.comment_request()
        plan = self.select()
        self.pull['head']['sha'] = 'c' * 40
        self.assertEqual(self.refusal(self.recheck, plan),
                         'Preview plan differs from its current authenticated request: head moved from '
                         + HEAD + ' to ' + 'c' * 40 + '; request the preview again')
        self.pull['head']['sha'] = HEAD
        self.assertEqual(self.recheck(plan), plan)
        self.pull['draft'] = True
        self.assertEqual(self.refusal(self.recheck, plan),
                         'Preview plan differs from its current authenticated request: '
                         'the current request is no longer admitted; request the preview again')

    def test_recheck_names_each_differing_field(self):
        prefix = 'Preview plan differs from its current authenticated request: '
        cases = {
            'head': ('c' * 40, f"head moved from {'c' * 40} to {HEAD}"),
            'base': ('c' * 40, f"base moved from {'c' * 40} to {MAIN}"),
            'controller': ('c' * 40, f"controller moved from {'c' * 40} to {MAIN}"),
            'action': ('down', 'action changed from down to up'),
            'pr': (8, 'pr changed from 8 to 7'),
            'trigger': ('issue_comment', 'trigger changed from issue_comment to pull_request'),
            'repository': ('example/other', 'repository differs'),
            'repository_id': ('43', 'repository_id differs'),
            'version': (2, 'version differs'),
        }
        for key, (value, fact) in cases.items():
            with self.subTest(key=key):
                plan = dict(self.select(), **{key: value})
                self.assertEqual(self.refusal(self.recheck, plan), prefix + fact + '; request the preview again')
        for key, value, fact in [('run_id', '30', 'run_id changed from 30 to 31'),
                                 ('run_attempt', '1', 'run_attempt changed from 1 to 2')]:
            with self.subTest(key=key):
                plan = dict(self.select(), **{key: value})
                advice = ('the plan came from another workflow run; request the preview again'
                          if key == 'run_id' else 'the plan came from an earlier attempt of this run; '
                          're-run all jobs or request the preview again')
                self.assertEqual(self.refusal(self.recheck, plan), prefix + fact + '; ' + advice)
        self.assertEqual(self.refusal(self.recheck, dict(self.select(), run_id='30', run_attempt='1')),
                         prefix + 'run_id changed from 30 to 31; run_attempt changed from 1 to 2; '
                         'the plan came from another workflow run; request the preview again')
        # An unexpected field means the plan is not merely from another attempt.
        self.assertEqual(self.refusal(self.recheck, dict(self.select(), run_attempt='1', extra='value')),
                         prefix + 'run_attempt changed from 1 to 2; 1 unexpected field(s) differ; '
                         'request the preview again')
        # A difference in type alone shows the mistyped side as invalid, never the same value twice.
        self.assertEqual(self.refusal(self.recheck, dict(self.select(), run_attempt=2, pr='7')),
                         prefix + 'pr changed from <invalid> to 7; run_attempt changed from <invalid> to 2; '
                         'request the preview again')
        plan = self.select()
        del plan['head']
        plan['extra'] = 'value'
        self.assertEqual(self.refusal(self.recheck, plan), prefix + f'head moved from <missing> to {HEAD}; '
                         '1 unexpected field(s) differ; request the preview again')
        # The application selects the request itself, so it never differs; its own refusal propagates.
        self.assertEqual(self.refusal(self.recheck, dict(self.select(), application='Other')),
                         'Preview application requires a protected name')

    def test_recheck_lets_selection_refusals_propagate_unchanged(self):
        plan = self.select()
        self.pull['head']['sha'] = 'c' * 40
        self.assertEqual(self.refusal(self.recheck, plan),
                         f"Preview dispatch names a stale pull request head: expected-head {HEAD} is not the "
                         f"current head {'c' * 40}; dispatch again with the current head")

    def test_refusals_name_which_activation_condition_failed(self):
        prefix = 'Preview activation requires the exact ready head on current main: '
        # The request resolver refuses a draft first; this check still guards a missing ready state.
        self.pull['draft'] = True
        self.assertEqual(self.refusal(self.select), 'Preview selection refused: draft pull requests are not previewed')
        self.assertEqual(packet_preview.activation_mismatch(self.pull, MAIN, MAIN), 'the pull request is a draft; '
                         'mark it ready for review and request the preview again')
        self.pull['draft'] = None
        self.assertEqual(self.refusal(self.select), prefix + 'the pull request reports no ready state; '
                         'request the preview again')
        self.pull['draft'] = False
        self.pull['base']['sha'] = 'c' * 40
        self.assertEqual(self.refusal(self.select), prefix + f"its base {'c' * 40} is not the controller "
                         f'commit {MAIN}; make sure it is up to date with main and request the preview again '
                         '(a new request runs from the current main)')
        self.pull['draft'] = True
        self.assertEqual(packet_preview.activation_mismatch(self.pull, 'c' * 40, MAIN),
                         'the pull request is a draft; '
                         f"its base {'c' * 40} is not the controller commit {MAIN}; mark it ready for review, "
                         'make sure it is up to date with main and request the preview again '
                         '(a new request runs from the current main)')
        self.pull['draft'] = False
        self.pull['base']['sha'] = MAIN
        self.main = 'd' * 40
        self.assertEqual(self.refusal(self.select), 'Preview controller source is no longer main: main is now '
                         + 'd' * 40 + f', not the controller commit {MAIN}; request the preview again')
        self.main = MAIN
        self.pull['labels'] = []
        self.assertEqual(self.refusal(self.select), 'Automatic preview activation requires the exact '
                         'opted-in head: the pull request lacks the preview label')
        self.event['inputs']['expected-head'] = ''
        self.assertEqual(self.refusal(self.select), 'Automatic preview activation requires the exact '
                         f'opted-in head: expected-head <missing> is not the current head {HEAD}')
        self.event['inputs'].update({'expected-head': HEAD, 'action': 'down'})
        self.assertEqual(self.refusal(self.select), 'Automatic preview removal requires a closed pull '
                         'request: the pull request is open')
        self.environment['GITHUB_WORKFLOW_REF'] = f'{REPO}/.github/workflows/other.yml@refs/heads/main'
        self.assertEqual(self.refusal(self.select), 'Preview admission requires the trusted main controller: '
                         'GITHUB_WORKFLOW_REF is not .github/workflows/preview.yml on refs/heads/main')
        # The workflow ref itself is never printed, only the condition it failed.
        self.environment['GITHUB_WORKFLOW_REF'] = f'{REPO}/.github/workflows/marker-\x1b[31m::warning::.yml@x'
        message = self.refusal(self.select)
        self.assertNotIn('marker', message)
        self.assertPrintable(message)
        self.environment['GITHUB_WORKFLOW_REF'] = f'{REPO}/.github/workflows/other.yml@refs/heads/main'
        self.environment['GITHUB_EVENT_NAME'] = 'push'
        self.environment['GITHUB_WORKFLOW_SHA'] = 'c' * 40
        self.assertEqual(self.refusal(self.select), 'Preview admission requires the trusted main controller: '
                         'GITHUB_WORKFLOW_REF is not .github/workflows/preview.yml on refs/heads/main; '
                         f"GITHUB_WORKFLOW_SHA {'c' * 40} is not GITHUB_SHA {MAIN}; "
                         'event push is not issue_comment or workflow_dispatch')

    def test_publication_refusals_name_their_cause(self):
        plan = self.select()
        self.assertEqual(self.refusal(self.activation, dict(plan, action='down')),
                         'Preview publication requires its selected application activation: the plan action is down')
        self.assertEqual(self.refusal(self.activation, dict(plan, application='other')),
                         'Preview publication requires its selected application activation: '
                         'the plan selects another application')
        descriptor = {'artifacts': {'app': {'reference': 'ghcr.io/example/fixture-web@sha256:' + '8' * 64}}}
        self.assertEqual(self.refusal(packet_preview.require_registry, descriptor, 'ghcr.io/example/other'),
                         'Preview packet artifact paths differ from the trusted controller: 1 packet path(s) '
                         'are not approved and 1 approved path(s) are unused')

    def activation(self, plan):
        with patch.object(packet_preview, 'recheck'), \
                patch.object(packet_preview.workflow_run, 'read_event', return_value=self.event):
            packet_preview.require_activation(plan, 'fixture', self.environment)

    def test_hostile_values_never_reach_a_refusal(self):
        hostile = ['b' * 40 + '\n::error::forged', '::error::' + 'f' * 40, 'B' * 40, 'f' * 4000,
                   'up\r\n::error::x', '\x1b[31mopen', 'open\x85', 'b' * 39 + '\u2028',
                   ['b' * 40], {'sha': 'b' * 40}, 10 ** 30, True]
        for value in hostile:
            with self.subTest(value=repr(value)[:40]):
                self.setUp()
                plan = self.select()
                for key in ('head', 'base', 'controller', 'action', 'pr', 'trigger', 'run_id',
                            'run_attempt', 'repository', 'repository_id', 'version', 'extra'):
                    if plan.get(key) == value:
                        continue  # True equals the version 1, so that plan is unchanged.
                    message = self.refusal(self.recheck, dict(plan, **{key: value}))
                    self.assertPrintable(message)
                    self.assertTrue(message.startswith('Preview plan differs from its current '
                                                       'authenticated request: '))
                    if key in ('head', 'base', 'controller', 'action', 'pr', 'trigger', 'run_id', 'run_attempt'):
                        self.assertIn('<invalid>', message)
                self.main = value
                self.assertPrintable(self.refusal(self.select))
                self.main = MAIN
                self.pull['state'] = value
                self.assertPrintable(self.refusal(packet_preview.select, 'fixture', self.environment,
                                                  dict(self.event, inputs=dict(self.event['inputs'], action='down')),
                                                  self.lookup))
                self.pull['state'] = 'open'
                self.event['inputs']['expected-head'] = value
                self.assertPrintable(self.refusal(self.select))
                self.event['inputs']['expected-head'] = HEAD
        for value in [0, 1, False, None, [], {}, ['b' * 40], {'sha': HEAD}, 7.5]:
            with self.subTest(expected_head=repr(value)):
                self.setUp()
                self.event['inputs']['expected-head'] = value
                self.assertPrintable(self.refusal(self.select))

    def test_passed_through_request_refusals_print_only_known_values(self):
        hostile = ['open\n::error::forged', '::error::x', '\x1b[2Jopen', 'OWNER\r', 'x' * 4000, ['open'], 7]
        for value in hostile:
            with self.subTest(value=repr(value)[:40]):
                self.setUp()
                self.pull['state'] = value
                message = self.refusal(self.select)
                self.assertEqual(message, 'Preview selection refused: pull request is <invalid>, not open')
                self.setUp()
                self.pull['author_association'] = value
                resolver = packet_preview.request_resolver()
                # An unhashable value fails a set membership test before any message, as it did before.
                hashed = (TypeError,) if isinstance(value, list) else ()
                if hashed:
                    self.assertRaises(TypeError, self.select)
                else:
                    self.assertEqual(self.refusal(self.select),
                                     'Preview selection refused: pull request author is <invalid>')
                for event, kind, expected, raised in [
                        ({'action': 'created', 'issue': {'pull_request': {'url': 'f'}},
                          'comment': {'body': '/preview', 'author_association': value}},
                         'issue_comment', 'comment by <invalid> ignored', hashed),
                        ({'action': value}, 'issue_comment', 'comment <invalid> event ignored', ()),
                        ({'action': value}, 'pull_request', '<invalid> event ignored; comment /preview to deploy',
                         hashed),
                        ({}, value, '<invalid> is not a preview event', ())]:
                    if raised:
                        self.assertRaises(TypeError, resolver.resolve, event, kind, REPO, 'preview', self.lookup)
                        continue
                    with self.assertRaises(resolver.Refused) as caught:
                        resolver.resolve(event, kind, REPO, 'preview', self.lookup)
                    self.assertEqual(str(caught.exception), expected)
        # Values in the vocabulary print exactly as before.
        self.setUp()
        self.pull['state'] = 'closed'
        self.assertEqual(self.refusal(self.select), 'Preview selection refused: pull request is closed, not open')
        self.pull['state'] = None
        self.assertEqual(self.refusal(self.select), 'Preview selection refused: pull request is unknown, not open')
        self.setUp()
        self.pull['author_association'] = 'CONTRIBUTOR'
        self.assertEqual(self.refusal(self.select), 'Preview selection refused: pull request author is CONTRIBUTOR')

    # A queued caller: every dispatched run of one pull request waits its turn, so a later push may
    # leave the pinned head behind without an older packet ever replacing a newer preview.

    def queued_select(self, attempt='1'):
        # A queued run follows a moved head only on its first attempt.
        self.environment['GITHUB_RUN_ATTEMPT'] = attempt
        return packet_preview.select('fixture', self.environment, self.event, self.lookup, queued=True)

    def test_queued_plan_records_the_proved_queue(self):
        plan = self.queued_select()
        self.assertIs(plan.pop('queued'), True)
        self.assertEqual(plan, self.select())
        self.assertNotIn('queued', self.select())

    def test_queued_activation_follows_a_head_that_still_contains_it(self):
        plan = self.queued_select()
        self.assertEqual(self.recheck(plan), plan)
        self.assertFalse(any('/compare/' in path for path in self.lookups))
        self.pull['head']['sha'] = NEWER
        self.assertEqual(self.recheck(plan), plan)
        self.assertIn(f'repos/{REPO}/compare/{NEWER}...{HEAD}?per_page=1', self.lookups)

    def test_queued_activation_refuses_a_commit_no_longer_in_the_pull_request(self):
        plan = self.queued_select()
        self.pull['head']['sha'] = NEWER
        prefix = (f'Preview plan differs from its current authenticated request: the previewed commit {HEAD} '
                  'is no longer part of the pull request; ')
        cases = [
            # One answer per status, each consistent with that status for current...pinned.
            ({'status': 'ahead', 'ahead_by': 2, 'behind_by': 0, 'merge_base_commit': {'sha': NEWER}},
             f'GitHub compares it as ahead to the current head {NEWER}'),
            ({'status': 'diverged', 'ahead_by': 1, 'behind_by': 2, 'merge_base_commit': {'sha': MAIN}},
             f'GitHub compares it as diverged to the current head {NEWER}'),
            # Only the status tells this one apart from an accepted answer.
            ({'status': 'identical', 'ahead_by': 0, 'behind_by': 0, 'merge_base_commit': {'sha': HEAD}},
             f'GitHub compares it as identical to the current head {NEWER}'),
            # A behind answer must also have nothing ahead and the pinned commit as merge base.
            ({'status': 'behind', 'ahead_by': 1, 'behind_by': 1, 'merge_base_commit': {'sha': HEAD}},
             f'GitHub compares it as behind to the current head {NEWER}'),
            ({'status': 'behind', 'ahead_by': 0, 'behind_by': 1, 'merge_base_commit': {'sha': MAIN}},
             f'GitHub compares it as behind to the current head {NEWER}'),
            ({'status': '::error::forged'}, f'GitHub compares it as <invalid> to the current head {NEWER}'),
            ([], f'GitHub compares it as <invalid> to the current head {NEWER}'),
            (ValueError('GitHub lookup failed'), f'GitHub could not compare it with the current head {NEWER}'),
        ]
        for comparison, fact in cases:
            with self.subTest(fact=fact, comparison=str(comparison)):
                self.comparison = comparison
                message = self.refusal(self.recheck, plan)
                self.assertEqual(message, prefix + fact + '; request the preview again')
                self.assertPrintable(message)

    def test_a_rerun_keeps_strict_rechecks(self):
        # A re-run may not rejoin the queue, so it never follows a moved head.
        plan = self.queued_select(attempt='2')
        self.assertEqual(self.recheck(plan), plan)
        self.pull['head']['sha'] = NEWER
        self.assertEqual(self.refusal(self.recheck, plan),
                         f'Preview dispatch names a stale pull request head: expected-head {HEAD} is not the '
                         f'current head {NEWER}; dispatch again with the current head')
        self.assertFalse(any('/compare/' in path for path in self.lookups))
        # A removal installs nothing, so a re-run of one still ignores the head.
        self.setUp()
        self.event['inputs']['action'] = 'down'
        self.pull['labels'] = []
        plan = self.queued_select(attempt='2')
        self.pull['head']['sha'] = NEWER
        self.assertEqual(self.recheck(plan), plan)

    def test_unqueued_recheck_is_exactly_as_strict_as_before(self):
        self.comment_request()
        plan = self.select()
        self.pull['head']['sha'] = NEWER
        self.assertEqual(self.refusal(self.recheck, plan),
                         f'Preview plan differs from its current authenticated request: head moved from {HEAD} '
                         f'to {NEWER}; request the preview again')
        self.assertFalse(any('/compare/' in path or '/contents/' in path for path in self.lookups))
        # A plan cannot claim the queue: the recheck proves it again from the controller commit.
        self.setUp()
        self.environment['GITHUB_RUN_ATTEMPT'] = '1'
        plan = dict(self.select(), queued=True)
        self.caller = QUEUED_CALLER.replace('cancel-in-progress: false', 'cancel-in-progress: true')
        self.pull['head']['sha'] = NEWER
        self.assertEqual(self.refusal(self.recheck, plan), 'Preview queue requires the exact caller definition: '
                         'the caller definition does not open with the exact per-pull-request queue (line 2); '
                         'put the concurrency block first, after only comments and blank lines, exactly as '
                         'documented')
        self.setUp()
        plan = dict(self.select(), queued=False)
        self.assertEqual(self.refusal(self.recheck, plan), 'Preview plan differs from its current authenticated '
                         'request: queued changed from false to <missing>; request the preview again')
        # Outside the queue an unwanted automatic activation still refuses; it is never turned into a removal.
        self.setUp()
        self.pull['labels'] = []
        self.assertTrue(self.refusal(self.select).startswith(
            'Automatic preview activation requires the exact opted-in head: '))

    def test_queued_activation_keeps_every_other_refusal(self):
        cases = [
            ('draft', lambda: self.pull.__setitem__('draft', True), 'Preview selection refused'),
            ('base moved', lambda: self.pull['base'].__setitem__('sha', 'c' * 40),
             'Preview activation requires the exact ready head on current main'),
            ('main moved', lambda: setattr(self, 'main', 'd' * 40), 'Preview controller source is no longer main'),
            # An activation whose preview is no longer wanted now becomes its removal, so its plan differs.
            ('closed', lambda: self.pull.__setitem__('state', 'closed'),
             'Preview plan differs from its current authenticated request'),
            ('label removed', lambda: self.pull.__setitem__('labels', []),
             'Preview plan differs from its current authenticated request'),
        ]
        for name, change, sentence in cases:
            with self.subTest(name=name):
                self.setUp()
                plan = self.queued_select()
                self.pull['head']['sha'] = NEWER
                change()
                message = self.refusal(self.recheck, plan)
                self.assertTrue(message.startswith(sentence + ': '), message)
                if sentence.startswith('Preview plan differs'):
                    self.assertIn('action changed from up to down', message)

    def test_queued_first_selection_stays_strict(self):
        self.event['inputs']['expected-head'] = NEWER
        self.assertEqual(self.refusal(self.queued_select),
                         f'Preview dispatch names a stale pull request head: expected-head {NEWER} is not the '
                         f'current head {HEAD}; dispatch again with the current head')
        self.event['inputs']['expected-head'] = ''
        self.assertEqual(self.refusal(self.queued_select), 'Automatic preview activation requires the exact '
                         f'opted-in head: expected-head <missing> is not the current head {HEAD}')

    def test_an_unwanted_automatic_activation_becomes_the_removal_it_displaced(self):
        # A build is running; a push's signal read the label and dispatched an activation of NEWER; the
        # owner's /preview down removed the label and queued a removal; the activation replaced that
        # pending removal. When it starts, it must remove the preview, whatever the head did.
        self.event['inputs']['expected-head'] = NEWER
        self.pull['labels'] = []
        self.pull['head']['sha'] = 'c' * 40
        plan = self.queued_select()
        self.event['inputs']['action'] = 'down'
        self.assertEqual(plan, self.queued_select())
        self.event['inputs']['action'] = 'up'
        self.assertEqual((plan['action'], plan['head'], plan['trigger']), ('down', 'c' * 40, 'pull_request'))
        # Every recheck derives the same removal.
        self.pull['head']['sha'] = NEWER
        self.assertEqual(self.recheck(plan), plan)
        # The owner asks again while the converted run waits: it refuses, and never activates.
        self.pull['labels'] = [{'name': 'preview'}]
        for head in (NEWER, 'c' * 40):
            with self.subTest(head=head):
                self.pull['head']['sha'] = head
                self.lookups.clear()
                self.assertPrintable(self.refusal(self.recheck, plan))
                self.assertNotIn(f'repos/{REPO}/contents/.github/workflows/preview.yml?ref={MAIN}', self.lookups)
        # The same once the pull request is closed, label or not.
        for labels in ([], [{'name': 'preview'}]):
            with self.subTest(labels=labels):
                self.setUp()
                self.pull.update(state='closed', labels=labels)
                plan = self.queued_select()
                self.assertEqual(plan['action'], 'down')
                self.assertEqual(self.recheck(plan), plan)
        # An ordinary queued activation with the label is unaffected.
        self.setUp()
        plan = self.queued_select()
        self.assertEqual(plan['action'], 'up')
        self.assertEqual(plan, dict(self.select(), queued=True, run_attempt='1'))
        # A person's manual activation is never converted: it needs no label and still activates.
        self.setUp()
        self.environment['GITHUB_ACTOR'] = 'maintainer'
        self.pull['labels'] = []
        self.assertEqual(self.queued_select()['action'], 'up')
        self.pull['state'] = 'closed'
        self.assertEqual(self.refusal(self.queued_select),
                         'Preview selection refused: pull request is closed, not open')

    def test_queued_removal_is_never_lost_to_a_push(self):
        self.event['inputs']['action'] = 'down'
        self.assertEqual(self.refusal(self.queued_select), 'Automatic preview removal requires a closed pull '
                         'request: the pull request is open and still carries the preview label')
        self.pull['labels'] = []
        plan = self.queued_select()
        self.assertEqual((plan['action'], plan['head'], plan['queued']), ('down', HEAD, True))
        self.pull['head']['sha'] = NEWER
        self.comparison = {'status': 'diverged'}
        self.assertEqual(self.recheck(plan), plan)
        self.assertFalse(any('/compare/' in path for path in self.lookups))
        # A push before the removal's turn changes nothing either.
        self.event['inputs']['expected-head'] = HEAD
        self.assertEqual(self.queued_select()['head'], NEWER)
        # An owner who asks again before the removal runs wins: the label is back.
        self.pull['labels'] = [{'name': 'preview'}]
        self.assertTrue(self.refusal(self.recheck, plan).startswith(
            'Automatic preview removal requires a closed pull request: '))
        # Without the queue, removal keeps every earlier rule.
        self.setUp()
        self.event['inputs']['action'] = 'down'
        self.pull['labels'] = []
        self.assertEqual(self.refusal(self.select), 'Automatic preview removal requires a closed pull '
                         'request: the pull request is open')
        self.pull['state'] = 'closed'
        plan = self.select()
        self.pull['head']['sha'] = NEWER
        self.assertTrue(self.refusal(self.recheck, plan).startswith('Preview dispatch names a stale pull request head'))

    def test_queue_is_proved_from_the_exact_caller_definition(self):
        prefix = 'Preview queue requires the exact caller definition: '
        block = '\n'.join(packet_preview.QUEUE)
        body = QUEUED_CALLER.replace(block + '\n', '')
        opening = 'the caller definition does not open with the exact per-pull-request queue'
        plain = 'a top-level line of the caller definition is not a simple key with a plain value'
        rest = block.split('\n', 1)[1]
        cases = [
            # Each of these hid the queue lines inside a run-name string for PyYAML and actionlint.
            ('name: Preview\nrun-name: !!str "Preview\n' + block + '\n  #"\n' + body, opening),
            ('run-name: !!str "Preview\n' + block + '\n  #"\n' + body, opening),
            (block + '\nrun-name: !!str "Preview\nconcurrency:\n' + rest + '\n  #"\n' + body, plain),
            (block + '\nrun-name: &n "Preview\n' + body, plain),
            (block + '\nrun-name: "P\\"\n' + body, plain),
            (block + "\nrun-name: 'P\n" + body, plain),
            (block + '\nrun-name: *n\n' + body, plain),
            (block + '\nrun-name: |\n  text\n' + body, plain),
            (block + '\nrun-name: >-\n  text\n' + body, plain),
            (block + '\nrun-name: %x\n' + body, plain),
            (block + '\nrun-name: @x\n' + body, plain),
            (block + '\nrun-name: `x\n' + body, plain),
            (block + '\nrun-name: ${{ github.ref }}\n' + body, plain),
            (block + '\nenv: {A: b,\n' + body, plain),
            (block + '\nenv: [a,\n' + body, plain),
            (block + '\n? concurrency\n' + body, plain),
            (block + '\n"concurr\\x65ncy": x\n' + body, plain),
            (block + '\nconcurrency :\n' + body, plain),
            (block + '\n<<: *defaults\n' + body, plain),
            (block + '\n--- \n' + body, plain),
            (block + "\n'concurrency':\n  group: other\n" + body,
             'the caller definition declares a second top-level concurrency key'),
            (body, opening),
            (body + block + '\n', opening),
            ('  # indented\n' + QUEUED_CALLER, opening),
            (QUEUED_CALLER.replace("inputs.pr)", "inputs.ref)"), opening),
            (QUEUED_CALLER.replace(block, block + '\n  group: other'),
             'the caller concurrency declares more than the exact per-pull-request queue'),
            (QUEUED_CALLER.replace(block, block + '\n\n    # fine\n  cancel-in-progress: true'),
             'the caller concurrency declares more than the exact per-pull-request queue'),
            (QUEUED_CALLER.replace('\n', '\r\n'), 'the caller definition contains carriage returns'),
            ('\ufeff' + QUEUED_CALLER, 'the caller definition contains a byte-order mark'),
            (QUEUED_CALLER.replace('    runs-on', '\truns-on'), 'the caller definition contains tabs'),
            (ValueError('missing'), 'the controller commit did not return it'),
        ]
        for caller, fact in cases:
            with self.subTest(fact=fact, caller=str(caller)[:80]):
                self.setUp()
                self.caller = caller
                message = self.refusal(self.queued_select)
                if isinstance(caller, Exception):
                    self.assertEqual(message, prefix + fact)
                else:
                    self.assertTrue(message.startswith(prefix + fact + ' (line '), message)
                self.assertPrintable(message)
        # Comments and blank lines may come first, and simple keys with plain values may follow.
        self.setUp()
        self.caller = '\n# header\n\n' + block + '\n# note\nname: Preview Queue # comment\nrun-name: Preview 7\n' + body
        self.assertIs(self.queued_select()['queued'], True)
        self.setUp()
        self.comment_request()
        self.assertEqual(self.refusal(self.queued_select),
                         'Preview queue admits only a manual dispatch of the queued caller')

    def test_invisible_line_breaks_and_control_characters_are_refused(self):
        prefix = 'Preview queue requires the exact caller definition: '
        block = '\n'.join(packet_preview.QUEUE)
        body = QUEUED_CALLER.replace(block + '\n', '')
        for char in ('\u0085', '\u2028', '\u2029'):
            name = f'U+{ord(char):04X}'
            cases = [
                # A comment before the queue carries a real key that opens a string around it.
                '# x' + char + 'run-name: "P\n' + block + '\n  #"\n' + body,
                # A key after the queue hides a second concurrency key on the same line.
                block + '\nname: P' + char + '"concurrency": x\n' + body,
                # The same at the end of the file.
                block + '\n' + body + 'env:' + char + 'concurrency: x\n',
            ]
            for caller in cases:
                line = next(index for index, text in enumerate(caller.split('\n'), start=1) if char in text)
                self.assertGreater(line, 0)
                with self.subTest(char=name, line=line):
                    self.setUp()
                    self.caller = caller
                    self.assertEqual(self.refusal(self.queued_select), prefix + 'the caller definition contains the '
                                     f'line or control character {name} (line {line}); remove it')
        for char, name in (('\f', 'U+000C'), ('\x00', 'U+0000'), ('\x7f', 'U+007F'), ('\x9b', 'U+009B')):
            with self.subTest(char=name):
                self.setUp()
                self.caller = QUEUED_CALLER.replace('name: Preview', 'name: Pre' + char + 'view')
                line = QUEUED_CALLER.split('\n').index('name: Preview') + 1
                self.assertEqual(self.refusal(self.queued_select), prefix + 'the caller definition contains the '
                                 f'line or control character {name} (line {line}); remove it')
        self.setUp()
        self.caller = QUEUED_CALLER.encode().replace(b'name: Preview', b'name: Pre\xffview')
        self.assertEqual(self.refusal(self.queued_select), prefix + 'the caller definition is not valid UTF-8 '
                         f"(line {QUEUED_CALLER.split(chr(10)).index('name: Preview') + 1}); save it as UTF-8")
        tab = QUEUED_CALLER.split('\n').index('    runs-on: ubuntu-24.04') + 1
        callers = (QUEUED_CALLER.replace('\n', '\r\n'), QUEUED_CALLER.replace('    runs-on', '\truns-on'),
                   '\ufeff' + QUEUED_CALLER)
        expected = ['the caller definition contains carriage returns (line 1); use newline line endings',
                    f'the caller definition contains tabs (line {tab}); indent with spaces',
                    'the caller definition contains a byte-order mark (line 1); save it without one']
        for caller, fact in zip(callers, expected):
            with self.subTest(fact=fact):
                self.setUp()
                self.caller = caller
                self.assertEqual(self.refusal(self.queued_select), prefix + fact)
        # Ordinary non-ASCII letters and symbols in a nested step name are fine.
        self.setUp()
        self.caller = QUEUED_CALLER + '    steps:\n      - name: Vérifier l’aperçu ✓ 预览\n        run: true\n'
        self.assertIs(self.queued_select()['queued'], True)

    def test_refused_top_level_lines_name_their_line_and_the_fix(self):
        prefix = 'Preview queue requires the exact caller definition: '
        block = '\n'.join(packet_preview.QUEUE)
        body = QUEUED_CALLER.replace(block + '\n', '')
        plain = 'a top-level line of the caller definition is not a simple key with a plain value (line 4); '
        cases = [
            ('name: "Preview"', plain + 'write the value without quotes'),
            ("name: 'Preview'", plain + 'write the value without quotes'),
            ('on: [workflow_dispatch]', plain + 'write the list or map in block form on the following indented lines'),
            ('env: {A: b}', plain + 'write the list or map in block form on the following indented lines'),
            ('run-name: ${{ github.ref }}', plain + 'put text before the expression'),
            ('name: Preview#1', plain + 'remove the # from the value'),
            ('run-name: !!str x', plain + 'start the value with a letter or digit, or move it to an indented block'),
            ('concurrency :', plain + 'write a simple key of letters, digits, _ and - followed directly by a colon'),
            ("'concurrency':", 'the caller definition declares a second top-level concurrency key (line 4); '
             'remove it'),
        ]
        for line, fact in cases:
            with self.subTest(line=line):
                self.setUp()
                self.caller = block + '\n' + line + '\n' + body
                self.assertEqual(self.refusal(self.queued_select), prefix + fact)
        self.setUp()
        self.caller = '# header\nname: Preview\n' + QUEUED_CALLER
        self.assertEqual(self.refusal(self.queued_select), prefix + 'the caller definition does not open with the '
                         'exact per-pull-request queue (line 2); put the concurrency block first, after only '
                         'comments and blank lines, exactly as documented')
        self.setUp()
        self.caller = QUEUED_CALLER.replace(block, block + '\n  group: other')
        self.assertEqual(self.refusal(self.queued_select), prefix + 'the caller concurrency declares more than the '
                         'exact per-pull-request queue (line 5); remove what follows the documented block')

    def test_the_plan_step_says_when_an_activation_removes_the_preview(self):
        def plan_step():
            output = Path(directory) / 'output'
            output.write_text('')
            environment = dict(self.environment, GITHUB_OUTPUT=str(output))
            with patch.object(packet_preview.os, 'environ', environment), \
                    patch.object(sys, 'argv', ['packet_preview.py', 'fixture', '--queued']), \
                    patch.object(packet_preview.workflow_run, 'read_event', return_value=self.event), \
                    patch.object(packet_preview.authorize.submission, 'lookup',
                                 lambda path: json.dumps(self.lookup(path)).encode()), \
                    patch('builtins.print') as printed:
                packet_preview.main()
            return [call.args[0] for call in printed.call_args_list], output.read_text()

        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            self.environment['GITHUB_RUN_ATTEMPT'] = '1'
            self.assertEqual(plan_step()[0], [])
            self.pull['labels'] = []
            lines, output = plan_step()
            self.assertEqual(lines, ['Automatic preview activation of pull request 7 removes the preview instead: '
                                     'the pull request no longer carries the preview label'])
            self.assertIn('action=down\n', output)
            self.pull['state'] = 'closed'
            self.assertEqual(plan_step()[0], ['Automatic preview activation of pull request 7 removes the preview '
                                              'instead: the pull request is closed'])
            # A person's dispatch and a requested removal print nothing.
            self.pull.update(state='open', labels=[])
            self.environment['GITHUB_ACTOR'] = 'maintainer'
            self.assertEqual(plan_step()[0], [])
            self.environment['GITHUB_ACTOR'] = 'github-actions[bot]'
            self.event['inputs']['action'] = 'down'
            self.assertEqual(plan_step()[0], [])
            # A converted run that is then refused prints nothing either.
            self.event['inputs']['action'] = 'up'
            self.main = 'd' * 40
            with self.assertRaises(ValueError):
                plan_step()

    def test_queued_lookup_sequence(self):
        run = f'repos/{REPO}/actions/runs/31/attempts/1'
        pull = f'repos/{REPO}/pulls/7'
        contents = f'repos/{REPO}/contents/.github/workflows/preview.yml?ref={MAIN}'
        # An automatic activation reads the pull request once to see whether it is still wanted.
        admitted = [pull, pull, run, run + '/jobs?per_page=100', f'repos/{REPO}/git/ref/heads/main', contents]
        plan = self.queued_select()
        self.assertEqual(self.lookups, admitted)
        self.lookups.clear()
        self.pull['head']['sha'] = NEWER
        self.recheck(plan)
        self.assertEqual(self.lookups, admitted[:2] + [f'repos/{REPO}/compare/{NEWER}...{HEAD}?per_page=1']
                         + admitted[2:])
        # A person's dispatch reads it once, as before.
        self.setUp()
        self.environment['GITHUB_ACTOR'] = 'maintainer'
        self.queued_select()
        self.assertEqual(self.lookups, admitted[1:])

    def test_publication_and_effects_recheck_a_queued_plan(self):
        plan = self.queued_select()
        self.pull['head']['sha'] = NEWER
        with patch.object(packet_preview.workflow_run, 'read_event', return_value=self.event), \
                patch.object(packet_preview.authorize.submission, 'lookup',
                             lambda path: json.dumps(self.lookup(path)).encode()):
            packet_preview.require_activation(plan, 'fixture', self.environment)
            self.comparison = {'status': 'diverged'}
            self.assertTrue(self.refusal(packet_preview.require_activation, plan, 'fixture', self.environment)
                            .startswith('Preview plan differs from its current authenticated request: '
                                        f'the previewed commit {HEAD} is no longer part of the pull request'))
            # The effects job rechecks through the same function before it opens the connection.
            self.comparison = {'status': 'behind', 'ahead_by': 0, 'merge_base_commit': {'sha': HEAD}}
            environment = dict(self.environment, PREVIEW_PLAN=json.dumps(plan))
            arguments = ['effects', MAIN, 'unused', '--domain', 'example.test', '--api-mode', 'none', '--ttl', '60',
                         '--authorize-only']
            with patch.object(packet_preview_effects.os, 'environ', environment), \
                    patch.object(sys, 'argv', arguments), \
                    patch.object(packet_preview_effects, 'require_provider') as provider:
                packet_preview_effects.main()
                provider.assert_called_once()
                self.comparison = {'status': 'diverged'}
                self.assertTrue(self.refusal(packet_preview_effects.main).startswith(
                    f'Preview plan differs from its current authenticated request: the previewed commit {HEAD}'))

    def test_lookup_sequence_is_pinned(self):
        run = f'repos/{REPO}/actions/runs/31/attempts/2'
        admitted = [f'repos/{REPO}/pulls/7', run, run + '/jobs?per_page=100', f'repos/{REPO}/git/ref/heads/main']
        self.select()
        self.assertEqual(self.lookups, admitted)
        self.setUp()
        self.main = 'd' * 40
        self.refusal(self.select)
        self.assertEqual(self.lookups, admitted)
        self.setUp()
        self.pull['base']['sha'] = 'c' * 40
        self.refusal(self.select)
        self.assertEqual(self.lookups, admitted[:3])
        self.setUp()
        plan = self.select()
        self.pull['head']['sha'] = 'c' * 40
        self.event['inputs'].pop('expected-head')
        self.environment['GITHUB_ACTOR'] = 'maintainer'
        self.lookups.clear()
        self.refusal(self.recheck, plan)
        self.assertEqual(self.lookups, admitted)

    def test_refusal_decisions_are_unchanged(self):
        """Each refusal keeps its exact earlier sentence as prefix, so the same inputs refuse as before."""
        def comment(test):
            test.comment_request()

        def human(test):
            test.environment['GITHUB_ACTOR'] = 'maintainer'
            del test.event['inputs']['expected-head']

        def setter(target, key, value):
            return lambda test: getattr(test, target).__setitem__(key, value)

        activation = 'Preview activation requires the exact ready head on current main'
        drafted = 'Preview selection refused'
        table = [
            ('admitted', [], None),
            ('draft', [setter('pull', 'draft', True)], drafted),
            ('unknown draft', [setter('pull', 'draft', None)], activation),
            ('missing draft', [lambda t: t.pull.pop('draft')], activation),
            ('human unknown draft', [human, setter('pull', 'draft', None)], activation),
            ('old base', [lambda t: t.pull['base'].__setitem__('sha', 'c' * 40)], activation),
            ('human draft', [human, setter('pull', 'draft', True)], drafted),
            ('human old base', [human, lambda t: t.pull['base'].__setitem__('sha', 'c' * 40)], activation),
            ('unknown draft and moved main', [setter('pull', 'draft', None),
                                              lambda t: setattr(t, 'main', 'd' * 40)], activation),
            ('moved main', [lambda t: setattr(t, 'main', 'd' * 40)], 'Preview controller source is no longer main'),
            ('unlabelled', [setter('pull', 'labels', [])],
             'Automatic preview activation requires the exact opted-in head'),
            ('no expected head', [lambda t: t.event['inputs'].__setitem__('expected-head', '')],
             'Automatic preview activation requires the exact opted-in head'),
            ('stale expected head', [lambda t: t.event['inputs'].__setitem__('expected-head', 'c' * 40)],
             'Preview dispatch names a stale pull request head'),
            ('open removal', [lambda t: t.event['inputs'].__setitem__('action', 'down')],
             'Automatic preview removal requires a closed pull request'),
            ('closed removal', [lambda t: t.event['inputs'].__setitem__('action', 'down'),
                                setter('pull', 'state', 'closed')], None),
            ('draft removal', [lambda t: t.event['inputs'].__setitem__('action', 'down'),
                               setter('pull', 'state', 'closed'), setter('pull', 'draft', True)], None),
            ('other workflow', [setter('environment', 'GITHUB_WORKFLOW_REF',
                                       f'{REPO}/.github/workflows/other.yml@refs/heads/main')],
             'Preview admission requires the trusted main controller'),
            ('comment', [comment], None),
            ('comment draft', [comment, setter('pull', 'draft', True)], None),
            ('comment old base', [comment, lambda t: t.pull['base'].__setitem__('sha', 'c' * 40)], activation),
        ]
        for name, changes, sentence in table:
            with self.subTest(name=name):
                self.setUp()
                for change in changes:
                    change(self)
                if sentence is None:
                    self.select()
                    continue
                message = self.refusal(self.select)
                self.assertTrue(message.startswith(sentence + ': '), message)
                self.assertPrintable(message)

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
                                 'facts': {'pool': 'previews', 'required_bytes': 9}}
            with self.assertRaisesRegex(ValueError, '^Preview removal did not complete; Operation ' + 'c' * 32
                                        + r' failed in installing: capacity \(pool=previews, required_bytes=9\) '
                                        r'\[code operation_failed\]$'):
                packet_preview_effects.apply(plan, environment, submit=submit)


if __name__ == '__main__':
    unittest.main()

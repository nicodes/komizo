"""Prove a queued caller's comment run only keeps the opt-in and queues the requested preview."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import packet_preview_accept
import test_packet_preview as selection
from test_packet_preview import ENV, HEAD, MAIN, NEWER, PULL, QUEUED_CALLER, REPO

DISPATCH = f'repos/{REPO}/actions/workflows/preview.yml/dispatches'


class PreviewAcceptTests(unittest.TestCase):
    def setUp(self):
        # The selection tests' fixture answers every lookup; imported as a module so it is not run twice.
        self.fixture = selection.PacketPreviewTests()
        self.fixture.setUp()
        self.fixture.comment_request()
        self.fixture.pull['labels'] = []
        self.writes = []
        self.after_label = None

    def write(self, path, method, body):
        self.writes.append((method, path, deepcopy(body)))
        if path.endswith('/labels') and method == 'POST':
            self.fixture.pull['labels'] = [{'name': 'preview'}]
            if self.after_label:
                self.after_label()
        elif method == 'DELETE':
            self.fixture.pull['labels'] = []

    def accept(self, body='/preview'):
        self.fixture.event['comment']['body'] = body
        return packet_preview_accept.accept('fixture', self.fixture.environment, self.fixture.event,
                                            self.fixture.lookup, self.write)

    def refusal(self, *args):
        with self.assertRaises(ValueError) as caught:
            self.accept(*args)
        return str(caught.exception)

    def test_preview_sets_the_label_then_queues_the_labelled_head(self):
        dispatch = self.accept()
        self.assertEqual(dispatch, {'ref': 'main', 'inputs': {'action': 'up', 'pr': '7', 'expected-head': HEAD}})
        self.assertEqual(self.writes, [('POST', f'repos/{REPO}/issues/7/labels', {'labels': ['preview']}),
                                       ('POST', DISPATCH, dispatch)])
        # A push that landed before the label started no signal run, so the queued head is the newer one.
        self.setUp()
        self.after_label = lambda: self.fixture.pull['head'].__setitem__('sha', NEWER)
        self.assertEqual(self.accept()['inputs']['expected-head'], NEWER)

    def test_down_removes_the_label_before_it_queues_the_removal(self):
        self.fixture.pull['labels'] = [{'name': 'preview'}]
        dispatch = self.accept('/preview down')
        self.assertEqual(dispatch['inputs'], {'action': 'down', 'pr': '7', 'expected-head': HEAD})
        self.assertEqual([write[:2] for write in self.writes],
                         [('DELETE', f'repos/{REPO}/issues/7/labels/preview'), ('POST', DISPATCH)])
        # Without a label there is nothing to remove; the removal is still queued.
        self.setUp()
        self.accept('/preview down')
        self.assertEqual([write[:2] for write in self.writes], [('POST', DISPATCH)])

    def test_other_comments_and_untrusted_authors_write_nothing(self):
        self.assertIsNone(self.accept('looks good'))
        self.fixture.event['comment']['author_association'] = 'CONTRIBUTOR'
        self.assertIsNone(self.accept())
        self.assertEqual(self.writes, [])

    def test_unqueued_caller_and_refused_requests_write_nothing(self):
        self.fixture.caller = QUEUED_CALLER.replace('cancel-in-progress: false', 'cancel-in-progress: true')
        self.assertTrue(self.refusal().startswith('Preview queue requires the exact caller definition: '
                                                  'the caller definition does not open with the exact '
                                                  'per-pull-request queue (line 2); '))
        self.setUp()
        self.fixture.main = 'd' * 40
        self.assertTrue(self.refusal().startswith('Preview controller source is no longer main: '))
        self.setUp()
        self.fixture.environment['GITHUB_EVENT_NAME'] = 'workflow_dispatch'
        self.assertEqual(self.refusal(), 'Preview acceptance requires a pull request comment')
        self.assertEqual(self.writes, [])

    def test_a_pull_request_that_closes_while_labelled_is_not_queued(self):
        self.after_label = lambda: self.fixture.pull.__setitem__('state', 'closed')
        self.assertEqual(self.refusal(), 'Preview acceptance requires the open pull request to keep its preview label')
        self.assertEqual([write[0] for write in self.writes], ['POST'])

    def test_fixture_is_shared_with_the_selection_tests(self):
        self.assertEqual((ENV['GITHUB_SHA'], PULL['number']), (MAIN, 7))


class QueuedCallerDocumentationTests(unittest.TestCase):
    def test_the_documented_caller_is_provably_queued(self):
        readme = (Path(__file__).resolve().parents[2] / 'README.md').read_text()
        blocks = [block.split('```', 1)[0] for block in readme.split('```yaml\n')[1:]]
        callers = [block for block in blocks if 'accept-packet-preview.yml@' in block]
        self.assertEqual(len(callers), 1)
        self.assertIsNone(packet_preview_accept.packet_preview.queue_mismatch(callers[0]))
        self.assertIn('\n'.join(packet_preview_accept.packet_preview.QUEUE) + '\n```', readme)
        self.assertTrue(callers[0].startswith('\n'.join(packet_preview_accept.packet_preview.QUEUE) + '\n'))
        document = yaml.safe_load(callers[0])
        accept = document['jobs']['accept']['if']
        self.assertIn("startsWith(github.event.comment.body, '/preview')", accept)
        # The comment body reaches only expressions, never a shell or an environment value.
        self.assertEqual(callers[0].count('comment.body'), 1)
        # The README's table of refused forms and what to write instead agrees with the check.
        check = packet_preview_accept.packet_preview
        queue = '\n'.join(check.QUEUE) + '\n'
        for refused, instead in [('name: "Preview"', 'name: Preview'),
                                 ('on: [workflow_dispatch]', 'on:\n  workflow_dispatch:'),
                                 ('run-name: ${{ inputs.pr }}', 'run-name: Preview ${{ inputs.pr }}'),
                                 ('name: Preview#2', 'name: Preview 2 # second')]:
            self.assertIn(f'`{refused}`', readme)
            self.assertIsNotNone(check.queue_mismatch(queue + refused + '\n'))
            self.assertIsNone(check.queue_mismatch(queue + instead + '\n'))
        self.assertIsNotNone(check.queue_mismatch('name: Preview\n' + queue))
        provider = yaml.safe_load((Path(__file__).resolve().parents[2] / '.github/workflows/accept-packet-preview.yml')
                                  .read_text())
        self.assertIn("startsWith(github.event.comment.body, '/preview')", provider['jobs']['accept']['if'])
        self.assertEqual(document['concurrency']['cancel-in-progress'], False)
        self.assertIn('--queued', document['jobs']['plan']['steps'][-1]['run'])
        self.assertEqual(document['jobs']['accept']['permissions'],
                         {'actions': 'write', 'contents': 'read', 'issues': 'write', 'pull-requests': 'read'})


if __name__ == '__main__':
    unittest.main()

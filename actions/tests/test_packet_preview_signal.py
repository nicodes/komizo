import sys
import unittest
from copy import deepcopy
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import packet_preview_signal as signal


class PreviewSignal(unittest.TestCase):
    def setUp(self):
        self.repo = 'owner/fixture'
        self.route = f'repos/{self.repo}'
        self.base = 'a' * 40
        self.head = 'b' * 40
        self.event = {'action': 'completed', 'workflow_run': {'id': 42, 'run_attempt': 2}}
        self.environment = {
            'GITHUB_REPOSITORY': self.repo,
            'GITHUB_REPOSITORY_ID': '7',
            'GITHUB_SHA': self.base,
            'GITHUB_SERVER_URL': 'https://github.com',
            'GITHUB_REF': 'refs/heads/main',
            'GITHUB_WORKFLOW_REF': f'{self.repo}/{signal.CALLER}@refs/heads/main',
            'GITHUB_WORKFLOW_SHA': self.base,
            'GITHUB_EVENT_NAME': 'workflow_run',
        }
        self.run = {
            'id': 42, 'run_attempt': 2, 'path': signal.SIGNAL, 'event': 'pull_request',
            'status': 'completed', 'conclusion': 'success',
            'repository': {'id': 7}, 'head_repository': {'id': 7},
            'pull_requests': [{'number': 11, 'head': {'sha': self.head}}],
        }
        self.pull = {
            'number': 11, 'state': 'open', 'draft': False, 'author_association': 'MEMBER',
            'user': {'login': 'fixture'}, 'labels': [{'name': 'preview'}],
            'head': {'sha': self.head, 'repo': {'id': 7}},
            'base': {'sha': self.base, 'ref': 'main', 'repo': {'id': 7}},
        }
        self.responses = {
            f'{self.route}/actions/runs/42/attempts/2': self.run,
            f'{self.route}/pulls/11': self.pull,
            f'{self.route}/git/ref/heads/main': {'object': {'sha': self.base}},
        }

    def resolve(self):
        return signal.dispatch_input(self.event, self.environment, self.responses.__getitem__)

    def test_selected_head_refreshes_and_closed_pr_removes(self):
        self.assertEqual(self.resolve(), {
            'ref': 'main', 'inputs': {'action': 'up', 'pr': '11', 'expected-head': self.head}
        })
        self.pull.update(state='closed', labels=[])
        self.assertEqual(self.resolve()['inputs']['action'], 'down')

    def test_new_head_fork_and_missing_opt_in_do_not_dispatch(self):
        self.pull['head']['sha'] = 'c' * 40
        self.assertIsNone(self.resolve())
        self.pull['head'].update(sha=self.head, repo={'id': 8})
        self.assertIsNone(self.resolve())
        self.pull['head']['repo'] = {'id': 7}
        self.pull['labels'] = []
        self.assertIsNone(self.resolve())

    def test_closed_signal_rebinds_omitted_pr_metadata_to_the_exact_owned_head(self):
        branch = 'fixture/preview'
        self.run.update(pull_requests=[], head_sha=self.head, head_branch=branch)
        self.pull.update(state='closed')
        self.pull['head']['ref'] = branch
        query = '?state=closed&head=owner%3Afixture%2Fpreview&base=main&per_page=100'
        exact = deepcopy(self.pull)
        self.responses[f'{self.route}/pulls{query}'] = [exact]
        self.assertEqual(self.resolve(), {
            'ref': 'main', 'inputs': {'action': 'down', 'pr': '11', 'expected-head': self.head}
        })

        self.pull['state'] = 'open'
        self.assertIsNone(self.resolve())
        self.pull['state'] = 'closed'
        self.responses[f'{self.route}/pulls{query}'].append(dict(exact, number=12))
        self.assertIsNone(self.resolve())
        exact['head']['repo']['id'] = 8
        self.responses[f'{self.route}/pulls{query}'] = [exact]
        self.assertIsNone(self.resolve())

    def test_workflow_attempt_and_main_are_verified(self):
        self.run['run_attempt'] = 1
        self.assertIsNone(self.resolve())
        self.run['run_attempt'] = 2
        self.responses[f'{self.route}/git/ref/heads/main']['object']['sha'] = 'c' * 40
        with self.assertRaisesRegex(ValueError, 'no longer main'):
            self.resolve()


if __name__ == '__main__':
    unittest.main()

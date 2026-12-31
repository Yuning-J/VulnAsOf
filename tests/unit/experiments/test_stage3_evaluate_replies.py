import unittest

from experiments.stage3_evaluate_replies import classify_reply
from tests.support.recovery_builders import selection_example


class ReplyStatusTests(unittest.TestCase):
    def test_reply_completion_and_parsing_determine_status(self):
        _, supplied, selected = selection_example()
        cases = (
            ('missing', None),
            ('truncated', {'finish_reason': 'length'}),
            ('request_error', {'error': 'bad request'}),
            ('invalid', {'content': '{}'}),
            ('valid', selected),
        )
        for expected, reply in cases:
            with self.subTest(expected=expected):
                _, status, _ = classify_reply(reply, supplied, False)

                self.assertEqual(status, expected)

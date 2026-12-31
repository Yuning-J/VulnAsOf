import json
import unittest

from vulnasof.asof.vectors import base_score
from vulnasof.extraction.parse import parse_extraction, vector_from_metrics

DESCRIPTION = ('A remote unauthenticated attacker can send a crafted request\n'
               'and execute arbitrary code without user interaction.')


def reply_with(overrides):
    metrics = {
        'AV': {'value': 'N', 'evidence': 'remote unauthenticated attacker'},
        'AC': {'value': 'L', 'evidence': 'send a crafted request'},
        'PR': {'value': 'N', 'evidence': 'unauthenticated'},
        'UI': {'value': 'N', 'evidence': 'without user interaction'},
        'S': {'value': 'U', 'evidence': 'execute arbitrary code'},
        'C': {'value': 'H', 'evidence': 'execute arbitrary code'},
        'I': {'value': 'H', 'evidence': 'execute arbitrary code'},
        'A': {'value': 'H', 'evidence': 'execute arbitrary code'},
    }
    metrics.update(overrides)
    return json.dumps(metrics)


class ParseExtractionTests(unittest.TestCase):
    def test_reply_with_eight_supported_metrics_gives_the_critical_vector(self):
        extracted = parse_extraction(reply_with({}), DESCRIPTION)

        vector = vector_from_metrics(extracted, require_evidence=True)

        self.assertEqual(vector, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')
        self.assertEqual(base_score('3.1', vector), 98)
        self.assertEqual(extracted.problems, ())

    def test_one_unknown_metric_leaves_no_vector(self):
        extracted = parse_extraction(reply_with({'PR': {'value': 'unknown', 'evidence': ''}}), DESCRIPTION)

        self.assertIsNone(extracted.values['PR'])
        self.assertIsNone(vector_from_metrics(extracted, require_evidence=False))

    def test_metric_quoting_text_absent_from_the_description_counts_only_when_evidence_is_not_required(self):
        extracted = parse_extraction(reply_with({'AV': {'value': 'N', 'evidence': 'over the Internet'}}), DESCRIPTION)

        self.assertEqual(extracted.unverified_metrics, frozenset({'AV'}))
        self.assertIsNone(vector_from_metrics(extracted, require_evidence=True))
        self.assertEqual(vector_from_metrics(extracted, require_evidence=False),
                         'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')

    def test_evidence_with_reflowed_line_breaks_is_found_in_the_description(self):
        reflowed = {'AC': {'value': 'L', 'evidence': 'crafted request and execute'}}

        extracted = parse_extraction(reply_with(reflowed), DESCRIPTION)

        self.assertEqual(extracted.unverified_metrics, frozenset())

    def test_reasoning_block_and_code_fence_around_the_object_are_ignored(self):
        wrapped = '<think>The text says {remote}.</think>\n```json\n' + reply_with({}) + '\n```'

        extracted = parse_extraction(wrapped, DESCRIPTION)

        self.assertEqual(extracted.values['AV'], 'N')
        self.assertEqual(extracted.problems, ())

    def test_reply_without_a_json_object_gives_eight_unknown_metrics_and_one_problem(self):
        extracted = parse_extraction('I cannot determine the metrics.', DESCRIPTION)

        self.assertEqual(set(extracted.values.values()), {None})
        self.assertEqual(len(extracted.problems), 1)

    def test_value_outside_the_metric_is_reported_and_left_unknown(self):
        extracted = parse_extraction(reply_with({'UI': {'value': 'P', 'evidence': 'without user interaction'}}), DESCRIPTION)

        self.assertIsNone(extracted.values['UI'])
        self.assertEqual(extracted.problems, ("UI: value 'P' is not allowed",))


if __name__ == '__main__':
    unittest.main()

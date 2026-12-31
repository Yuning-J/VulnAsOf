import unittest

from tests.support.recovery_builders import recovery_example
from vulnasof.matching.candidate_reranking import prepend_candidates, ranking_features, rerank, rerank_saved
from vulnasof.matching.candidate_retrieval import CandidateRetriever


class CandidateRerankingTests(unittest.TestCase):
    def test_reranking_changes_order_within_original_pool_and_keeps_cap(self):
        entries = []
        for index in range(405):
            entries.append((('a', 'acme', f'widget_{index:03}'), 1))
        dictionary, facts, recovery = recovery_example(entries, [('Acme', 'Widget')], 'Acme widget.')
        retriever = CandidateRetriever(dictionary, recovery)
        pool = retriever.score_pool(facts, 1)
        unchanged = dict(pool)
        features = ranking_features(pool, facts.affected)

        baseline = retriever.retrieve(facts, 1)
        zero_weight = rerank(pool, features, (0, 0), 20)
        ranked = rerank(pool, features, (2, 4), 20)
        full = rerank(pool, features, (2, 4), len(pool))

        self.assertEqual(len(pool), 400)
        self.assertEqual(pool, unchanged)
        self.assertEqual(baseline, zero_weight)
        self.assertEqual(set(full), set(pool))
        self.assertEqual(ranked, full[:20])
        self.assertEqual(len(ranked), 20)

    def test_reranking_saved_top_k_agrees_with_full_scoring(self):
        entries = []
        for index in range(40):
            vendor = 'acme' if index % 5 == 0 else 'other'
            entries.append((('a', vendor, f'widget_{index:02}'), 1))
            entries.append((('a', vendor, f'device_{index:02}'), 1))
        dictionary, facts, recovery = recovery_example(entries, [('Acme', 'Widget')], 'Other device widget.')
        retriever = CandidateRetriever(dictionary, recovery, limit=5)
        pool = retriever.score_pool(facts, 1)
        features = ranking_features(pool, facts.affected)
        current = retriever.retrieve(facts, 1)

        sparse = rerank_saved(retriever, facts, 1, current, (2, 4), 5)
        full = rerank(pool, features, (2, 4), 5)

        self.assertEqual(sparse, full)

    def test_combination_deduplicates_sources_before_ranked_candidates(self):
        a = ('a', 'acme', 'source_a')
        b = ('a', 'acme', 'source_b')
        c = ('a', 'acme', 'lexical_first')
        d = ('a', 'acme', 'lexical_second')

        combined = prepend_candidates([b, a, b], [c, a, b, d], 3)

        self.assertEqual(combined, [b, a, c])

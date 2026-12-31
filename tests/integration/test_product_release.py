from pathlib import Path
import tempfile
import unittest

from vulnasof.signals.files import sha256_file
from vulnasof.signals.reader import SignalReader
from support.product_builders import configuration, product_release


class ProductReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.release, self.digest, self.parent = product_release(self.root)

    def test_product_files_are_verified_and_all_parent_files_are_byte_identical(self):
        reader = SignalReader(self.release, self.digest)
        self.assertEqual(reader.manifest['schema_version'], 4)
        for filename, digest in self.parent.manifest['files'].items():
            self.assertEqual(sha256_file(self.release / filename), digest)
        self.assertNotEqual(reader.digest, self.parent.digest)

    def test_change_day_publication_rejection_and_backward_calls_are_visible(self):
        reader = SignalReader(self.release, self.digest)
        first_day = 738886
        self.assertEqual(reader.configuration_facts(first_day)[0][1], [])
        self.assertEqual(reader.configuration_facts(first_day + 1)[0][1], configuration())
        self.assertNotIn(2, reader.configuration_facts(first_day))
        self.assertIn(4, reader.configuration_facts(first_day))
        self.assertNotIn(4, reader.configuration_facts(first_day + 2))
        self.assertEqual(reader.configuration_facts(first_day)[0][1], [])
        self.assertIsNone(reader.affected_product_facts(first_day)[0][1])
        self.assertEqual(reader.affected_product_facts(first_day + 2)[0][1][0]['affected']['product'], 'Widget')
        self.assertIsNone(reader.affected_product_facts(first_day)[0][1])
        with self.assertRaises(ValueError):
            reader.configuration_facts(first_day - 1)

    def test_manifest_rejects_modified_product_file(self):
        with (self.release / 'affected_products.jsonl').open('a') as products_file:
            products_file.write('modified\n')
        with self.assertRaisesRegex(ValueError, 'digest mismatch: affected_products.jsonl'):
            SignalReader(self.release, self.digest)

    def test_affected_products_are_unknown_before_the_terminal_bound(self):
        reader = SignalReader(self.release, self.digest)
        self.assertIsNone(reader.affected_product_facts(738887)[0][1])
        products = reader.affected_product_facts(738888)[0][1]
        self.assertEqual(products[0]['affected']['product'], 'Widget')
        self.assertEqual(reader.affected_product_facts(738886)[0][1], None)

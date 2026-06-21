import tempfile
import unittest
from pathlib import Path

from log_analysis.blacklist import Blacklist


class TestBlacklist(unittest.TestCase):
    def test_add_and_contains(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bl.txt"
            bl = Blacklist(path)
            self.assertNotIn("1.2.3.4", bl)

            added = bl.add("1.2.3.4")
            self.assertTrue(added)
            self.assertIn("1.2.3.4", bl)

            added_again = bl.add("1.2.3.4")
            self.assertFalse(added_again)
            self.assertEqual(len(bl), 1)

    def test_persists_across_instances(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bl.txt"
            Blacklist(path).add("9.9.9.9")
            bl2 = Blacklist(path)
            self.assertIn("9.9.9.9", bl2)


if __name__ == "__main__":
    unittest.main()

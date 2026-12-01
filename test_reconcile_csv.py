from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from reconcile_csv import differences, load


class ReconcileTests(unittest.TestCase):
    def compare(self, a, b):
        with TemporaryDirectory(dir=".") as scratch:
            paths = [Path(scratch) / name for name in ("left.csv", "right.csv")]
            for path, body in zip(paths, (a, b)):
                path.write_bytes(body.encode("utf-8"))
            return list(differences(*(load(path, "id", "amount") for path in paths)))

    def test_duplicates_and_amount_drift(self):
        self.assertEqual(
            self.compare("id,amount\nx,0.10\nx,0.20\ny,0.30\n", "id,amount\nx,0.30\ny,0.31\n"),
            [("x", "duplicate_key", "0.10;0.20", "0.30"), ("y", "amount_mismatch", "0.30", "0.31")],
        )

    def test_missing_ids_and_duplicate_on_only_one_side(self):
        self.assertEqual(
            self.compare("id,amount\nleft,1\nleft,1\n", "id,amount\nright,2\n"),
            [("left", "missing_right;duplicate_key", "1;1", ""), ("right", "missing_left", "", "2")],
        )
        with self.assertRaisesRegex(ValueError, "blank key"):
            self.compare("id,amount\n  ,1\n", "id,amount\n")

    def test_bom_whitespace_and_decimal_equivalence(self):
        self.assertEqual(self.compare("\ufeffid,amount\r\n id , 1.00 \r\n", "id,amount\nid,1\n"), [])

    def test_rejects_nonfinite_amount_and_missing_columns(self):
        with self.assertRaisesRegex(ValueError, "non-finite amount"):
            self.compare("id,amount\nx,NaN\n", "id,amount\n")
        with self.assertRaisesRegex(ValueError, "missing required column"):
            self.compare("id,cents\nx,10\n", "id,amount\n")

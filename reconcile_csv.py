import argparse
import csv
import sys
from collections import defaultdict
from decimal import Decimal


def load(path, key, amount):
    rows = defaultdict(list)
    with open(path, newline="", encoding="utf-8-sig") as src:
        reader = csv.DictReader(src)
        if not {key, amount}.issubset(reader.fieldnames or ()):
            raise ValueError(f"{path}: missing required column")
        for row in reader:
            ident = (row[key] or "").strip()
            if not ident:
                raise ValueError(f"{path}:{reader.line_num}: blank key")
            value = Decimal(row[amount])
            if not value.is_finite():
                raise ValueError(f"{path}:{reader.line_num}: non-finite amount")
            rows[ident].append(value)
    return rows


def differences(left, right):
    for key in sorted(left.keys() | right.keys()):
        a, b = left.get(key, []), right.get(key, [])
        reasons = []
        if not a or not b:
            reasons.append("missing_left" if not a else "missing_right")
        if len(a) > 1 or len(b) > 1:
            reasons.append("duplicate_key")
        if len(a) == len(b) == 1 and a != b:
            reasons.append("amount_mismatch")
        if reasons:
            yield key, ";".join(reasons), ";".join(map(str, a)), ";".join(map(str, b))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("left")
    parser.add_argument("right")
    parser.add_argument("--key", required=True)
    parser.add_argument("--amount", required=True)
    args = parser.parse_args()
    left, right = (load(p, args.key, args.amount) for p in (args.left, args.right))
    out = csv.writer(sys.stdout)
    out.writerow(["key", "finding", "left_amounts", "right_amounts"])
    out.writerows(differences(left, right))

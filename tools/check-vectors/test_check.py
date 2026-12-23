#!/usr/bin/env python3
"""Whether `check.py` notices what is wrong with vectors. The vectors themselves are never touched.

What is chosen by chance depends on a seed, which is printed. `SEED=number test_check.py` takes the same choices again.
"""

import contextlib
import copy
import io
import json
import os
import random
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import check

VECTORS = check.HERE.parents[1] / "vectors"


def leaves(value, path=()):
    """The places of all values that hold no others.

    Not the name of a case: with one other digit it can be that of another case.
    """
    if path == ("name",):
        return
    if not isinstance(value, (dict, list)):
        yield path
        return
    for k, v in value.items() if isinstance(value, dict) else enumerate(value):
        yield from leaves(v, (*path, k))


def changed(case, path, chance):
    """A copy in which one byte is wrong, or a number by one"""
    case = copy.deepcopy(case)
    holder = case
    for k in path[:-1]:
        holder = holder[k]
    value = holder[path[-1]]
    if value is None or isinstance(value, bool):
        value = not value
    elif isinstance(value, int):
        value += 1
    elif value:
        at = chance.randrange(len(value))
        value = value[:at] + chance.choice([c for c in "0123456789abcdef" if c != value[at]]) + value[at + 1 :]
    else:
        value = "00"
    holder[path[-1]] = value
    return case


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files = {f: check.load(VECTORS / f"{f}.json") for f in check.FILES}
        cls.seed = int(os.environ.get("SEED") or random.randrange(2**32))

    def setUp(self):
        self.chance = random.Random(self.seed)
        print(f"{self.id()}: seed {self.seed}", file=sys.stderr)

    def output(self, change):
        """What the program prints about a copy of the vectors after `change(directory)`, and whether it fails"""
        with tempfile.TemporaryDirectory() as directory:
            shutil.copytree(VECTORS, directory, dirs_exist_ok=True)
            change(Path(directory))
            out = io.StringIO()
            with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as end:
                check.main([directory])
        return out.getvalue(), bool(end.exception.code)

    def fails(self, change, *what):
        out, failed = self.output(change)
        self.assertTrue(failed)
        for text in what:
            self.assertIn(text, out)

    def edit(self, file, change):
        """A change for `fails`: `change(cases)`"""

        def write(directory):
            cases = copy.deepcopy(self.files[file])
            change(cases)
            (directory / f"{file}.json").write_text(json.dumps(cases))

        return write

    def test_all_vectors_pass(self):
        out, failed = self.output(lambda _: None)
        self.assertFalse(failed, out)
        self.assertIn("not calculated: next/ways: highest-cost", out)
        self.assertIn("not calculated: v1/config: create-suite2: the threshold", out)

    def test_one_wrong_byte_in_each_of_ten_vectors(self):
        checker, files, names = check.Check(VECTORS), copy.deepcopy(self.files), []
        for file, i in self.chance.sample([(f, i) for f, cases in files.items() for i in range(len(cases))], 10):
            case = files[file][i]
            files[file][i] = wrong = changed(case, self.chance.choice(list(leaves(case))), self.chance)
            names.append(f"WRONG {file}: {case['name']}: ")
            with self.subTest(file=file, case=case["name"]):
                self.assertIsNotNone(checker.what_is_wrong(file, wrong))

        def write(directory):
            for file, cases in files.items():
                (directory / f"{file}.json").write_text(json.dumps(cases))

        self.fails(write, *names)

    def test_every_kind_of_field_is_looked_at(self):
        """One case for each. A slip in `expected` has to be noticed without the digest of the inputs."""
        checker, seen = check.Check(VECTORS), set()
        for file, cases in self.files.items():
            for case in self.chance.sample(cases, len(cases)):
                for path in leaves(case):
                    kind = file, case["inputs"].get("operation"), tuple(k for k in path if not isinstance(k, int))
                    if kind in seen:
                        continue
                    seen.add(kind)
                    wrong = changed(case, path, self.chance)
                    with self.subTest(kind=kind, case=case["name"]):
                        self.assertIsNotNone(checker.what_is_wrong(file, wrong))
                        if path[0] == "expected":
                            with mock.patch.object(check, "digest", lambda f, c: checker.known[f][c["name"]]):
                                self.assertIsNotNone(checker.what_is_wrong(file, wrong))
        self.assertGreater(len(seen), 200)

    def test_unknown_files_and_cases(self):
        self.fails(
            lambda d: (d / "next/more.json").write_text("[]"), "WRONG next/more.json: this check does not know the file"
        )
        self.fails(
            lambda d: (d / "v2").mkdir() or (d / "v2/keys.json").write_text("[]"),
            "WRONG v2/keys.json: this check does not know",
        )
        self.fails(lambda d: (d / "v1/keys.json").unlink(), "WRONG v1/keys.json: the file is missing")
        self.fails(
            self.edit("next/keys", lambda c: c.append({**c[0], "name": "one more"})),
            "WRONG next/keys: one more: this check does not know",
        )
        self.fails(self.edit("next/keys", lambda c: c.append(c[0])), "WRONG next/keys: two cases with one name")
        gone = self.files["next/sets"][7]["name"]
        self.fails(self.edit("next/sets", lambda c: c.pop(7)), f"WRONG next/sets: {gone}: the case is missing")

    def test_unknown_kinds_of_cases(self):
        checker = check.Check(VECTORS)
        for file, cases in self.files.items():
            for part in ("inputs", "expected"):
                case = copy.deepcopy(self.chance.choice(cases))
                case[part]["something_new"] = 1
                with self.subTest(file=file, part=part):
                    self.assertIn("something_new", checker.what_is_wrong(file, case))
        for file in ("v1/invalid", "next/invalid"):
            case = copy.deepcopy(self.files[file][0])
            case["inputs"]["operation"] = "decode_something"
            self.assertIn("decode_something", checker.what_is_wrong(file, case))


if __name__ == "__main__":
    unittest.main()

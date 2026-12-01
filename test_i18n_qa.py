from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from i18n_qa import audit, main


class LocalizationTests(unittest.TestCase):
    def test_nested_token_multiset_and_json_pointer_paths(self):
        source = {"a/b": [{"~": "{name} {0} %s %(key)s {{var}} {name} %%"}]}
        good = {"a/b": [{"~": "你好 {{ var }} %(key)s %s {name} {0} {name} %%"}]}
        self.assertEqual(audit(source, good), [])
        good["a/b"][0]["~"] = "你好 {{other}} %(key)s %s {name} {0}"
        [finding] = audit(source, good)
        self.assertEqual((finding["path"], finding["rule"]), ("/a~1b/0/~0", "placeholder_mismatch"))
        self.assertEqual(finding["expected"]["{name}"], 2)

    def test_tag_structure_and_locale_specific_checks(self):
        source = {"label": '<b title="a > b"><i>Checkout</i></b><br/>'}
        target = {"label": "<i><b>下单!</b></i><br>"}
        self.assertEqual(
            [f["rule"] for f in audit(source, target, "zh-CN", {"Checkout": "结账"})],
            ["html_tag_mismatch", "cjk_punctuation", "glossary_mismatch"],
        )
        self.assertEqual([f["rule"] for f in audit(source, target, "en")], ["html_tag_mismatch"])
        self.assertEqual(audit(source, {"label": "<b><i>结账！</i></b><br>"}, glossary={"Checkout": "结账"}), [])

    def test_missing_extra_types_and_empty_values(self):
        source = {"gone": {"a": "x"}, "changed": ["a"], "same": "Hello", "blank": "Hello"}
        target = {"new": {"a": "x"}, "changed": {"0": "a"}, "same": "Hello", "blank": "  "}
        self.assertEqual(
            [(f["path"], f["rule"]) for f in audit(source, target)],
            [("/blank", "empty_translation"), ("/changed", "type_mismatch"), ("/gone", "missing_key"),
             ("/new", "extra_key"), ("/same", "untranslated")],
        )

    def test_cli_writes_both_formats_and_rejects_duplicate_json_keys(self):
        with TemporaryDirectory(dir=".") as scratch:
            source, french, chinese = (Path(scratch) / name for name in ("en", "fr", "zh"))
            source.write_text('{"label":"Hello"}', encoding="utf-8")
            french.write_text('{"label":"Bonjour"}', encoding="utf-8")
            chinese.write_text('{"label":"Hello"}', encoding="utf-8")
            args = [str(source), f"fr={french}", f"zh-CN={chinese}"]
            with redirect_stdout(StringIO()) as out:
                self.assertEqual(main(args), 1)
            self.assertEqual(json.loads(out.getvalue())["fr"], [])
            with redirect_stdout(StringIO()) as out:
                self.assertEqual(main([*args, "--format", "markdown"]), 1)
            self.assertIn("| /label | untranslated |", out.getvalue())
            chinese.write_text('{"label":"A","label":"B"}', encoding="utf-8")
            with redirect_stderr(StringIO()) as err:
                self.assertEqual(main(args), 2)
            self.assertIn("duplicate JSON key", err.getvalue())

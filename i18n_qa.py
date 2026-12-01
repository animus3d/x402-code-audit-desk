"""Audit local JSON translation files without external packages."""

import argparse
from collections import Counter
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import sys


_TOKEN = re.compile(
    r"\{\{\s*([\w.-]+)\s*\}\}|\{[\w.-]+\}|%%|%(?:\([^)]+\))?(?:\d+\$)?[sdif]"
)
_CJK = re.compile(r"[\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af\U00020000-\U000323af]")
_ASCII_PUNCT = re.compile(r"(?<=[\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af])[,!?;:]|[.!?]$")
_VOID = frozenset("area base br col embed hr img input link meta param source track wbr".split())


class _Tags(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=False)
        self.tags = []
        self.text = []

    def handle_starttag(self, tag, attrs):
        self.tags.append(f"{tag}/" if tag in _VOID else tag)

    def handle_startendtag(self, tag, attrs):
        self.tags.append(f"{tag}/")

    def handle_endtag(self, tag):
        self.tags.append(f"/{tag}")

    def handle_data(self, data):
        self.text.append(data)


def _placeholder_counts(text):
    return Counter(
        "{{" + match[1] + "}}" if match[1] is not None else match[0]
        for match in _TOKEN.finditer(text)
        if match[0] != "%%"
    )


def _parts(text):
    parser = _Tags()
    try:
        parser.feed(text)
        parser.close()
    except (AssertionError, ValueError):
        return ["<malformed markup>"], text
    return parser.tags, "".join(parser.text)


def _kind(value):
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    return type(value).__name__


def _strings(path, value, depth=0):
    """Keep container shape and leaf values at JSON Pointer addresses."""
    if depth > 64:
        raise ValueError("JSON localization exceeds maximum nesting depth (64)")
    yield path, value
    if isinstance(value, dict):
        for key, child in value.items():
            yield from _strings(path + "/" + key.replace("~", "~0").replace("/", "~1"), child, depth + 1)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _strings(f"{path}/{index}", child, depth + 1)


def audit(source, target, locale="zh-CN", glossary=None):
    """Return ordered findings for a single locale and a source→target glossary."""
    if not isinstance(source, dict) or not isinstance(target, dict):
        raise ValueError("source and target must be JSON objects")
    if glossary is None:
        glossary = {}
    if not isinstance(glossary, dict) or not all(
        isinstance(k, str) and k.strip() and isinstance(v, str) and v.strip()
        for k, v in glossary.items()
    ):
        raise ValueError("glossary must map nonempty source phrases to nonempty translated phrases")
    terms = [
        (term, translation, re.compile(
            (r"(?<!\w)" if term[0].isalnum() else "") + re.escape(term)
            + (r"(?!\w)" if term[-1].isalnum() else ""), re.IGNORECASE
        ))
        for term, translation in sorted(glossary.items())
    ]
    left, right = dict(_strings("", source)), dict(_strings("", target))
    cjk = locale.lower().replace("_", "-").split("-")[0] in {"zh", "ja", "ko"}
    findings, blocked_paths = [], set()

    def add(path, rule, **details):
        findings.append({"path": path, "rule": rule, **details})

    for path in sorted(left.keys() | right.keys()):
        if path.rpartition("/")[0] in blocked_paths:
            blocked_paths.add(path)
            continue
        if path not in left or path not in right:
            add(path, "extra_key" if path not in left else "missing_key")
            blocked_paths.add(path)
            continue
        expected, actual = left[path], right[path]
        if _kind(expected) != _kind(actual):
            add(path, "type_mismatch", expected=_kind(expected), actual=_kind(actual))
            blocked_paths.add(path)
            continue
        if not isinstance(expected, str):
            continue
        if expected.strip() and not actual.strip():
            add(path, "empty_translation")
        if expected.strip() and expected == actual:
            add(path, "untranslated")
        a, b = _placeholder_counts(expected), _placeholder_counts(actual)
        if a != b:
            add(path, "placeholder_mismatch", expected=dict(a), actual=dict(b))
        tags_a, prose_a = _parts(expected)
        tags_b, prose_b = _parts(actual)
        if tags_a != tags_b:
            add(path, "html_tag_mismatch", expected=tags_a, actual=tags_b)
        prose_a, prose_b = _TOKEN.sub("", prose_a), _TOKEN.sub("", prose_b)
        if cjk and _CJK.search(prose_b) and _ASCII_PUNCT.search(prose_b.strip()):
            add(path, "cjk_punctuation", message="Review half-width punctuation in CJK prose")
        for term, replacement, pattern in terms:
            if pattern.search(prose_a) and replacement.casefold() not in prose_b.casefold():
                add(path, "glossary_mismatch", term=term, expected=replacement)
    return findings


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _reject_constant(value):
    raise ValueError(f"invalid JSON number {value}")


def _read(path):
    return json.loads(
        Path(path).read_text(encoding="utf-8-sig"),
        object_pairs_hook=_unique_pairs, parse_constant=_reject_constant,
    )


def _localized_paths(entries):
    paths = {}
    for entry in entries:
        locale, sep, path = entry.partition("=")
        if not sep or not re.fullmatch(r"[a-zA-Z0-9]+(?:[-_][a-zA-Z0-9]+)*", locale) or not path:
            raise ValueError("use LOCALE=FILE, e.g. zh-CN=locales/zh-CN.json")
        if locale in paths:
            raise ValueError(f"duplicate locale {locale}")
        paths[locale] = path
    return paths


def _markdown(report):
    def cell(value):
        value = str(value).replace("\r", " ").replace("\n", " ")
        return (
            value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace("|", "&#124;").replace("`", "&#96;").replace("\\", "&#92;")
        )

    lines = ["# Localization QA", ""]
    for locale, findings in report.items():
        lines += [f"## {locale} ({len(findings)} findings)", ""]
        if findings:
            lines += ["| Path | Rule | Details |", "| --- | --- | --- |"]
            for entry in findings:
                details = {k: v for k, v in entry.items() if k not in {"path", "rule"}}
                text = json.dumps(details, ensure_ascii=False) if details else "—"
                lines.append(f"| {cell(entry['path'])} | {cell(entry['rule'])} | {cell(text)} |")
            lines.append("")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", help="source JSON file")
    parser.add_argument("targets", metavar="LOCALE=FILE", nargs="+")
    parser.add_argument("--glossary", metavar="LOCALE=FILE", action="append", default=[])
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    args = parser.parse_args(argv)
    try:
        source = _read(args.source)
        targets, glossaries = _localized_paths(args.targets), _localized_paths(args.glossary)
        if glossaries.keys() - targets.keys():
            raise ValueError("glossary locale must match a target locale")
        report = {
            locale: audit(source, _read(path), locale, _read(glossaries[locale]) if locale in glossaries else None)
            for locale, path in targets.items()
        }
    except (OSError, UnicodeError, ValueError, RecursionError) as error:
        print(f"i18n_qa: {error}", file=sys.stderr)
        return 2
    print(json.dumps(report, ensure_ascii=False, indent=2) if args.format == "json" else _markdown(report))
    return int(any(report.values()))


if __name__ == "__main__":
    sys.exit(main())

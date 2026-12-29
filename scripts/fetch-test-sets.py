#!/usr/bin/env python3
"""Fetch and build pinned external test-set corpora.

Examples:
  python3 scripts/fetch-test-sets.py list
  python3 scripts/fetch-test-sets.py fetch wcp
  python3 scripts/fetch-test-sets.py build wcp --max-per-label 1000
  python3 scripts/fetch-test-sets.py verify .data/corpora/wcp.wbcorpus --full
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from harness.corpus_pack import CorpusPackError  # noqa: E402
from harness.test_sets import (  # noqa: E402
    TEST_SET_SPECS,
    TestSetError,
    build_test_set,
    corpus_summary_line,
    default_corpus_path,
    default_source_dir,
    fetch_test_set,
    list_test_sets,
    verify_test_set_corpus,
)


def _select_names(value: str) -> list[str]:
    if value == "all":
        return list(TEST_SET_SPECS)
    if value not in TEST_SET_SPECS:
        raise TestSetError(
            f"unknown test set {value!r}; expected one of "
            + ", ".join(TEST_SET_SPECS)
            + ", or all"
        )
    return [value]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scripts/fetch-test-sets.py",
        description=(
            "Fetch pinned WCP, GoTestWAF, and optional SecVec wild payload "
            "inputs into .data/ and build deterministic .wbcorpus packs. "
            "Corpora are never committed."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    list_parser = subparsers.add_parser("list", help="list test sets and local cache status")
    list_parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")

    fetch_parser = subparsers.add_parser("fetch", help="fetch pinned upstream inputs")
    fetch_parser.add_argument("name", help="wcp, secvec, gotestwaf, or all")
    fetch_parser.add_argument("--dest", default="", help="source directory (single test set only)")
    fetch_parser.add_argument("--force", action="store_true", help="replace/re-download local cache")

    build_parser_cmd = subparsers.add_parser("build", help="build a .wbcorpus pack")
    build_parser_cmd.add_argument("name", help="wcp, secvec, gotestwaf, or all")
    build_parser_cmd.add_argument("--source", default="", help="source directory (single test set only)")
    build_parser_cmd.add_argument("--out", default="", help="output .wbcorpus path (single test set only)")
    build_parser_cmd.add_argument("--fetch", action="store_true", help="fetch pinned inputs first")
    build_parser_cmd.add_argument("--force", action="store_true", help="replace the source cache if --fetch is used")
    build_parser_cmd.add_argument("--replace", action="store_true", help="replace an existing corpus pack")
    build_parser_cmd.add_argument("--max-per-label", type=int, default=None, help="deterministically sample at most N black and N white records")
    build_parser_cmd.add_argument("--sample-rate", type=float, default=None, help="deterministically sample a fraction (0, 1] per label")
    build_parser_cmd.add_argument("--split", default="wild_holdout", help="SecVec split: wild_holdout, wild_train, or all")
    build_parser_cmd.add_argument("--projection", choices=("form", "query"), default="form", help="SecVec HTTP projection")

    verify_parser = subparsers.add_parser("verify", help="verify a .wbcorpus pack")
    verify_parser.add_argument("path", help="path to a .wbcorpus file")
    verify_parser.add_argument("--full", action="store_true", help="recompute the canonical record hash")

    all_parser = subparsers.add_parser("all", help="fetch and build all three packs")
    all_parser.add_argument("--max-per-label", type=int, default=None)
    all_parser.add_argument("--sample-rate", type=float, default=None)
    all_parser.add_argument("--replace", action="store_true")
    all_parser.add_argument("--force", action="store_true")
    all_parser.add_argument("--split", default="wild_holdout")
    all_parser.add_argument("--projection", choices=("form", "query"), default="form")
    return parser


def _cmd_list(args: argparse.Namespace) -> int:
    items = list_test_sets()
    for item in items:
        item["source_present"] = Path(item["source_dir"]).is_dir()
        item["corpus_present"] = Path(item["corpus_path"]).is_file()
    if args.json:
        print(json.dumps(items, indent=2, ensure_ascii=False))
        return 0
    for item in items:
        print(
            f"{item['id']}: {item['name']} ({item['version']})\n"
            f"  source: {item['source']} @ {item['revision']}\n"
            f"  license: {item['license']}\n"
            f"  projection: {item['projection']}\n"
            f"  local source: {item['source_dir']} "
            f"({'present' if item['source_present'] else 'missing'})\n"
            f"  local corpus: {item['corpus_path']} "
            f"({'present' if item['corpus_present'] else 'missing'})"
        )
    return 0


def _cmd_fetch(args: argparse.Namespace) -> int:
    names = _select_names(args.name)
    if args.dest and len(names) != 1:
        raise TestSetError("--dest can only be used with one test set")
    for name in names:
        dest = Path(args.dest) if args.dest else default_source_dir(name)
        fetch_test_set(name, destination=dest, force=bool(args.force))
        print(f"source ready: {name} -> {dest}")
    return 0


def _cmd_build(args: argparse.Namespace) -> int:
    names = _select_names(args.name)
    if len(names) != 1 and (args.source or args.out):
        raise TestSetError("--source and --out can only be used with one test set")
    for name in names:
        source_dir = Path(args.source) if args.source else default_source_dir(name)
        output_path = Path(args.out) if args.out else default_corpus_path(name)
        if args.fetch:
            fetch_test_set(name, destination=source_dir, force=bool(args.force))
        metadata = build_test_set(
            name,
            source_dir=source_dir,
            output_path=output_path,
            max_per_label=args.max_per_label,
            sample_rate=args.sample_rate,
            replace=bool(args.replace),
            secvec_split=args.split,
            secvec_projection=args.projection,
        )
        print(corpus_summary_line(metadata))
        print(f"corpus: {output_path}")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    header = verify_test_set_corpus(Path(args.path), full=bool(args.full))
    print(
        f"VALID: {header['name']} {header['version']} "
        f"samples={header['records']} "
        f"black={header['black']} white={header['white']} "
        f"records_sha256={header['records_sha256']}"
    )
    return 0


def _cmd_all(args: argparse.Namespace) -> int:
    for name in TEST_SET_SPECS:
        source_dir = default_source_dir(name)
        fetch_test_set(name, destination=source_dir, force=bool(args.force))
        metadata = build_test_set(
            name,
            source_dir=source_dir,
            output_path=default_corpus_path(name),
            max_per_label=args.max_per_label,
            sample_rate=args.sample_rate,
            replace=bool(args.replace),
            secvec_split=args.split,
            secvec_projection=args.projection,
        )
        print(corpus_summary_line(metadata))
        print(f"corpus: {default_corpus_path(name)}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "list":
            return _cmd_list(args)
        if args.command == "fetch":
            return _cmd_fetch(args)
        if args.command == "build":
            return _cmd_build(args)
        if args.command == "verify":
            return _cmd_verify(args)
        if args.command == "all":
            return _cmd_all(args)
    except (TestSetError, CorpusPackError, FileExistsError, OSError) as exc:
        print(f"scripts/fetch-test-sets.py: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

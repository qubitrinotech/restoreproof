"""CLI for disposable safety, deterministic fixtures, and synthetic restore."""

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from restoreproof import __version__
from restoreproof.contract import ContractError
from restoreproof.evidence import EvidenceUnavailable
from restoreproof.fixture import FixtureFailure, FixtureGenerator
from restoreproof.restore import RestoreInputError, RestoreRun
from restoreproof.safety import SafetyHarness


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="restoreproof",
        description="Verify semantic recovery in a disposable stack.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command")
    safety = subparsers.add_parser("safety-noop", help="run the disposable BusyBox safety harness")
    safety.add_argument("--input-root", required=True, type=Path)
    safety.add_argument("--output", required=True, type=Path)
    safety.add_argument("--scenario", required=True, choices=("success", "failure", "sigint"))
    fixture = subparsers.add_parser(
        "fixture-create", help="create the deterministic Synthetic Fixture v1 without restore"
    )
    fixture.add_argument("--contract", required=True, type=Path)
    fixture.add_argument("--output", required=True, type=Path)
    restore = subparsers.add_parser(
        "restore", help="restore and verify Synthetic Fixture v1 in a disposable stack"
    )
    restore.add_argument("--contract", required=True, type=Path)
    restore.add_argument("--dump", required=True, type=Path)
    restore.add_argument("--media", required=True, type=Path)
    restore.add_argument("--output", required=True, type=Path)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    if args.command == "safety-noop":
        try:
            harness = SafetyHarness(
                args.input_root,
                args.output,
                args.scenario,
                emit=lambda line: print(line, flush=True),
            )
        except (OSError, ValueError) as exc:
            print(f"SAFETY_NOOP_INPUT_ERROR={type(exc).__name__}", file=sys.stderr)
            return 2
        print(f"RUN_ID={harness.run_id}", flush=True)
        outcome = harness.run()
        print(f"OVERALL_STATUS={outcome.status}", flush=True)
        return outcome.exit_code
    if args.command == "fixture-create":
        try:
            generator = FixtureGenerator(args.contract, args.output)
        except ContractError as exc:
            print(f"FIXTURE_INPUT_ERROR={exc.reason_code}", file=sys.stderr)
            return 1
        except (FixtureFailure, OSError, ValueError) as exc:
            print(f"FIXTURE_INPUT_ERROR={type(exc).__name__}", file=sys.stderr)
            return 1
        print(f"RUN_ID={generator.run_id}", flush=True)
        try:
            outcome = generator.run()
        except (EvidenceUnavailable, OSError) as exc:
            print(f"FIXTURE_EVIDENCE_ERROR={type(exc).__name__}", file=sys.stderr)
            return 2
        print(f"OVERALL_STATUS={outcome.status}", flush=True)
        return outcome.exit_code
    if args.command == "restore":
        try:
            restore = RestoreRun(args.contract, args.dump, args.media, args.output)
        except ContractError as exc:
            print(f"RESTORE_INPUT_ERROR={exc.reason_code}", file=sys.stderr)
            return 1
        except (RestoreInputError, OSError, ValueError) as exc:
            print(f"RESTORE_INPUT_ERROR={type(exc).__name__}", file=sys.stderr)
            return 1
        print(f"RUN_ID={restore.run_id}", flush=True)
        try:
            outcome = restore.run()
        except (EvidenceUnavailable, OSError) as exc:
            print(f"RESTORE_EVIDENCE_ERROR={type(exc).__name__}", file=sys.stderr)
            return 2
        print(f"OVERALL_STATUS={outcome.status}", flush=True)
        return outcome.exit_code
    raise AssertionError(f"unhandled command: {args.command}")

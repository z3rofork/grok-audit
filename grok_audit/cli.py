"""Command-line interface for grok-audit."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from .grok_client import DEFAULT_MODEL, GrokAPIError, GrokClient
from .report import merge_findings, render_json, render_markdown
from .static_checks import run_all


def _read_contract(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except OSError as e:
        print(f"error: cannot read {path}: {e}", file=sys.stderr)
        raise SystemExit(2) from e


def cmd_audit(args: argparse.Namespace) -> int:
    if args.demo:
        path = Path(__file__).resolve().parent.parent / "examples" / "vulnerable_bank.sol"
    elif args.path:
        path = Path(args.path)
    else:
        print("error: give a contract path or use --demo", file=sys.stderr)
        return 2

    source = _read_contract(path)
    static_findings = run_all(source)

    api_key = args.api_key or os.environ.get("XAI_API_KEY")
    model = args.model or os.environ.get("GROK_MODEL") or DEFAULT_MODEL
    ai_findings: list = []
    ai_used = False
    ai_error: str | None = None

    if api_key and not args.no_ai:
        try:
            ai_findings, _raw = GrokClient(api_key, model).audit(
                source, path.name, static_findings)
            ai_used = True
        except GrokAPIError as e:
            ai_error = str(e)
            print(f"warning: Grok review failed ({e}); "
                  "continuing with static results only.", file=sys.stderr)
    elif not api_key and not args.no_ai:
        print("note: XAI_API_KEY not set — running static checks only.",
              file=sys.stderr)

    findings = merge_findings(static_findings, ai_findings)
    text = (render_json(path.name, findings, ai_used, ai_error)
            if args.json else
            render_markdown(path.name, findings, ai_used, ai_error))

    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"report written to {args.output}")
    else:
        print(text)
    return 1 if any(f.severity == "High" for f in findings) else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="grok-audit",
        description="AI-assisted smart contract security auditor (Grok + static checks).",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    audit = sub.add_parser("audit", help="Audit a Solidity contract.")
    audit.add_argument("path", nargs="?", help="Solidity file to audit")
    audit.add_argument("--model", default=None,
                       help=f"Grok model id (default: {DEFAULT_MODEL}, or $GROK_MODEL)")
    audit.add_argument("--api-key", default=None,
                       help="xAI API key (default: $XAI_API_KEY)")
    audit.add_argument("--json", action="store_true", help="Print report as JSON")
    audit.add_argument("--output", default=None,
                       help="Write the report to FILE instead of stdout")
    audit.add_argument("--no-ai", action="store_true",
                       help="Static checks only, even if a key is set")
    audit.add_argument("--demo", action="store_true",
                       help="Audit the bundled vulnerable example contract")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "audit":
        return cmd_audit(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

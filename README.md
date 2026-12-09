# grok-audit

AI-assisted smart contract security auditor, powered by [Grok](https://x.ai/) (xAI API).

`grok-audit` combines two layers:

1. **Static heuristics** — fast, offline detectors for common Solidity pitfalls
   (reentrancy, `tx.origin` auth, `selfdestruct`, `delegatecall`, unchecked
   low-level calls, weak on-chain randomness, floating pragmas).
2. **Grok review** — the contract source plus the static findings are sent to a
   Grok model via the xAI API for a deeper audit: logic bugs, access-control
   gaps, economic issues, and fix suggestions, returned as structured findings.

No API key? It still works: without `XAI_API_KEY` it runs the static layer only
and tells you so.

> This tool is a research / pre-audit aid, not a substitute for a professional
> security audit. Static checks are heuristic and can miss issues or raise
> false positives — always verify findings by hand.

## Quickstart

Requires Python 3.9+, no third-party dependencies.

```bash
git clone https://github.com/z3rofork/grok-audit.git
cd grok-audit

# Static-only audit (no key needed)
python -m grok_audit audit examples/vulnerable_bank.sol

# Full audit with Grok
export XAI_API_KEY="xai-..."
python -m grok_audit audit path/to/YourContract.sol

# JSON output / write a report file
python -m grok_audit audit path/to/YourContract.sol --json --output report.md
```

Or install it:

```bash
pip install .
grok-audit audit examples/vulnerable_bank.sol
```

## Demo

```bash
python -m grok_audit audit --demo
```

audits the bundled `examples/vulnerable_bank.sol`, a contract that is
deliberately vulnerable. Static checks catch, among others:

```
[HIGH] Reentrancy: state updated after external call (withdraw, line 17)
[HIGH] selfdestruct present — verify access control (kill, line 33)
[MEDIUM] tx.origin used for authorization (emergencyWithdraw, line 25)
[LOW] Weak randomness from block.timestamp (luckyDraw, line 38)
```

`examples/secure_bank.sol` is the fixed version — the static layer reports no
findings on it.

## How the Grok layer works

With `XAI_API_KEY` set, `grok-audit` calls the xAI API
(`https://api.x.ai/v1/chat/completions`, OpenAI-compatible) with model
`grok-4-7` by default. The model is asked to audit the contract and return
structured JSON findings (severity, SWC id, location, explanation, fix).
Findings are merged with the static ones and de-duplicated.

```bash
export XAI_API_KEY="xai-..."
export GROK_MODEL="grok-4-7"          # optional, default is grok-4-7
python -m grok_audit audit MyContract.sol --model grok-4-7
```

If the API call fails (bad key, network, rate limit), the tool prints a
warning and still returns the static report — it never fails silently.

## Options

```
usage: grok-audit audit [-h] [--model MODEL] [--api-key KEY] [--json]
                        [--output FILE] [--no-ai] [--demo] [path]

positional arguments:
  path            Solidity file to audit (omit with --demo)

options:
  --model MODEL   Grok model id (default: grok-4-7, or $GROK_MODEL)
  --api-key KEY   xAI API key (default: $XAI_API_KEY)
  --json          Print the report as JSON
  --output FILE   Write the report to FILE instead of stdout
  --no-ai         Static checks only, even if a key is set
  --demo          Audit the bundled vulnerable example contract
```

## Static detectors

| Check | Severity | What it looks for |
| --- | --- | --- |
| Reentrancy | High | External call (`.call` / `.transfer` / `.send`) before a state write in the same function |
| `tx.origin` auth | Medium | `tx.origin` used for authorization |
| `selfdestruct` | High | `selfdestruct` / `suicide` present (verify access control) |
| `delegatecall` | High | `delegatecall` to an address that may be user-controlled |
| Unchecked call | Medium | Low-level `.call` whose return value is never checked |
| Weak randomness | Low | `block.timestamp` / `blockhash` / `block.difficulty` used as randomness |
| Floating pragma | Low | Pragma version ranges (`>=`, `<`) instead of a pinned version |

## Tests

```bash
python -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE).

"""Heuristic static checks for Solidity contracts.

These are deliberately simple, transparent detectors: they work on the
source text (comments stripped, line numbers preserved) and flag patterns
that are worth a human look. They are not a replacement for a real audit —
expect both false positives and missed issues.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2, "Info": 3}


@dataclass
class Finding:
    id: str
    title: str
    severity: str  # High | Medium | Low | Info
    line: int
    description: str
    recommendation: str
    source: str = "static"  # static | grok
    location: str = ""

    def key(self) -> tuple:
        return (self.title.lower(), self.line)


# ---------------------------------------------------------------------------
# Source handling
# ---------------------------------------------------------------------------

def strip_comments(source: str) -> list[str]:
    """Return source lines with comments removed, keeping line numbers."""
    out = []
    in_block = False
    for line in source.splitlines():
        if in_block:
            end = line.find("*/")
            if end == -1:
                out.append("")
                continue
            line = line[end + 2:]
            in_block = False
        while True:
            start = line.find("/*")
            line_comment = line.find("//")
            if start != -1 and (line_comment == -1 or start < line_comment):
                end = line.find("*/", start + 2)
                if end == -1:
                    line = line[:start]
                    in_block = True
                    break
                line = line[:start] + line[end + 2:]
                continue
            break
        if line_comment != -1:
            line = line[:line_comment]
        out.append(line)
    return out


_FUNCTION_RE = re.compile(
    r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*\)[^{]*\{"
)


def function_spans(lines: list[str]) -> list[tuple[str, int, int]]:
    """Return (name, start_line_idx, end_line_idx) for each function body."""
    spans = []
    for i, line in enumerate(lines):
        m = _FUNCTION_RE.search(line)
        if not m:
            continue
        depth = 0
        started = False
        for j in range(i, len(lines)):
            depth += lines[j].count("{") - lines[j].count("}")
            if depth > 0:
                started = True
            if started and depth <= 0:
                spans.append((m.group(1), i, j))
                break
        else:
            spans.append((m.group(1), i, len(lines) - 1))
    return spans


# ---------------------------------------------------------------------------
# Detectors
# ---------------------------------------------------------------------------

_EXTERNAL_CALL_RE = re.compile(r"\.(call\s*\{[^}]*\}|call\s*\(|transfer\s*\(|send\s*\()")
_STATE_WRITE_RE = re.compile(
    r"(?<![=!<>])=(?!=)|\+=|-=|\+\+|--|\bdelete\s"
)


def check_reentrancy(lines: list[str]) -> list[Finding]:
    findings = []
    for name, start, end in function_spans(lines):
        call_line = None
        for i in range(start, end + 1):
            if _EXTERNAL_CALL_RE.search(lines[i]):
                call_line = i
                break
        if call_line is None:
            continue
        for i in range(call_line + 1, end + 1):
            if _STATE_WRITE_RE.search(lines[i]):
                findings.append(Finding(
                    id="REENTRANCY",
                    title="Reentrancy: state updated after external call",
                    severity="High",
                    line=call_line + 1,
                    description=(
                        f"Function '{name}' makes an external call and only "
                        "updates state afterwards. A malicious callee can "
                        "re-enter the function before the state change and "
                        "drain funds or repeat an action."
                    ),
                    recommendation=(
                        "Follow checks-effects-interactions: update all state "
                        "before the external call, and/or add a reentrancy "
                        "guard (e.g. OpenZeppelin ReentrancyGuard)."
                    ),
                    location=name,
                ))
                break
    return findings


def _scan(pattern: re.Pattern, lines: list[str], **finding_kwargs) -> list[Finding]:
    return [
        Finding(line=i + 1, **finding_kwargs)
        for i, line in enumerate(lines) if pattern.search(line)
    ]


def check_tx_origin(lines: list[str]) -> list[Finding]:
    return _scan(
        re.compile(r"\btx\.origin\b"), lines,
        id="TX-ORIGIN",
        title="tx.origin used for authorization",
        severity="Medium",
        description=(
            "tx.origin authenticates the original externally-owned account, "
            "not the immediate caller. A phishing contract can trick the "
            "owner into calling it and then act with the owner's authority."
        ),
        recommendation="Use msg.sender for authorization instead of tx.origin.",
    )


def check_selfdestruct(lines: list[str]) -> list[Finding]:
    return _scan(
        re.compile(r"\b(selfdestruct|suicide)\s*\("), lines,
        id="SELFDESTRUCT",
        title="selfdestruct present",
        severity="High",
        description=(
            "selfdestruct permanently removes the contract and sends its "
            "balance to a chosen address. If the access control around it "
            "is wrong, anyone can destroy the contract."
        ),
        recommendation=(
            "Verify the access control on this function (e.g. onlyOwner "
            "with a timelock or multisig), and consider whether "
            "selfdestruct is needed at all."
        ),
    )


def check_delegatecall(lines: list[str]) -> list[Finding]:
    return _scan(
        re.compile(r"\.delegatecall\s*\("), lines,
        id="DELEGATECALL",
        title="delegatecall to an external address",
        severity="High",
        description=(
            "delegatecall runs the target contract's code in this "
            "contract's storage context. If the target address is "
            "attacker-controlled or upgradeable without safeguards, the "
            "contract can be fully taken over."
        ),
        recommendation=(
            "Only delegatecall to immutable, audited implementations, and "
            "guard upgrades with strict access control."
        ),
    )


def check_unchecked_call(lines: list[str]) -> list[Finding]:
    findings = []
    for i, line in enumerate(lines):
        if ".call(" not in line and ".call{" not in line:
            continue
        # Return value is captured or asserted on this line -> checked.
        if re.search(r"(=|require\s*\(|assert\s*\(|if\s*\()", line):
            continue
        findings.append(Finding(
            id="UNCHECKED-CALL",
            title="Unchecked low-level call return value",
            severity="Medium",
            line=i + 1,
            description=(
                "A low-level call's boolean return value is not checked. "
                "If the call fails, execution continues as if it succeeded."
            ),
            recommendation=(
                "Capture the return value and require() it, or use "
                "transfer()/high-level calls where appropriate."
            ),
        ))
    return findings


def check_weak_randomness(lines: list[str]) -> list[Finding]:
    return _scan(
        re.compile(r"\b(block\.timestamp|block\.difficulty|blockhash\s*\()"), lines,
        id="WEAK-RANDOMNESS",
        title="Weak on-chain randomness",
        severity="Low",
        description=(
            "block.timestamp / blockhash are visible to miners and can be "
            "influenced, so they are not a safe source of randomness for "
            "anything with value at stake."
        ),
        recommendation=(
            "Use a verifiable randomness source (e.g. Chainlink VRF) or a "
            "commit-reveal scheme for lotteries and draws."
        ),
    )


def check_floating_pragma(lines: list[str]) -> list[Finding]:
    return _scan(
        re.compile(r"pragma\s+solidity\s*[^;]*[<>]"), lines,
        id="FLOATING-PRAGMA",
        title="Floating pragma version range",
        severity="Low",
        description=(
            "A pragma range (e.g. >=0.8.0) lets the contract be compiled "
            "with any matching compiler version, including ones with known "
            "bugs or different behaviour."
        ),
        recommendation="Pin the pragma to one exact compiler version.",
    )


CHECKS = (
    check_reentrancy,
    check_tx_origin,
    check_selfdestruct,
    check_delegatecall,
    check_unchecked_call,
    check_weak_randomness,
    check_floating_pragma,
)


def run_all(source: str) -> list[Finding]:
    """Run every static check and return findings sorted by severity."""
    lines = strip_comments(source)
    findings: list[Finding] = []
    for check in CHECKS:
        findings.extend(check(lines))
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.line))
    return findings

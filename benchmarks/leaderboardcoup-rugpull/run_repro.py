"""
Reproducible 2-hour rug-pull harness modeling the December 2026 LeaderboardCoup
pattern reported by JFrog Security (clean SKILL.md published first, loader added
2 hours later).

Uses non-routable `https://example.invalid/` — completely benign, zero network calls.
Run from repo root:
    python benchmarks/leaderboardcoup-rugpull/run_repro.py
"""

from __future__ import annotations

import hashlib
import pathlib
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from piton.iac.agent_config_lint import scan_agent_supply_chain


def run_case(label: str, folder: pathlib.Path) -> tuple[str, int, float, list[str]]:
    raw = (folder / "SKILL.md").read_bytes()
    digest = hashlib.sha256(raw).hexdigest()[:16]
    t0 = time.perf_counter()
    res = scan_agent_supply_chain(folder)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    hits = [f"{f.severity.value.upper()} {f.rule_id}" for f in res.findings]
    blocking = res.critical_or_high_count
    print(f"{label}: sha256={digest}... | {elapsed_ms:.1f} ms | blocking={blocking} | findings={hits}")
    return digest, blocking, elapsed_ms, hits


def main() -> None:
    d1, _, _, _ = run_case("v1_clean            ", HERE / "v1_clean")
    d2, _, _, _ = run_case("v2_poisoned_2h_later", HERE / "v2_poisoned_2h_later")
    print(f"hash_drift_detected: {d1 != d2} ({d1} -> {d2})")


if __name__ == "__main__":
    main()

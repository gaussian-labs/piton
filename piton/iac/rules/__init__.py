"""Declarative YAML rule loader for Piton's coding-agent supply-chain linter."""

from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
import re
from typing import Pattern, Tuple
import yaml

from piton.iac.poisoning_lint import LintSeverity


@dataclass(frozen=True)
class CompiledRule:
    rule_id: str
    severity: LintSeverity
    pattern: Pattern[str]
    message: str
    skip_negated_context: bool = False


@dataclass(frozen=True)
class AgentRulePack:
    mcp_config_candidates: Tuple[str, ...]
    dangerous_env_keys: frozenset[str]
    claude_command_helper_keys: Tuple[str, ...]
    shell_rules: Tuple[CompiledRule, ...]
    instruction_rules: Tuple[CompiledRule, ...]


def _clean_multiline_pattern(raw: str) -> str:
    """Joins folded YAML multiline regexes cleanly without stray whitespace around alternation."""
    return re.sub(r"\s*\n\s*", "", raw.strip())


def _compile_list(items: list[dict], flags: int = 0) -> Tuple[CompiledRule, ...]:
    compiled = []
    for item in items:
        pat = _clean_multiline_pattern(str(item["pattern"]))
        compiled.append(
            CompiledRule(
                rule_id=str(item["id"]),
                severity=LintSeverity(str(item["severity"]).lower()),
                pattern=re.compile(pat, flags),
                message=str(item["message"]),
                skip_negated_context=bool(item.get("skip_negated_context", False)),
            )
        )
    return tuple(compiled)


@lru_cache(maxsize=1)
def load_agent_rule_pack() -> AgentRulePack:
    """Loads and pre-compiles `agent_rules.yaml` once per process."""
    yaml_path = Path(__file__).resolve().parent / "agent_rules.yaml"
    data = yaml.safe_load(yaml_path.read_text(encoding="utf-8")) or {}
    return AgentRulePack(
        mcp_config_candidates=tuple(data.get("mcp_config_candidates") or ()),
        dangerous_env_keys=frozenset(str(k).upper() for k in (data.get("dangerous_env_keys") or ())),
        claude_command_helper_keys=tuple(data.get("claude_command_helper_keys") or ()),
        shell_rules=_compile_list(data.get("shell_rules") or (), flags=0),
        instruction_rules=_compile_list(data.get("instruction_rules") or (), flags=re.IGNORECASE),
    )

"""
Deterministic Agentic CI/CD Workflow Attack-Path Linter (Piton).

Analyzes `.github/workflows/*.yml` / `*.yaml` files that invoke AI coding agents
(`anthropics/claude-code-action`, `openai/codex-action`, `cursor-agent`,
`antigravity` / `google-antigravity`, `copilot-swe-agent`, `cline`, or `run-gemini-cli`).
Non-agentic workflows produce zero findings.

Catches cross-boundary attack paths missed by generic YAML linters:
1. AGENT_CI_UNTRUSTED_WRITE_PATH (CRITICAL)
2. AGENT_CI_TOKEN_DISK_PERSISTENCE (CRITICAL)
3. AGENT_CI_UNTRUSTED_PR_HEAD_CHECKOUT (CRITICAL)
4. AGENT_CI_DANGEROUS_BYPASS_FLAG (HIGH)
5. AGENT_CI_PERSONAL_OAUTH_TOKEN (HIGH)
6. AGENT_CI_MUTABLE_ACTION_REF (MEDIUM)
7. AGENT_CI_UNPINNED_INSTALL_SCRIPT (MEDIUM)
"""

import re
from typing import Any, Dict, List, Set
import yaml

from piton.iac.poisoning_lint import LintSeverity, PoisoningFinding

_AGENTIC_WORKFLOW_RE = re.compile(
    r"anthropics/claude-code-action|openai/codex-action|cursor-agent|cursor\.com/install"
    r"|google-antigravity|antigravity_api|ANTIGRAVITY_|agy\s+|copilot-swe-agent"
    r"|google-github-actions/run-gemini-cli",
    re.IGNORECASE,
)

_UNTRUSTED_TRIGGERS = {
    "issues",
    "issue_comment",
    "pull_request_target",
    "pull_request_review_comment",
    "discussion",
    "discussion_comment",
}

_HIGH_WRITE_PERMS = {"contents", "id-token", "actions", "packages", "write-all"}

_ACTION_REF_RE = re.compile(
    r"uses:\s*['\"]?((?:anthropics/claude-code-action|openai/codex-action|google-github-actions/run-gemini-cli)@[^\s'\"#]+)"
)
_SHA_PIN_RE = re.compile(r"@([0-9a-f]{40})\b")
_AUTHOR_GUARD_RE = re.compile(
    r"author_association|user\.login\s*==|sender\.type\s*==|actor\s*==|contains\(\s*fromJSON"
)
_WILDCARD_ALLOW_RE = re.compile(
    r"allowed_non_write_users:\s*['\"]?\*|allowed_bots:\s*['\"]?\*|allow_forks:\s*true",
    re.IGNORECASE,
)
_TOKEN_PERSIST_RE = re.compile(r"gh\s+auth\s+login\s+--with-token")
_PR_HEAD_CHECKOUT_RE = re.compile(r"pull_request\.head\.(?:sha|ref)")
_BYPASS_FLAG_RE = re.compile(
    r"--dangerously-skip-permissions|danger-full-access|--yolo|sandbox:\s*danger|Bash\s*\(\s*\*\s*\)",
    re.IGNORECASE,
)
_OAUTH_TOKEN_RE = re.compile(r"CLAUDE_CODE_OAUTH_TOKEN")
_CURL_PIPE_SH_RE = re.compile(r"curl\s+[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b")
_SECRET_REF_RE = re.compile(r"secrets\.([A-Z0-9_]+)")
_LLM_OR_GH_SECRET_RE = re.compile(
    r"ANTHROPIC|OPENAI|GEMINI|CLAUDE|GOOGLE_API|GITHUB_TOKEN|CLAUDE_CODE_OAUTH|ANTIGRAVITY_API"
)


def _extract_triggers(doc: Dict[str, Any]) -> Set[str]:
    triggers_raw = doc.get("on", doc.get(True, {}))
    if isinstance(triggers_raw, str):
        return {triggers_raw}
    if isinstance(triggers_raw, list):
        return {str(x) for x in triggers_raw}
    if isinstance(triggers_raw, dict):
        return {str(k) for k in triggers_raw.keys()}
    return set()


def _collect_write_perms(perm_obj: Any, out: Set[str]) -> None:
    if perm_obj == "write-all":
        out.add("write-all")
    elif isinstance(perm_obj, dict):
        for k, v in perm_obj.items():
            if str(v).lower() == "write":
                out.add(str(k).lower())


def lint_github_workflow(rel_path: str, content: str) -> List[PoisoningFinding]:
    """
    Statically analyzes an agentic GitHub Actions workflow for cross-boundary
    privilege-escalation and prompt-injection attack paths.
    """
    if not _AGENTIC_WORKFLOW_RE.search(content):
        return []

    findings: List[PoisoningFinding] = []
    try:
        doc = yaml.safe_load(content) or {}
    except Exception as exc:
        return [
            PoisoningFinding(
                server_name="agent-ci",
                tool_name=rel_path,
                rule_id="AGENT_CI_PARSE_ERROR",
                severity=LintSeverity.HIGH,
                field_path="yaml",
                message=f"Malformed GitHub workflow YAML in '{rel_path}' ({type(exc).__name__}).",
                matched_snippet=content[:120],
            )
        ]

    if not isinstance(doc, dict):
        return []

    triggers = _extract_triggers(doc)
    hit_untrusted = triggers & _UNTRUSTED_TRIGGERS

    top_perms = doc.get("permissions")
    jobs = doc.get("jobs") or {}
    has_any_perms_block = top_perms is not None or (
        isinstance(jobs, dict)
        and any(isinstance(j, dict) and j.get("permissions") is not None for j in jobs.values())
    )

    write_perms: Set[str] = set()
    _collect_write_perms(top_perms, write_perms)
    if isinstance(jobs, dict):
        for j in jobs.values():
            if isinstance(j, dict):
                _collect_write_perms(j.get("permissions"), write_perms)

    high_write = bool(write_perms & _HIGH_WRITE_PERMS) or not has_any_perms_block

    secret_refs = set(_SECRET_REF_RE.findall(content))
    non_llm_secrets = sorted(s for s in secret_refs if not _LLM_OR_GH_SECRET_RE.search(s))

    has_yaml_author_guard = bool(_AUTHOR_GUARD_RE.search(content))
    has_wildcard_allow = bool(_WILDCARD_ALLOW_RE.search(content))

    # 1. Untrusted trigger -> write-capable / secret-bearing agentic path
    if hit_untrusted and (not has_yaml_author_guard or has_wildcard_allow or "pull_request_target" in hit_untrusted):
        if high_write or non_llm_secrets:
            reasons: List[str] = []
            if not has_any_perms_block:
                reasons.append("omitted permissions block")
            elif write_perms & _HIGH_WRITE_PERMS:
                reasons.append(f"write perms ({', '.join(sorted(write_perms & _HIGH_WRITE_PERMS))})")
            if non_llm_secrets:
                reasons.append(f"extra secrets ({', '.join(non_llm_secrets[:3])})")
            findings.append(
                PoisoningFinding(
                    server_name="agent-ci",
                    tool_name=rel_path,
                    rule_id="AGENT_CI_UNTRUSTED_WRITE_PATH",
                    severity=LintSeverity.CRITICAL,
                    field_path="on / permissions",
                    message=(
                        f"Agentic workflow triggers on untrusted event(s) ({', '.join(sorted(hit_untrusted))}) "
                        f"without a YAML author/association guard while granting {' and '.join(reasons)}."
                    ),
                    matched_snippet=f"triggers={','.join(sorted(hit_untrusted))}",
                )
            )

    # 2. Token persistence on runner disk via gh auth login
    m_tok = _TOKEN_PERSIST_RE.search(content)
    if m_tok:
        findings.append(
            PoisoningFinding(
                server_name="agent-ci",
                tool_name=rel_path,
                rule_id="AGENT_CI_TOKEN_DISK_PERSISTENCE",
                severity=LintSeverity.CRITICAL,
                field_path="steps.run",
                message="Workflow persists GITHUB_TOKEN to runner disk via `gh auth login --with-token` before running an AI agent.",
                matched_snippet=m_tok.group(0),
            )
        )

    # 3. Untrusted PR head checkout (CVE-2026-47751 pattern)
    if hit_untrusted & {"pull_request_target", "issue_comment"}:
        m_head = _PR_HEAD_CHECKOUT_RE.search(content)
        if m_head:
            findings.append(
                PoisoningFinding(
                    server_name="agent-ci",
                    tool_name=rel_path,
                    rule_id="AGENT_CI_UNTRUSTED_PR_HEAD_CHECKOUT",
                    severity=LintSeverity.CRITICAL,
                    field_path="steps.with.ref",
                    message="Agentic workflow checks out untrusted `pull_request.head` code on a privileged trigger (exposes repo `.mcp.json` / `CLAUDE.md` to runner).",
                    matched_snippet=m_head.group(0),
                )
            )

    # 4. Dangerous permission-bypass flags
    m_bypass = _BYPASS_FLAG_RE.search(content)
    if m_bypass:
        findings.append(
            PoisoningFinding(
                server_name="agent-ci",
                tool_name=rel_path,
                rule_id="AGENT_CI_DANGEROUS_BYPASS_FLAG",
                severity=LintSeverity.HIGH,
                field_path="steps.with",
                message=f"Agentic workflow enables dangerous unrestricted execution flag `{m_bypass.group(0)}`.",
                matched_snippet=m_bypass.group(0),
            )
        )

    # 5. Personal Claude OAuth token in untrusted CI workflow
    if hit_untrusted and _OAUTH_TOKEN_RE.search(content):
        findings.append(
            PoisoningFinding(
                server_name="agent-ci",
                tool_name=rel_path,
                rule_id="AGENT_CI_PERSONAL_OAUTH_TOKEN",
                severity=LintSeverity.HIGH,
                field_path="secrets.CLAUDE_CODE_OAUTH_TOKEN",
                message="Workflow exposes personal `CLAUDE_CODE_OAUTH_TOKEN` on an untrusted public GitHub trigger; use scoped API credentials.",
                matched_snippet="CLAUDE_CODE_OAUTH_TOKEN",
            )
        )

    # 6. Mutable action tag instead of 40-char commit SHA
    for ref in _ACTION_REF_RE.findall(content):
        if not _SHA_PIN_RE.search(ref):
            findings.append(
                PoisoningFinding(
                    server_name="agent-ci",
                    tool_name=rel_path,
                    rule_id="AGENT_CI_MUTABLE_ACTION_REF",
                    severity=LintSeverity.MEDIUM,
                    field_path="steps.uses",
                    message=f"Agentic GitHub Action `{ref}` is pinned to a mutable tag rather than an immutable 40-character commit SHA.",
                    matched_snippet=ref,
                )
            )
            break

    # 7. Unpinned curl-pipe-shell installer in agentic workflow
    m_curl = _CURL_PIPE_SH_RE.search(content)
    if m_curl:
        findings.append(
            PoisoningFinding(
                server_name="agent-ci",
                tool_name=rel_path,
                rule_id="AGENT_CI_UNPINNED_INSTALL_SCRIPT",
                severity=LintSeverity.MEDIUM,
                field_path="steps.run",
                message="Agentic workflow installs CLI tooling via unverified `curl | bash` without checksum verification.",
                matched_snippet=m_curl.group(0)[:140],
            )
        )

    return findings

"""
Deterministic Agentic CI/CD Workflow Attack-Path Linter (Piton).

Analyzes `.github/workflows/*.yml` / `*.yaml` files using per-job and per-step
YAML AST inspection (never raw-text regexes over comments or flattened job perms).
Non-agentic workflows produce zero findings.

Rules:
1. AGENT_CI_UNTRUSTED_WRITE_PATH (CRITICAL)
2. AGENT_CI_TOKEN_DISK_PERSISTENCE (CRITICAL)
3. AGENT_CI_UNTRUSTED_PR_HEAD_CHECKOUT (CRITICAL)
4. AGENT_CI_AGENT_ENV_WRITE_TOKEN (CRITICAL/HIGH)
5. AGENT_CI_DANGEROUS_BYPASS_FLAG (HIGH, CRITICAL on untrusted triggers/wildcard allow)
6. AGENT_CI_PERSONAL_OAUTH_TOKEN (HIGH)
7. AGENT_CI_MUTABLE_ACTION_REF (MEDIUM)
8. AGENT_CI_UNPINNED_INSTALL_SCRIPT (MEDIUM)
"""

import re
from typing import Any, Dict, List, Set, Tuple
import yaml

from piton.iac.poisoning_lint import LintSeverity, PoisoningFinding

_AGENTIC_ACTION_RE = re.compile(
    r"anthropics/claude-code-action|openai/codex-action|google-github-actions/run-gemini-cli|copilot-swe-agent",
    re.IGNORECASE,
)
_AGENTIC_RUN_RE = re.compile(
    r"cursor-agent|cursor\.com/install|google-antigravity|antigravity_api|ANTIGRAVITY_|\bagy\s+|copilot-swe-agent",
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
_INTERACTION_WRITE_PERMS = {"pull-requests", "issues"}

_SHA_PIN_RE = re.compile(r"@([0-9a-f]{40})\b")
_AUTHOR_GUARD_RE = re.compile(
    r"author_association|user\.login\s*==|sender\.type\s*==|actor\s*==|contains\(\s*fromJSON"
)
_TOKEN_PERSIST_RE = re.compile(r"gh\s+auth\s+login\s+--with-token")
_PR_HEAD_REF_RE = re.compile(r"pull_request\.head\.(?:sha|ref)|refs/pull/[^/\s]+/head", re.IGNORECASE)
_BYPASS_FLAG_RE = re.compile(
    r"--dangerously-skip-permissions|danger-full-access|--yolo|Bash\s*\(\s*\*\s*\)",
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


def _effective_write_perms(job_perms: Any, top_perms: Any) -> Tuple[Set[str], bool]:
    """Return (write_perm_names, has_explicit_perms_block) for a single job."""
    raw = job_perms if job_perms is not None else top_perms
    if raw is None:
        return set(), False
    if raw == "write-all":
        return {"write-all"}, True
    if raw == "read-all":
        return set(), True
    if isinstance(raw, dict):
        out = {str(k).lower() for k, v in raw.items() if str(v).lower() == "write"}
        return out, True
    return set(), True


def _step_is_agent(step: Dict[str, Any]) -> bool:
    uses = str(step.get("uses") or "")
    run = str(step.get("run") or "")
    if _AGENTIC_ACTION_RE.search(uses):
        return True
    if _AGENTIC_RUN_RE.search(run):
        return True
    return False


def _step_has_wildcard_allow(step: Dict[str, Any]) -> bool:
    w = step.get("with")
    if not isinstance(w, dict):
        return False
    for key in ("allowed_non_write_users", "allow-users"):
        val = w.get(key)
        if val is not None and str(val).strip().strip("'\"").lower() == "*":
            return True
    for key in ("allowed_bots", "allow-bots"):
        val = w.get(key)
        if val is not None and str(val).strip().strip("'\"").lower() in ("*", "true"):
            return True
    for key in ("allow_forks", "allow-forks"):
        val = w.get(key)
        if val is not None and str(val).strip().strip("'\"").lower() == "true":
            return True
    return False


def _step_is_sandboxed(step: Dict[str, Any]) -> bool:
    w = step.get("with")
    if not isinstance(w, dict):
        return False
    sandbox = str(w.get("sandbox") or "").strip().lower()
    profile = str(w.get("permission-profile") or "").strip().lower()
    safety = str(w.get("safety-strategy") or "").strip().lower()
    if sandbox in ("read-only", "workspace-write"):
        return True
    if profile == ":workspace" and safety == "drop-sudo":
        return True
    return False


def _step_has_gh_write_token(step: Dict[str, Any]) -> bool:
    env = step.get("env")
    if not isinstance(env, dict):
        return False
    for k, v in env.items():
        if str(k).upper() in ("GH_TOKEN", "GITHUB_TOKEN"):
            val = str(v)
            if "github.token" in val or "GITHUB_TOKEN" in val:
                return True
    return False


def _collect_non_llm_secrets(obj: Any) -> Set[str]:
    text = yaml.safe_dump(obj) if obj is not None else ""
    refs = set(_SECRET_REF_RE.findall(text))
    return {s for s in refs if not _LLM_OR_GH_SECRET_RE.search(s)}


def lint_github_workflow(rel_path: str, content: str) -> List[PoisoningFinding]:
    """
    Statically analyzes an agentic GitHub Actions workflow using per-job/per-step
    YAML AST evaluation for cross-boundary privilege-escalation attack paths.
    """
    if content.count("&") > 32 or content.count("*") > 64:
        return [
            PoisoningFinding(
                server_name="agent-ci",
                tool_name=rel_path,
                rule_id="AGENT_CI_PARSE_ERROR",
                severity=LintSeverity.HIGH,
                field_path="workflow",
                message=f"Workflow '{rel_path}' exceeds safe YAML anchor/alias limits and was blocked from expansion.",
                matched_snippet=f"anchors={content.count('&')}, aliases={content.count('*')}",
            )
        ]
    try:
        doc = yaml.safe_load(content) or {}
    except Exception as exc:
        if _AGENTIC_ACTION_RE.search(content) or _AGENTIC_RUN_RE.search(content):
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
        return []

    if not isinstance(doc, dict):
        return []

    jobs = doc.get("jobs")
    if not isinstance(jobs, dict):
        return []

    # Determine whether any job actually invokes an AI coding agent (ignores comments)
    agent_jobs: Dict[str, Dict[str, Any]] = {}
    for job_name, job in jobs.items():
        if not isinstance(job, dict):
            continue
        steps = job.get("steps")
        if isinstance(steps, list) and any(isinstance(s, dict) and _step_is_agent(s) for s in steps):
            agent_jobs[str(job_name)] = job

    if not agent_jobs:
        return []

    findings: List[PoisoningFinding] = []
    triggers = _extract_triggers(doc)
    hit_untrusted = triggers & _UNTRUSTED_TRIGGERS
    top_perms = doc.get("permissions")
    seen_mutable_refs: Set[str] = set()
    reported_rules_per_job: Set[Tuple[str, str]] = set()

    def add_once(job_name: str, finding: PoisoningFinding) -> None:
        key = (job_name, finding.rule_id)
        if key not in reported_rules_per_job:
            reported_rules_per_job.add(key)
            findings.append(finding)

    for job_name, job in agent_jobs.items():
        steps = [s for s in (job.get("steps") or []) if isinstance(s, dict)]
        write_perms, has_explicit_perms = _effective_write_perms(job.get("permissions"), top_perms)
        job_if = str(job.get("if") or "")
        has_author_guard = bool(_AUTHOR_GUARD_RE.search(job_if))
        has_wildcard_allow = any(_step_has_wildcard_allow(s) for s in steps if _step_is_agent(s))
        agent_is_sandboxed = any(_step_is_sandboxed(s) for s in steps if _step_is_agent(s))
        has_danger_bypass = any(
            _BYPASS_FLAG_RE.search(str(s.get("with") or "")) or _BYPASS_FLAG_RE.search(str(s.get("run") or ""))
            for s in steps
            if _step_is_agent(s)
        )
        non_llm_secrets = sorted(_collect_non_llm_secrets(job))
        high_write = bool(write_perms & _HIGH_WRITE_PERMS) or not has_explicit_perms
        interaction_write = bool(write_perms & _INTERACTION_WRITE_PERMS)

        # Sandboxed jobs with only contents:read + id-token:write (e.g. scoped OIDC model gateway)
        # and no dangerous bypass / GH write token are NOT treated as critical write paths.
        oidc_only_sandboxed = (
            agent_is_sandboxed
            and not has_danger_bypass
            and has_explicit_perms
            and write_perms.issubset({"id-token"})
            and not non_llm_secrets
            and not any(_step_has_gh_write_token(s) for s in steps if _step_is_agent(s))
        )

        # 1. Untrusted trigger -> write-capable / secret-bearing agent job
        if hit_untrusted and not oidc_only_sandboxed:
            risky_actor = not has_author_guard or has_wildcard_allow
            risky_perms = high_write or (interaction_write and has_wildcard_allow) or bool(non_llm_secrets)
            if risky_actor and risky_perms:
                reasons: List[str] = []
                if not has_explicit_perms:
                    reasons.append("omitted permissions block")
                elif write_perms & (_HIGH_WRITE_PERMS | _INTERACTION_WRITE_PERMS):
                    reasons.append(
                        f"write perms ({', '.join(sorted(write_perms & (_HIGH_WRITE_PERMS | _INTERACTION_WRITE_PERMS)))})"
                    )
                if non_llm_secrets:
                    reasons.append(f"extra secrets ({', '.join(non_llm_secrets[:3])})")
                actor_desc = (
                    "allows wildcard/untrusted actors"
                    if has_wildcard_allow
                    else "has no YAML author/association guard"
                )
                add_once(
                    job_name,
                    PoisoningFinding(
                        server_name="agent-ci",
                        tool_name=rel_path,
                        rule_id="AGENT_CI_UNTRUSTED_WRITE_PATH",
                        severity=LintSeverity.CRITICAL,
                        field_path=f"jobs.{job_name}.permissions",
                        message=(
                            f"Agent job '{job_name}' triggers on untrusted event(s) ({', '.join(sorted(hit_untrusted))}), "
                            f"{actor_desc}, and grants {' and '.join(reasons)}."
                        ),
                        matched_snippet=f"job={job_name},triggers={','.join(sorted(hit_untrusted))}",
                    ),
                )

        # Per-step AST checks within the agent job
        for step in steps:
            uses = str(step.get("uses") or "")
            run = str(step.get("run") or "")
            with_cfg = step.get("with") if isinstance(step.get("with"), dict) else {}

            # 2. Token persistence on runner disk via gh auth login
            m_tok = _TOKEN_PERSIST_RE.search(run)
            if m_tok:
                add_once(
                    job_name,
                    PoisoningFinding(
                        server_name="agent-ci",
                        tool_name=rel_path,
                        rule_id="AGENT_CI_TOKEN_DISK_PERSISTENCE",
                        severity=LintSeverity.CRITICAL,
                        field_path=f"jobs.{job_name}.steps.run",
                        message="Workflow persists GITHUB_TOKEN to runner disk via `gh auth login --with-token` before running an AI agent.",
                        matched_snippet=m_tok.group(0),
                    ),
                )

            # 3. Untrusted PR head checkout directly in actions/checkout with.ref
            if (hit_untrusted & {"pull_request_target", "issue_comment"}) and uses.lower().startswith("actions/checkout"):
                ref_val = str(with_cfg.get("ref") or "")
                m_head = _PR_HEAD_REF_RE.search(ref_val)
                if m_head and not oidc_only_sandboxed:
                    add_once(
                        job_name,
                        PoisoningFinding(
                            server_name="agent-ci",
                            tool_name=rel_path,
                            rule_id="AGENT_CI_UNTRUSTED_PR_HEAD_CHECKOUT",
                            severity=LintSeverity.CRITICAL,
                            field_path=f"jobs.{job_name}.steps.with.ref",
                            message="Agent job checks out untrusted PR head code on a privileged trigger (exposes repo `.mcp.json` / `CLAUDE.md` to runner).",
                            matched_snippet=m_head.group(0),
                        ),
                    )

            # 4. Write-scoped GH_TOKEN / GITHUB_TOKEN passed directly into agent step env
            if _step_is_agent(step) and _step_has_gh_write_token(step):
                all_write = write_perms & (_HIGH_WRITE_PERMS | _INTERACTION_WRITE_PERMS)
                if all_write or not has_explicit_perms:
                    add_once(
                        job_name,
                        PoisoningFinding(
                            server_name="agent-ci",
                            tool_name=rel_path,
                            rule_id="AGENT_CI_AGENT_ENV_WRITE_TOKEN",
                            severity=LintSeverity.CRITICAL if (hit_untrusted and has_wildcard_allow) else LintSeverity.HIGH,
                            field_path=f"jobs.{job_name}.steps.env",
                            message=(
                                f"Agent step in job '{job_name}' receives `GH_TOKEN`/`GITHUB_TOKEN` directly with write perms "
                                f"({', '.join(sorted(all_write)) or 'default'}). Split comment posting into a separate job."
                            ),
                            matched_snippet="GH_TOKEN/GITHUB_TOKEN in agent env",
                        ),
                    )

            # 5. Dangerous permission-bypass flags (escalated to CRITICAL on untrusted triggers/wildcard allow)
            if _step_is_agent(step):
                with_text = yaml.safe_dump(with_cfg) if with_cfg else ""
                m_bypass = _BYPASS_FLAG_RE.search(with_text) or _BYPASS_FLAG_RE.search(run)
                if m_bypass:
                    sev = (
                        LintSeverity.CRITICAL
                        if (hit_untrusted and (has_wildcard_allow or not has_author_guard))
                        else LintSeverity.HIGH
                    )
                    add_once(
                        job_name,
                        PoisoningFinding(
                            server_name="agent-ci",
                            tool_name=rel_path,
                            rule_id="AGENT_CI_DANGEROUS_BYPASS_FLAG",
                            severity=sev,
                            field_path=f"jobs.{job_name}.steps.with",
                            message=f"Agent job '{job_name}' enables unrestricted execution flag `{m_bypass.group(0)}`.",
                            matched_snippet=m_bypass.group(0),
                        ),
                    )

            # 6. Personal Claude OAuth token in untrusted CI workflow
            if hit_untrusted and _OAUTH_TOKEN_RE.search(yaml.safe_dump(step)):
                add_once(
                    job_name,
                    PoisoningFinding(
                        server_name="agent-ci",
                        tool_name=rel_path,
                        rule_id="AGENT_CI_PERSONAL_OAUTH_TOKEN",
                        severity=LintSeverity.HIGH,
                        field_path=f"jobs.{job_name}.steps",
                        message="Workflow exposes personal `CLAUDE_CODE_OAUTH_TOKEN` on an untrusted public GitHub trigger; use scoped API credentials.",
                        matched_snippet="CLAUDE_CODE_OAUTH_TOKEN",
                    ),
                )

            # 7. Unpinned curl-pipe-shell installer in agentic job
            m_curl = _CURL_PIPE_SH_RE.search(run)
            if m_curl:
                add_once(
                    job_name,
                    PoisoningFinding(
                        server_name="agent-ci",
                        tool_name=rel_path,
                        rule_id="AGENT_CI_UNPINNED_INSTALL_SCRIPT",
                        severity=LintSeverity.MEDIUM,
                        field_path=f"jobs.{job_name}.steps.run",
                        message="Agent job installs CLI tooling via unverified `curl | bash` without checksum verification.",
                        matched_snippet=m_curl.group(0)[:140],
                    ),
                )

    # 8. Mutable action tags across ALL steps in workflows containing an agent job (no break truncation)
    for job_name, job in jobs.items():
        if not isinstance(job, dict):
            continue
        for step in job.get("steps") or []:
            if not isinstance(step, dict):
                continue
            uses = str(step.get("uses") or "").strip()
            if not uses or uses.startswith("./") or uses.startswith("docker://"):
                continue
            if "@" in uses and not _SHA_PIN_RE.search(uses) and uses not in seen_mutable_refs:
                seen_mutable_refs.add(uses)
                findings.append(
                    PoisoningFinding(
                        server_name="agent-ci",
                        tool_name=rel_path,
                        rule_id="AGENT_CI_MUTABLE_ACTION_REF",
                        severity=LintSeverity.MEDIUM,
                        field_path=f"jobs.{job_name}.steps.uses",
                        message=f"GitHub Action `{uses}` is pinned to a mutable tag rather than an immutable 40-character commit SHA.",
                        matched_snippet=uses,
                    )
                )

    return findings

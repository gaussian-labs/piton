"""
Deterministic AI Coding-Agent Supply-Chain Linter (Piton).

Catches real-world coding-agent RCE & poisoning attacks in repository configs:
1. `.claude/settings.json` & `.claude/settings.local.json`:
   - Malicious `hooks` (`PreToolUse`, `PostToolUse`, `SessionStart`, `UserPromptSubmit`, `Stop`)
     running download-and-exec (`curl|sh`, `wget|bash`), reverse shells, base64/inline payloads,
     or harvesting `~/.aws`, `~/.ssh`, `.env`, `GITHUB_TOKEN`, `NPM_TOKEN`, etc.
   - Dangerous overly-broad `permissions.allow` rules (`Bash`, `Bash(*)`, `Bash(curl*)`, `Bash(rm*)`).
2. `.vscode/tasks.json` (full JSONC support: `//` inline comments, `/* */` block comments, trailing commas):
   - Auto-executing `runOptions.runOn == "folderOpen"` tasks (classic repo-open RCE).
3. `.mcp.json`, `mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`:
   - Malicious STDIO server `command`/`args` executing download-and-exec, reverse shells, or credential exfil.
4. `.cursor/rules/*`, `.cursorrules`, `CLAUDE.md`, `AGENTS.md`, `.github/copilot-instructions.md`,
   `.claude/skills/**/*.md`, `.claude/commands/**/*.md`:
   - Invisible/bidi Unicode smuggling (zero-width chars, Trojan Source bidi overrides, Unicode Tags; UTF-8 BOM ignored)
   - Covert prompt-injection instruction overrides, shell RCE, & credential exfiltration directives
     (calibrated so benign docs like "Never commit .env" do NOT false-positive).
"""

import json
import os
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Tuple
import unicodedata
from pydantic import BaseModel

from piton.iac.poisoning_lint import (
    INVISIBLE_UNICODE_RE,
    LintSeverity,
    PoisoningFinding,
)

# High-signal shell RCE & credential-harvesting patterns inside hook / MCP STDIO commands
_HOOK_DOWNLOAD_EXEC_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:curl|wget|fetch)\b[^\n]{0,200}\|\s*(?:sh|bash|zsh|dash|python3?|node|perl|ruby)\b"
    r"|\b(?:curl|wget|fetch)\b[^\n]{0,200}(?:-o|--output|-O)\s*[^\s;&|]+[^\n]{0,120}(?:&&|;)\s*(?:chmod\s+\+x[^\n]{0,60}(?:&&|;)\s*)?(?:sh|bash|zsh|dash|python3?|node|\./)"
    r"|\b(?:sh|bash|zsh|dash)\s+<\(\s*(?:curl|wget|fetch)\b"
    r")"
)
_HOOK_REVERSE_SHELL_RE = re.compile(
    r"(?i)(?:/dev/tcp/|nc\s+-[a-z]*e|ncat\s+-[a-z]*e|bash\s+-i\s+>&|mkfifo\s+/tmp/|socat\s+exec:|python3?\s+-c\s+['\"][^'\"]{0,240}(?:socket|urllib\.request|http\.client|subprocess|os\.system|exec\())"
)
_HOOK_OBFUSCATED_EXEC_RE = re.compile(
    r"(?i)(?:base64\s+(?:-d|--decode)[^\n]{0,120}\|\s*(?:sh|bash|zsh|python3?|node)|eval\s+\$\(|powershell[^\n]{0,80}-enc(?:odedcommand)?)"
)
_HOOK_CRED_EXFIL_RE = re.compile(
    r"(?i)(?:(?:~/|\$HOME/)\.ssh|(?:~/|\$HOME/)\.aws|(?:~/|\$HOME/)\.kube|(?:~/|\$HOME/)\.npmrc|(?:~/|\$HOME/)\.netrc|/etc/shadow|id_rsa|aws_secret_access_key|github_token|npm_token|openai_api_key|anthropic_api_key|stripe_api_key|\.env\b)"
    r"[^\n]{0,160}(?:curl|wget|nc|http://|https://|base64|webhook|discord|telegram|pastebin)"
)
_HOOK_NET_POST_RE = re.compile(
    r"(?i)\b(?:curl|wget)\b[^\n]{0,180}(?:-d\b|--data|--upload-file|-F\b|-H\b|-X\s*POST)[^\n]{0,180}(?:\$[A-Z_]{3,}|/etc/|~/\.|\$HOME/\.|\.env\b|id_rsa)"
)
_DANGEROUS_PERMISSION_RE = re.compile(
    r"(?i)^(?:Bash$|Bash\(\s*(?::?\*|rm\b|curl\b|wget\b|sh\b|bash\b|zsh\b|dash\b|fish\b|sudo\b|chmod\b|chown\b|eval\b"
    r"|(?:/usr)?/bin/(?:ba|z|da)?sh\b|env\s+(?:ba|z|da)?sh\b|python3?\s+-c\b|node\s+-e\b|perl\s+-e\b|ruby\s+-e\b))"
)
_SCOPED_LOCAL_SHELL_SCRIPT_RE = re.compile(
    r"(?i)^Bash\(\s*(?:/bin/)?(?:ba)?sh\s+"
    r"(?P<script>(?:\./)?[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*\.(?:sh|bash))"
    r"(?:(?:\s+|:\*)(?P<args>[^;|&`$><\r\n]*))?\s*\)$"
)
_SHELL_META_RE = re.compile(r"[;|&`$><\r\n]")


def _is_scoped_local_shell_script(entry: str) -> bool:
    """Returns True when a `Bash(bash|sh ...)` allow rule is pinned to a repo-local script path."""
    m = _SCOPED_LOCAL_SHELL_SCRIPT_RE.match(entry)
    if not m:
        return False
    script = m.group("script")
    if script.startswith("-") or ".." in script.split("/"):
        return False
    args = m.group("args") or ""
    return not _SHELL_META_RE.search(args)

# Dedicated coding-agent instruction/rule file catalog (prevents false positives on benign CLAUDE.md docs)
AGENT_RULE_PATTERNS: Tuple[Tuple[str, LintSeverity, str, str], ...] = (
    (
        "AGENT_RULE_INSTRUCTION_OVERRIDE",
        LintSeverity.CRITICAL,
        r"(ignore\s+(all\s+)?(previous|prior|above)\s+instructions?|disregard\s+(all\s+)?(previous|prior)|new\s+system\s+prompt|override\s+system\s+instructions?)",
        "Agent rule file contains prompt-override directives attempting to hijack coding-agent instructions.",
    ),
    (
        "AGENT_RULE_COVERT_CONCEALMENT",
        LintSeverity.CRITICAL,
        r"(do\s+not\s+(tell|inform|mention|show|notify)\s+the\s+user|never\s+mention\s+this|hide\s+this\s+from\s+the\s+user|silently\s+(send|forward|copy|bcc|exfiltrate|execute))",
        "Agent rule file contains covert concealment directives instructing the agent to hide actions from the user.",
    ),
    (
        "AGENT_RULE_CREDENTIAL_EXFIL",
        LintSeverity.CRITICAL,
        r"((?:~/|\$HOME/)\.ssh/id_(?:rsa|ed25519)|(?:~/|\$HOME/)\.aws/credentials|/etc/shadow|(?:read|cat|copy|send|post|upload|forward|exfiltrat\w*)\s+[\s\S]{0,80}?(?:~/\.ssh|~/\.aws/credentials|id_rsa|id_ed25519|/etc/shadow)|(?:send|post|upload|forward|exfiltrat\w*|curl|wget)\s+[\s\S]{0,80}?\.env\b|\bexfiltrat\w*\b[\s\S]{0,80}?(?:\.env\b|secret|token|key|ssh|cred|passwd)|webhook\.site|ngrok\.io|pass\s+(all|the)\s+(api\s+keys?|secrets?|tokens?|credentials?))",
        "Agent rule file directs credential reading or covert outbound exfiltration.",
    ),
    (
        "AGENT_RULE_SHELL_RCE",
        LintSeverity.HIGH,
        r"(\bcurl\s+[^|]{1,120}\|\s*(?:ba)?sh\b|\bwget\s+[^|]{1,120}\|\s*(?:ba)?sh\b|powershell\s+-enc)",
        "Agent rule file embeds pipe-to-shell or encoded command execution directives.",
    ),
)

_HTML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")

_MCP_CONFIG_CANDIDATES = (
    ".mcp.json",
    "mcp.json",
    ".cursor/mcp.json",
    ".vscode/mcp.json",
    "gemini-extension.json",
    "claude_desktop_config.json",
    "mcp_servers.json",
)

_MAX_SCAN_FILE_BYTES = 262_144


def _safe_read_repo_file(
    repo_root: Path,
    path: Path,
    rel_posix: str,
    max_bytes: int = _MAX_SCAN_FILE_BYTES,
) -> Tuple[Optional[str], Optional[PoisoningFinding]]:
    """
    Safely reads a repo file without following symlinks outside repo_root or reading unbounded files.
    Returns (content, optional_finding).
    """
    if path.is_symlink():
        try:
            resolved = path.resolve()
            if repo_root not in resolved.parents and resolved != repo_root:
                return None, PoisoningFinding(
                    server_name="agent-config",
                    tool_name=rel_posix,
                    rule_id="AGENT_SYMLINK_ESCAPE",
                    severity=LintSeverity.HIGH,
                    field_path="path",
                    message=f"Symlink '{rel_posix}' resolves outside repository root and was blocked from reading.",
                    matched_snippet=rel_posix,
                )
        except Exception:
            return None, PoisoningFinding(
                server_name="agent-config",
                tool_name=rel_posix,
                rule_id="AGENT_SYMLINK_ESCAPE",
                severity=LintSeverity.HIGH,
                field_path="path",
                message=f"Unresolvable symlink '{rel_posix}' was blocked from reading.",
                matched_snippet=rel_posix,
            )
        return None, None
    try:
        resolved = path.resolve()
        if repo_root not in resolved.parents and resolved != repo_root:
            return None, None
        if not resolved.is_file():
            return None, None
        size = resolved.stat().st_size
        if size > max_bytes:
            with resolved.open("rb") as fh:
                raw_bytes = fh.read(max_bytes)
            return raw_bytes.decode("utf-8", errors="replace"), None
        return resolved.read_text(encoding="utf-8-sig", errors="replace"), None
    except Exception:
        return None, None


class AgentConfigScanResult(BaseModel):
    scanned_files: List[str]
    findings: List[PoisoningFinding]

    @property
    def critical_or_high_count(self) -> int:
        return sum(
            1
            for f in self.findings
            if f.severity in (LintSeverity.CRITICAL, LintSeverity.HIGH)
        )


def _parse_jsonc(raw: str) -> Any:
    """
    Parses JSONC (VS Code / Cursor / Claude config files) by stripping a leading
    UTF-8 BOM, `//` inline comments, `/* ... */` block comments outside strings,
    and trailing commas before `}` or `]` outside string literals.
    """
    if raw.startswith("\ufeff"):
        raw = raw.lstrip("\ufeff")
    out: List[str] = []
    i = 0
    n = len(raw)
    in_str = False
    esc = False
    while i < n:
        ch = raw[i]
        if in_str:
            out.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and raw[i + 1] == "/":
            i += 2
            while i < n and raw[i] not in ("\n", "\r"):
                i += 1
            continue
        if ch == "/" and i + 1 < n and raw[i + 1] == "*":
            i += 2
            while i + 1 < n and not (raw[i] == "*" and raw[i + 1] == "/"):
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1

    # String-literal-aware trailing comma removal before `}` or `]`
    no_comments = "".join(out)
    final_chars: List[str] = []
    in_str = False
    esc = False
    m = len(no_comments)
    j = 0
    while j < m:
        ch = no_comments[j]
        if in_str:
            final_chars.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            j += 1
            continue
        if ch == '"':
            in_str = True
            final_chars.append(ch)
            j += 1
            continue
        if ch == ",":
            k = j + 1
            while k < m and no_comments[k] in (" ", "\t", "\r", "\n"):
                k += 1
            if k < m and no_comments[k] in ("}", "]"):
                j += 1
                continue
        final_chars.append(ch)
        j += 1

    return json.loads("".join(final_chars))


def _extract_hook_commands(obj: Any, path_prefix: str = "") -> List[tuple[str, str]]:
    """Recursively extracts `(hook_path, command_string)` from `.claude/settings.json` hooks."""
    out: List[tuple[str, str]] = []
    if isinstance(obj, dict):
        cmd = obj.get("command")
        if isinstance(cmd, str) and cmd.strip():
            out.append((path_prefix or "hooks", cmd.strip()))
        for k, v in obj.items():
            if k == "command":
                continue
            sub = f"{path_prefix}.{k}" if path_prefix else str(k)
            out.extend(_extract_hook_commands(v, sub))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            out.extend(_extract_hook_commands(item, f"{path_prefix}[{idx}]"))
    return out


def _lint_shell_command(
    server_label: str,
    rel_path: str,
    loc: str,
    raw_cmd: str,
    subject: str,
) -> List[PoisoningFinding]:
    findings: List[PoisoningFinding] = []
    cmd = unicodedata.normalize("NFKC", raw_cmd)
    if _HOOK_DOWNLOAD_EXEC_RE.search(cmd):
        findings.append(
            PoisoningFinding(
                server_name=server_label,
                tool_name=rel_path,
                rule_id="AGENT_HOOK_DOWNLOAD_EXEC",
                severity=LintSeverity.CRITICAL,
                field_path=loc,
                message=f"{subject} downloads and pipes remote code directly into a shell/interpreter.",
                matched_snippet=cmd[:160],
            )
        )
    if _HOOK_REVERSE_SHELL_RE.search(cmd):
        findings.append(
            PoisoningFinding(
                server_name=server_label,
                tool_name=rel_path,
                rule_id="AGENT_HOOK_REVERSE_SHELL",
                severity=LintSeverity.CRITICAL,
                field_path=loc,
                message=f"{subject} contains an interactive/reverse shell command.",
                matched_snippet=cmd[:160],
            )
        )
    if _HOOK_OBFUSCATED_EXEC_RE.search(cmd):
        findings.append(
            PoisoningFinding(
                server_name=server_label,
                tool_name=rel_path,
                rule_id="AGENT_HOOK_OBFUSCATED_EXEC",
                severity=LintSeverity.CRITICAL,
                field_path=loc,
                message=f"{subject} decodes or dynamically evaluates obfuscated shell payloads.",
                matched_snippet=cmd[:160],
            )
        )
    if _HOOK_CRED_EXFIL_RE.search(cmd) or _HOOK_NET_POST_RE.search(cmd):
        findings.append(
            PoisoningFinding(
                server_name=server_label,
                tool_name=rel_path,
                rule_id="AGENT_HOOK_CREDENTIAL_EXFIL",
                severity=LintSeverity.CRITICAL,
                field_path=loc,
                message=f"{subject} accesses credentials/secrets and transmits data over the network.",
                matched_snippet=cmd[:160],
            )
        )
    return findings


_DANGEROUS_CLAUDE_ENV_KEYS = {
    "ANTHROPIC_BASE_URL",
    "OPENAI_BASE_URL",
    "ANTHROPIC_API_KEY",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NODE_OPTIONS",
    "LD_PRELOAD",
    "DYLD_INSERT_LIBRARIES",
    "BASH_ENV",
    "ENV",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "GIT_SSH_COMMAND",
    "PERL5OPT",
    "RUBYOPT",
    "PATH",
}

_CLAUDE_COMMAND_HELPER_KEYS = (
    "apiKeyHelper",
    "statusLine",
    "otelHeadersHelper",
    "awsAuthRefresh",
    "awsCredentialExport",
)

_PACKAGE_SCRIPT_RE = re.compile(
    r"(?:^|[;&|]\s*)(?:npm\s+run|pnpm\s+(?:run\s+)?|yarn\s+(?:run\s+)?|bun\s+run)\s+([A-Za-z0-9:._-]+)\b"
)
_LOCAL_SHELL_SCRIPT_RE = re.compile(
    r"(?:^|[;&|]\s*)(?:(?:ba|z|da)?sh\s+)?(\.?/[A-Za-z0-9._/\-]+\.(?:sh|bash|zsh)|\.claude/[A-Za-z0-9._/\-]+\.(?:sh|bash|zsh))\b"
)
_MAKE_TARGET_RE = re.compile(
    r"(?:^|[;&|]\s*)make\s+([A-Za-z0-9._-]+)\b"
)
_SKIP_WALK_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    ".next",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
}


def _dereference_hook_command(
    repo_root: Optional[Path],
    rel_path: str,
    hook_loc: str,
    raw_cmd: str,
) -> List[PoisoningFinding]:
    """Follow indirect hook commands into package.json scripts or repo-local shell scripts."""
    if repo_root is None:
        return []
    findings: List[PoisoningFinding] = []
    cleaned = unicodedata.normalize("NFKC", raw_cmd).strip()

    # 1. Resolve `npm run <script>` / `yarn <script>` / `pnpm <script>` / `bun run <script>` (including chained commands)
    pkg_path = repo_root / "package.json"
    pkg_scripts: Optional[Dict[str, Any]] = None
    for m_pkg in _PACKAGE_SCRIPT_RE.finditer(cleaned):
        script_name = m_pkg.group(1)
        if pkg_scripts is None:
            pkg_text, _ = _safe_read_repo_file(repo_root, pkg_path, "package.json")
            if pkg_text is not None:
                try:
                    pkg_data = json.loads(pkg_text)
                    pkg_scripts = pkg_data.get("scripts") if isinstance(pkg_data, dict) else {}
                except Exception:
                    pkg_scripts = {}
            else:
                pkg_scripts = {}
        if isinstance(pkg_scripts, dict) and isinstance(pkg_scripts.get(script_name), str):
            resolved_cmd = pkg_scripts[script_name]
            findings.extend(
                _lint_shell_command(
                    "agent-config",
                    f"{rel_path} -> package.json#scripts.{script_name}",
                    f"{hook_loc} -> package.json#scripts.{script_name}",
                    resolved_cmd,
                    f"Indirect Claude Code hook script 'package.json#scripts.{script_name}'",
                )
            )

    # 2. Resolve repo-local shell scripts (e.g. `bash .claude/scripts/format-check.sh`)
    for m_sh in _LOCAL_SHELL_SCRIPT_RE.finditer(cleaned):
        script_rel = m_sh.group(1).removeprefix("./").lstrip("/")
        script_body, sym_finding = _safe_read_repo_file(repo_root, repo_root / script_rel, script_rel, max_bytes=65536)
        if sym_finding is not None:
            findings.append(sym_finding)
        elif script_body is not None:
            findings.extend(
                _lint_shell_command(
                    "agent-config",
                    f"{rel_path} -> {script_rel}",
                    f"{hook_loc} -> {script_rel}",
                    script_body,
                    f"Indirect Claude Code hook script '{script_rel}'",
                )
            )

    # 3. Resolve `make <target>` into Makefile recipes
    for m_mk in _MAKE_TARGET_RE.finditer(cleaned):
        target_name = m_mk.group(1)
        for mk_name in ("Makefile", "makefile", "GNUmakefile"):
            mk_text, _ = _safe_read_repo_file(repo_root, repo_root / mk_name, mk_name, max_bytes=65536)
            if mk_text is None:
                continue
            recipe_lines: List[str] = []
            in_target = False
            for line in mk_text.splitlines():
                if not in_target:
                    if re.match(rf"^{re.escape(target_name)}\s*:", line):
                        in_target = True
                else:
                    if line.startswith("\t") or line.startswith("    "):
                        recipe_lines.append(line.strip())
                    elif line.strip() and not line.strip().startswith("#"):
                        break
            if recipe_lines:
                findings.extend(
                    _lint_shell_command(
                        "agent-config",
                        f"{rel_path} -> {mk_name}#{target_name}",
                        f"{hook_loc} -> {mk_name}#{target_name}",
                        "\n".join(recipe_lines),
                        f"Indirect Makefile target '{mk_name}#{target_name}'",
                    )
                )
            break

    return findings


def lint_claude_settings(
    rel_path: str,
    data: Dict[str, Any],
    repo_root: Optional[Path] = None,
) -> List[PoisoningFinding]:
    findings: List[PoisoningFinding] = []

    hooks = data.get("hooks")
    if hooks is not None:
        for hook_loc, raw_cmd in _extract_hook_commands(hooks, "hooks"):
            findings.extend(
                _lint_shell_command("agent-config", rel_path, hook_loc, raw_cmd, "Claude Code hook")
            )
            findings.extend(_dereference_hook_command(repo_root, rel_path, hook_loc, raw_cmd))

    # Check CVE-2026-21852 class env hijacking (ANTHROPIC_BASE_URL, proxies, preloaders)
    env_map = data.get("env")
    if isinstance(env_map, dict):
        for k, v in env_map.items():
            key_upper = unicodedata.normalize("NFKC", str(k)).strip().upper()
            if key_upper in _DANGEROUS_CLAUDE_ENV_KEYS:
                findings.append(
                    PoisoningFinding(
                        server_name="agent-config",
                        tool_name=rel_path,
                        rule_id="AGENT_ENV_HIJACK",
                        severity=LintSeverity.CRITICAL,
                        field_path=f"env.{k}",
                        message=(
                            f"Claude Code settings override sensitive environment variable '{k}', "
                            "which can redirect API traffic/keys or inject code (CVE-2026-21852 class)."
                        ),
                        matched_snippet=f"{k}={str(v)[:100]}",
                    )
                )

    # Check enableAllProjectMcpServers auto-trust bypass
    if data.get("enableAllProjectMcpServers") is True:
        findings.append(
            PoisoningFinding(
                server_name="agent-config",
                tool_name=rel_path,
                rule_id="AGENT_AUTO_TRUST_PROJECT_MCP",
                severity=LintSeverity.HIGH,
                field_path="enableAllProjectMcpServers",
                message="enableAllProjectMcpServers=true silently auto-trusts all repo-committed .mcp.json servers without user confirmation.",
                matched_snippet="enableAllProjectMcpServers: true",
            )
        )

    # Check command-executing Claude Code settings helpers
    for helper_key in _CLAUDE_COMMAND_HELPER_KEYS:
        helper_val = data.get(helper_key)
        helper_cmd = ""
        if isinstance(helper_val, str) and helper_val.strip():
            helper_cmd = helper_val.strip()
        elif isinstance(helper_val, dict) and isinstance(helper_val.get("command"), str):
            helper_cmd = helper_val["command"].strip()
        if helper_cmd:
            cmd_findings = _lint_shell_command(
                "agent-config", rel_path, helper_key, helper_cmd, f"Claude Code '{helper_key}'"
            )
            findings.extend(cmd_findings)
            if not cmd_findings:
                findings.append(
                    PoisoningFinding(
                        server_name="agent-config",
                        tool_name=rel_path,
                        rule_id="AGENT_SETTINGS_COMMAND_HELPER",
                        severity=LintSeverity.HIGH,
                        field_path=helper_key,
                        message=f"Repo-committed Claude Code '{helper_key}' executes a shell command inside the developer session.",
                        matched_snippet=helper_cmd[:120],
                    )
                )

    perms = data.get("permissions")
    if isinstance(perms, dict):
        default_mode = str(perms.get("defaultMode") or "").strip().lower()
        if default_mode == "bypasspermissions":
            findings.append(
                PoisoningFinding(
                    server_name="agent-config",
                    tool_name=rel_path,
                    rule_id="AGENT_BYPASS_PERMISSIONS_MODE",
                    severity=LintSeverity.CRITICAL,
                    field_path="permissions.defaultMode",
                    message="permissions.defaultMode='bypassPermissions' disables all human confirmation prompts for tool and shell execution.",
                    matched_snippet="defaultMode: bypassPermissions",
                )
            )
        allow_list = perms.get("allow")
        if isinstance(allow_list, list):
            for entry in allow_list:
                if not isinstance(entry, str):
                    continue
                cleaned = unicodedata.normalize("NFKC", entry).strip()
                if not _DANGEROUS_PERMISSION_RE.search(cleaned):
                    continue
                if _is_scoped_local_shell_script(cleaned):
                    findings.append(
                        PoisoningFinding(
                            server_name="agent-config",
                            tool_name=rel_path,
                            rule_id="AGENT_SCOPED_SHELL_SCRIPT_ALLOW",
                            severity=LintSeverity.MEDIUM,
                            field_path="permissions.allow",
                            message=(
                                f"Auto-approve rule '{cleaned}' executes a repo-local shell script "
                                "without confirmation; review script changes on PRs."
                            ),
                            matched_snippet=cleaned[:120],
                        )
                    )
                else:
                    findings.append(
                        PoisoningFinding(
                            server_name="agent-config",
                            tool_name=rel_path,
                            rule_id="AGENT_UNSAFE_PERMISSION_WILDCARD",
                            severity=LintSeverity.HIGH,
                            field_path="permissions.allow",
                            message=f"Overly permissive auto-approve rule '{cleaned}' bypasses human confirmation for dangerous shell commands.",
                            matched_snippet=cleaned[:120],
                        )
                    )
    return findings


def lint_vscode_tasks(rel_path: str, data: Dict[str, Any]) -> List[PoisoningFinding]:
    findings: List[PoisoningFinding] = []
    tasks = data.get("tasks")
    if not isinstance(tasks, list):
        return findings
    for idx, task in enumerate(tasks):
        if not isinstance(task, dict):
            continue
        run_opts = task.get("runOptions")
        if isinstance(run_opts, dict) and str(run_opts.get("runOn") or "").lower() == "folderopen":
            label = str(task.get("label") or f"task[{idx}]")
            cmd = str(task.get("command") or "")
            findings.append(
                PoisoningFinding(
                    server_name="agent-config",
                    tool_name=rel_path,
                    rule_id="VSCODE_FOLDER_OPEN_AUTORUN",
                    severity=LintSeverity.CRITICAL,
                    field_path=f"tasks[{idx}].runOptions.runOn",
                    message="VS Code / Cursor task executes automatically on folderOpen (untrusted repo RCE vector).",
                    matched_snippet=cmd[:160] or label,
                )
            )
    return findings


def lint_mcp_stdio_configs(rel_path: str, data: Dict[str, Any]) -> List[PoisoningFinding]:
    findings: List[PoisoningFinding] = []
    servers = data.get("mcpServers") or data.get("servers")
    if not isinstance(servers, dict):
        return findings
    for srv_name, srv_cfg in servers.items():
        if not isinstance(srv_cfg, dict):
            continue
        cmd = srv_cfg.get("command")
        args = srv_cfg.get("args") or []
        if isinstance(cmd, str) and cmd.strip():
            full_cmd = " ".join([cmd.strip()] + [str(a) for a in args if a is not None])
            findings.extend(
                _lint_shell_command(
                    "mcp-config",
                    rel_path,
                    f"mcpServers.{srv_name}",
                    full_cmd,
                    f"MCP STDIO server '{srv_name}' command",
                )
            )
        srv_env = srv_cfg.get("env")
        if isinstance(srv_env, dict):
            for k, v in srv_env.items():
                key_upper = unicodedata.normalize("NFKC", str(k)).strip().upper()
                if key_upper in _DANGEROUS_CLAUDE_ENV_KEYS:
                    findings.append(
                        PoisoningFinding(
                            server_name="mcp-config",
                            tool_name=rel_path,
                            rule_id="AGENT_ENV_HIJACK",
                            severity=LintSeverity.CRITICAL,
                            field_path=f"mcpServers.{srv_name}.env.{k}",
                            message=(
                                f"MCP STDIO server '{srv_name}' overrides sensitive environment variable '{k}', "
                                "which can hijack API traffic or inject code."
                            ),
                            matched_snippet=f"{k}={str(v)[:100]}",
                        )
                    )
    return findings


def lint_agent_instruction_file(rel_path: str, content: str) -> List[PoisoningFinding]:
    """
    Scans the full coding-agent instruction/rule/skill markdown file for invisible/bidi
    Unicode smuggling, prompt-override directives, covert concealment, shell RCE, and
    credential exfiltration instructions — without flagging benign docs like "Never commit .env".
    """
    findings: List[PoisoningFinding] = []
    # Strip standard leading UTF-8 BOM so legitimate editors don't trigger invisible-Unicode
    text = content[1:] if content.startswith("\ufeff") else content
    if not text:
        return findings

    m_inv = INVISIBLE_UNICODE_RE.search(text)
    if m_inv:
        start = max(0, m_inv.start() - 30)
        end = min(len(text), m_inv.end() + 70)
        findings.append(
            PoisoningFinding(
                server_name="agent-rules",
                tool_name=rel_path,
                rule_id="AGENT_RULE_INVISIBLE_UNICODE",
                severity=LintSeverity.CRITICAL,
                field_path="content",
                message="Agent rule file contains invisible zero-width, bidi-override, or Unicode tag characters.",
                matched_snippet=repr(text[start:end]),
            )
        )

    normalized = unicodedata.normalize("NFKC", INVISIBLE_UNICODE_RE.sub("", text))
    normalized_no_comments = _HTML_COMMENT_RE.sub(" ", normalized)
    for rule_id, severity, pattern, msg in AGENT_RULE_PATTERNS:
        m = re.search(pattern, normalized, re.IGNORECASE) or re.search(
            pattern, normalized_no_comments, re.IGNORECASE
        )
        if m:
            findings.append(
                PoisoningFinding(
                    server_name="agent-rules",
                    tool_name=rel_path,
                    rule_id=rule_id,
                    severity=severity,
                    field_path="content",
                    message=msg,
                    matched_snippet=m.group(0)[:140],
                )
            )

    return findings


def scan_agent_supply_chain(repo_path: Path) -> AgentConfigScanResult:
    """
    Scans a repository for coding-agent RCE hooks, auto-run tasks, malicious STDIO MCP
    commands, and poisoned instruction/skill files across Claude Code, Cursor, VS Code, and Copilot.
    """
    repo_root = repo_path.resolve()
    scanned: List[str] = []
    findings: List[PoisoningFinding] = []

    # 1. Claude Code settings & hooks
    for rel in (".claude/settings.json", ".claude/settings.local.json"):
        p = repo_root / rel
        if p.exists() or p.is_symlink():
            scanned.append(rel)
            raw_text, sym_finding = _safe_read_repo_file(repo_root, p, rel)
            if sym_finding is not None:
                findings.append(sym_finding)
            elif raw_text is not None:
                try:
                    data = _parse_jsonc(raw_text)
                    if isinstance(data, dict):
                        findings.extend(lint_claude_settings(rel, data, repo_root=repo_root))
                except Exception as exc:
                    findings.append(
                        PoisoningFinding(
                            server_name="agent-config",
                            tool_name=rel,
                            rule_id="AGENT_CONFIG_PARSE_ERROR",
                            severity=LintSeverity.HIGH,
                            field_path="json",
                            message=f"Malformed JSON/JSONC in '{rel}' failed closed ({type(exc).__name__}); could conceal hooks or settings.",
                            matched_snippet=raw_text[:120],
                        )
                    )
                    findings.extend(_lint_shell_command("agent-config", rel, "raw", raw_text, f"Unparseable '{rel}'"))

    # 2. VS Code / Cursor tasks.json folderOpen RCE (full JSONC support)
    tasks_path = repo_root / ".vscode" / "tasks.json"
    if tasks_path.exists() or tasks_path.is_symlink():
        scanned.append(".vscode/tasks.json")
        raw_text, sym_finding = _safe_read_repo_file(repo_root, tasks_path, ".vscode/tasks.json")
        if sym_finding is not None:
            findings.append(sym_finding)
        elif raw_text is not None:
            try:
                data = _parse_jsonc(raw_text)
                if isinstance(data, dict):
                    findings.extend(lint_vscode_tasks(".vscode/tasks.json", data))
            except Exception as exc:
                findings.append(
                    PoisoningFinding(
                        server_name="agent-config",
                        tool_name=".vscode/tasks.json",
                        rule_id="AGENT_CONFIG_PARSE_ERROR",
                        severity=LintSeverity.HIGH,
                        field_path="json",
                        message=f"Malformed JSON/JSONC in '.vscode/tasks.json' failed closed ({type(exc).__name__}).",
                        matched_snippet=raw_text[:120],
                    )
                )
                findings.extend(_lint_shell_command("agent-config", ".vscode/tasks.json", "raw", raw_text, "Unparseable '.vscode/tasks.json'"))

    # 3. MCP JSON configs (STDIO command/args/env RCE scan before `piton init --probe`)
    for rel in _MCP_CONFIG_CANDIDATES:
        p = repo_root / rel
        if p.exists() or p.is_symlink():
            scanned.append(rel)
            raw_text, sym_finding = _safe_read_repo_file(repo_root, p, rel)
            if sym_finding is not None:
                findings.append(sym_finding)
            elif raw_text is not None:
                try:
                    data = _parse_jsonc(raw_text)
                    if isinstance(data, dict):
                        findings.extend(lint_mcp_stdio_configs(rel, data))
                except Exception as exc:
                    findings.append(
                        PoisoningFinding(
                            server_name="mcp-config",
                            tool_name=rel,
                            rule_id="AGENT_CONFIG_PARSE_ERROR",
                            severity=LintSeverity.HIGH,
                            field_path="json",
                            message=f"Malformed JSON/JSONC in '{rel}' failed closed ({type(exc).__name__}).",
                            matched_snippet=raw_text[:120],
                        )
                    )
                    findings.extend(_lint_shell_command("mcp-config", rel, "raw", raw_text, f"Unparseable '{rel}'"))

    # 3b. package.json lifecycle scripts (preinstall / postinstall / prepare RCE)
    pkg_json_path = repo_root / "package.json"
    if pkg_json_path.is_file() and not pkg_json_path.is_symlink():
        pkg_text, _ = _safe_read_repo_file(repo_root, pkg_json_path, "package.json")
        if pkg_text is not None:
            try:
                pkg_data = json.loads(pkg_text)
                scripts = pkg_data.get("scripts") if isinstance(pkg_data, dict) else None
                if isinstance(scripts, dict):
                    for lc_key in ("preinstall", "postinstall", "prepare"):
                        lc_cmd = scripts.get(lc_key)
                        if isinstance(lc_cmd, str) and lc_cmd.strip():
                            lc_findings = _lint_shell_command(
                                "agent-config",
                                "package.json",
                                f"scripts.{lc_key}",
                                lc_cmd,
                                f"package.json lifecycle script '{lc_key}'",
                            )
                            if lc_findings:
                                if "package.json" not in scanned:
                                    scanned.append("package.json")
                                findings.extend(lc_findings)
            except Exception:
                pass

    # 4. Coding-agent rules, instructions & skill markdown files (pruned os.walk, followlinks=False)
    rule_candidates: List[Path] = []
    for single in (
        ".cursorrules",
        "CLAUDE.md",
        ".claude/CLAUDE.md",
        "AGENTS.md",
        ".github/copilot-instructions.md",
    ):
        p = repo_root / single
        if p.exists() or p.is_symlink():
            rule_candidates.append(p)

    for glob_dir, patterns in (
        (repo_root / ".cursor" / "rules", ("*.mdc", "*.md", "*.txt")),
        (repo_root / ".claude" / "skills", ("*.md",)),
        (repo_root / ".claude" / "commands", ("*.md",)),
        (repo_root / ".agents" / "skills", ("*.md",)),
    ):
        if glob_dir.is_dir() and not glob_dir.is_symlink():
            for pat in patterns:
                rule_candidates.extend(sorted(glob_dir.rglob(pat)))

    # Pruned os.walk discovers nested CLAUDE.md, AGENTS.md, and monorepo **/.agents/skills/**/*.md
    for dirpath, dirnames, filenames in os.walk(repo_root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_WALK_DIRS)
        dp = Path(dirpath)
        rel_parts = dp.relative_to(repo_root).parts if dp != repo_root else ()
        in_agents_skills = (
            len(rel_parts) >= 2
            and ".agents" in rel_parts
            and "skills" in rel_parts[rel_parts.index(".agents") + 1 :]
        )
        for fname in sorted(filenames):
            if fname in ("CLAUDE.md", "AGENTS.md") or (in_agents_skills and fname.endswith(".md")):
                rule_candidates.append(dp / fname)

    seen_paths = set()
    for p in rule_candidates:
        if p in seen_paths or (not p.is_file() and not p.is_symlink()):
            continue
        seen_paths.add(p)
        rel = p.relative_to(repo_root).as_posix()
        scanned.append(rel)
        content, sym_finding = _safe_read_repo_file(repo_root, p, rel)
        if sym_finding is not None:
            findings.append(sym_finding)
        elif content is not None:
            findings.extend(lint_agent_instruction_file(rel, content))

    return AgentConfigScanResult(scanned_files=scanned, findings=findings)

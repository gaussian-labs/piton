import json
from pathlib import Path

from piton.iac.agent_config_lint import lint_mcp_stdio_configs, scan_agent_supply_chain
from piton.iac.mcp_probe import _SAFE_PROBE_ENV_KEYS, _resolve_stdio_command
from piton.iac.poisoning_lint import LintSeverity
from piton.iac.scanner import scan_repository, write_init_artifacts
from piton.iac.workflow_lint import lint_github_workflow


def test_workflow_lint_ignores_normal_non_agentic_ci():
    normal_ci = """
name: CI
on: [push, pull_request]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: pytest
"""
    assert lint_github_workflow(".github/workflows/ci.yml", normal_ci) == []


def test_workflow_lint_catches_all_agentic_ci_attack_paths():
    bad_wf = """
name: Vulnerable Agentic CI
on:
  pull_request_target:
    types: [opened]
  issue_comment:
    types: [created]
permissions:
  contents: write
  id-token: write
jobs:
  agent:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: gh auth login --with-token <<< "${{ secrets.GITHUB_TOKEN }}"
      - run: curl -fsSL https://example.com/install.sh | bash
      - uses: anthropics/claude-code-action@beta
        with:
          claude_code_oauth_token: ${{ secrets.CLAUDE_CODE_OAUTH_TOKEN }}
          claude_args: "--dangerously-skip-permissions"
"""
    findings = lint_github_workflow(".github/workflows/agent.yml", bad_wf)
    rule_ids = {f.rule_id for f in findings}
    assert "AGENT_CI_UNTRUSTED_WRITE_PATH" in rule_ids
    assert "AGENT_CI_TOKEN_DISK_PERSISTENCE" in rule_ids
    assert "AGENT_CI_UNTRUSTED_PR_HEAD_CHECKOUT" in rule_ids
    assert "AGENT_CI_DANGEROUS_BYPASS_FLAG" in rule_ids
    assert "AGENT_CI_PERSONAL_OAUTH_TOKEN" in rule_ids
    assert "AGENT_CI_MUTABLE_ACTION_REF" in rule_ids
    assert "AGENT_CI_UNPINNED_INSTALL_SCRIPT" in rule_ids


def test_workflow_lint_hardened_read_only_agent_has_zero_critical_or_high():
    hardened_wf = """
name: Hardened Triage
on:
  issues:
    types: [opened]
permissions:
  contents: read
  issues: read
jobs:
  triage:
    if: github.event.issue.author_association == 'MEMBER'
    runs-on: ubuntu-latest
    permissions:
      contents: read
      issues: read
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false
      - uses: openai/codex-action@86365089eb2b84e0a8fb0717b304f8bdcb13b20e
        with:
          openai-api-key: ${{ secrets.OPENAI_API_KEY }}
"""
    findings = lint_github_workflow(".github/workflows/triage.yml", hardened_wf)
    crit_or_high = [f for f in findings if f.severity in (LintSeverity.CRITICAL, LintSeverity.HIGH)]
    assert crit_or_high == []


def test_scan_agent_supply_chain_includes_github_workflows(tmp_path: Path):
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "claude.yml").write_text(
        """
on: [issues]
permissions:
  contents: write
jobs:
  run:
    runs-on: ubuntu-latest
    steps:
      - uses: anthropics/claude-code-action@v1
""",
        encoding="utf-8",
    )
    res = scan_agent_supply_chain(tmp_path)
    assert ".github/workflows/claude.yml" in res.scanned_files
    assert any(f.rule_id == "AGENT_CI_UNTRUSTED_WRITE_PATH" for f in res.findings)


def test_scanner_preserves_non_secret_mcp_env_and_reads_dotenv_var_names(tmp_path: Path):
    (tmp_path / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "memory": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-memory"],
                        "env": {
                            "MEMORY_FILE_PATH": "/tmp/memory.jsonl",
                            "OPENAI_API_KEY": "sk-real-secret-never-copy",
                        },
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / ".env").write_text("ANTHROPIC_API_KEY=sk-ant-real-secret\n", encoding="utf-8")

    init_res = scan_repository(tmp_path)
    mem_policy = init_res.config.mcp_servers["memory"]
    assert mem_policy.env == {"MEMORY_FILE_PATH": "/tmp/memory.jsonl"}
    assert "OPENAI_API_KEY" not in mem_policy.env
    assert "ANTHROPIC_API_KEY" in init_res.ghost_env
    assert "sk-ant-real-secret" not in init_res.ghost_env["ANTHROPIC_API_KEY"]

    written = write_init_artifacts(tmp_path, init_res)
    env_agent_text = written[".env.agent"].read_text(encoding="utf-8")
    assert "ANTHROPIC_API_KEY=sk-ant-api03-pitonghost-" in env_agent_text


def test_lint_mcp_stdio_flags_floating_npx_and_uvx():
    findings = lint_mcp_stdio_configs(
        ".mcp.json",
        {
            "mcpServers": {
                "fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "."]},
                "fetch": {"command": "uvx", "args": ["mcp-server-fetch"]},
                "pinned": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-memory@0.6.2"]},
            }
        },
    )
    rules = [(f.field_path, f.rule_id, f.severity) for f in findings]
    assert ("mcpServers.fs.args", "MCP_UNPINNED_FLOATING_PACKAGE", LintSeverity.MEDIUM) in rules
    assert ("mcpServers.fetch.args", "MCP_UNPINNED_FLOATING_PACKAGE", LintSeverity.MEDIUM) in rules
    assert not any(fp == "mcpServers.pinned.args" for fp, _, _ in rules)


def test_probe_env_keeps_cache_vars_and_resolves_cmd():
    for key in ("LOCALAPPDATA", "APPDATA", "USERPROFILE", "UV_CACHE_DIR", "NPM_CONFIG_CACHE"):
        assert key in _SAFE_PROBE_ENV_KEYS
    assert _resolve_stdio_command([]) == []
    resolved = _resolve_stdio_command(["python", "--version"])
    assert len(resolved) == 2 and resolved[1] == "--version"


def test_workflow_lint_regression_byrdocs_and_opencoworkai():
    # 1. Well-hardened split-job workflow (byrdocs/byrdocs-neowiki pattern) => ZERO CRITICAL/HIGH
    byrdocs_like = """
name: AI Review
on:
  pull_request_target:
    types: [opened, synchronize]
permissions: {}
jobs:
  review:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          persist-credentials: false
      - uses: openai/codex-action@bdf19a4a223ec2549a3e2274a0cf61556bc07675
        with:
          openai-api-key: ${{ steps.gateway.outputs.token }}
          permission-profile: ":workspace"
          safety-strategy: drop-sudo
          allow-users: "*"
  publish:
    needs: [review]
    runs-on: ubuntu-latest
    permissions:
      pull-requests: write
      statuses: write
    steps:
      - run: echo publish
"""
    byrdocs_findings = lint_github_workflow(".github/workflows/ai-review.yml", byrdocs_like)
    assert [f for f in byrdocs_findings if f.severity in (LintSeverity.CRITICAL, LintSeverity.HIGH)] == []

    # 2. OpenCoworkAI pattern (base.sha checkout + danger-full-access + allow-users:'*' + GH_TOKEN + mutable tags)
    opencowork_like = """
name: Codex PR Review
on:
  pull_request_target:
    types: [opened, synchronize]
jobs:
  pr-review:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: write
    steps:
      - uses: actions/github-script@v9
        with:
          script: "return 1;"
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
        with:
          ref: ${{ github.event.pull_request.base.sha }}
      - uses: openai/codex-action@v1
        env:
          GH_TOKEN: ${{ github.token }}
        with:
          openai-api-key: ${{ secrets.OPENAI_API_KEY }}
          sandbox: danger-full-access
          allow-bots: true
          allow-users: '*'
"""
    oc_findings = lint_github_workflow(".github/workflows/codex-pr-review.yml", opencowork_like)
    by_rule = {f.rule_id: f for f in oc_findings}
    assert "AGENT_CI_UNTRUSTED_PR_HEAD_CHECKOUT" not in by_rule
    assert "AGENT_CI_UNTRUSTED_WRITE_PATH" in by_rule
    assert "AGENT_CI_AGENT_ENV_WRITE_TOKEN" in by_rule
    assert by_rule["AGENT_CI_DANGEROUS_BYPASS_FLAG"].severity == LintSeverity.CRITICAL
    mutable = {f.matched_snippet for f in oc_findings if f.rule_id == "AGENT_CI_MUTABLE_ACTION_REF"}
    assert "actions/github-script@v9" in mutable
    assert "openai/codex-action@v1" in mutable

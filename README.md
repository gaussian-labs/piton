# Piton

[![PyPI version](https://img.shields.io/pypi/v/piton-cli?color=f97316&label=PyPI)](https://pypi.org/project/piton-cli/)
[![Piton CI Pipeline](https://github.com/gaussian-labs/piton/actions/workflows/ci.yml/badge.svg)](https://github.com/gaussian-labs/piton/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/gaussian-labs/piton?color=0ea5e9)](https://github.com/gaussian-labs/piton/releases)
[![GHCR Sidecar](https://img.shields.io/badge/GHCR-piton--sidecar-2563eb?logo=docker&logoColor=white)](https://github.com/gaussian-labs/piton/pkgs/container/piton-sidecar)
[![License: MIT](https://img.shields.io/badge/License-MIT-22c55e.svg)](https://github.com/gaussian-labs/piton/blob/main/LICENSE)

**Offline static scanner & split-hash lockfile for Claude Code, Codex, Antigravity, OpenCode, and MCP configs.**

> Catch repo-open RCE hooks, vulnerable agentic GitHub Actions workflows, silent allowlist overrides, and overnight MCP tool rug pulls in under 1 second — completely offline, with **2 runtime dependencies (`pydantic` + `pyyaml`)** and **zero cloud tokens**.

![Piton CLI Live Demo — piton scan, piton init, piton lock --diff, and piton replay exporting Cedar](https://raw.githubusercontent.com/gaussian-labs/piton/main/docs/piton_demo.gif)

When developers clone a repo and open it in Claude Code, Codex, Antigravity, OpenCode, or VS Code, checked-in config files (`.claude/settings.json`, `.mcp.json`, `.vscode/tasks.json`, `SKILL.md`, `CLAUDE.md`, `AGENTS.md`) can run shell commands or silently override allowlists. Meanwhile, most MCP servers are remote URLs whose tool descriptions can change overnight and prompt-inject an agent.

**Piton** runs statically in CI in `<1s` with zero LLM calls, pins MCP tool schemas and English descriptions under two separate SHA-256 hashes (`piton.lock`), and compiles native allowlists for Claude Code, Cursor, GitHub Copilot, AWS Cedar, and Envoy CEL.

### Piton `v0.5.6` vs. `snyk-agent-scan v0.7.2` (Reproducible Benchmark)

> **What's New in `v0.5.6`:**
> - **Agentic CI/CD Workflow Attack-Path Linter (`.github/workflows/*.yml`):** Catches untrusted triggers (`issues`, `issue_comment`, `pull_request_target`) reaching write/OIDC/secret-bearing `claude-code-action`, `codex-action`, `cursor-agent`, and `antigravity` jobs, `gh auth login` token persistence, untrusted `pull_request.head` checkouts, and personal `CLAUDE_CODE_OAUTH_TOKEN` exposure (validated across **750 live public agentic workflows**: `32.2%` Tier 1 untrusted write paths, `68.7%` of Claude Code CI workflows using personal OAuth tokens).
> - **Windows & Local STDIO Hardening:** Seamless `npx.cmd`/`uvx.exe` resolution via `shutil.which()`, local cache preservation (`LOCALAPPDATA`/`UV_CACHE_DIR`), `.mcp.json` non-secret `env` retention, and floating `npx -y`/`uvx` pinning warnings.

> **Field Data:** See our [50-repo live scan teardown (Dec 2026)](benchmarks/scan50-dec2026/README.md) (9/50 active public repos had verified HIGH/CRITICAL `.claude/` misconfigurations; 0 JSON/Unicode FPs in `v0.5.5`) and our [Zero-Egress Security Attestation & SHA-256 Pinned CI Guide](SECURITY_ATTESTATION.md).

| Dimension | `piton-cli` (`v0.5.6`) | `snyk-agent-scan` (`v0.7.2`) |
| :--- | :--- | :--- |
| **Runtime Dependencies** | **2** (`pydantic` + `pyyaml`) | **57 Python packages** |
| **Cold / Warm Startup** | **`< 200 ms`** | **52.2 s** cold / **12.6 s** warm |
| **3,511-File Production Repo Scan** | **0.94 s warm** (`0%` false positives across 4 flagship MCP repos) | Hard-blocked without `SNYK_TOKEN` + cloud API |
| **Offline / Zero-Egress CI** | **Yes (100% local, zero network)** | **No** (sends metadata to Snyk cloud; daily rate cap) |
| **CI Safety on Untrusted PRs** | **100% static read-only** | `--ci` requires `--dangerously-run-mcp-servers` |
| **Split-Hash Lockfile (`piton.lock`)** | **Yes** (separates schema vs. prose drift) | No committed split-hash repo lockfile |

---

## 30-Second Quickstart

Slim Python CLI — **only 2 runtime dependencies (`pydantic` + `pyyaml`)**:

```bash
# Zero-install instant scan (works anywhere with uv):
uvx piton-cli scan --repo .

# Or test it right now against our intentionally poisoned demo repo (catches 8 CRITICAL/HIGH findings in <1s):
git clone https://github.com/gaussian-labs/piton-vuln-demo.git && uvx piton-cli scan --repo piton-vuln-demo

# Or install permanently via pipx / pip (note: install `piton-cli`, not unrelated PyPI package `piton`):
pipx install piton-cli   # or: pip install piton-cli

# 1. Zero-config scan: catches .claude/settings.json hook RCE, .vscode/tasks.json folderOpen autorun,
#    malicious STDIO MCP commands, and hidden-Unicode / prompt-injection poisoning in .cursor/rules & CLAUDE.md
piton scan --repo .

# 2. Pin HTTP/SSE MCP servers with split SHA-256 hashes (add --allow-stdio-exec to also probe trusted local STDIO servers)
#    Runs static supply-chain scan first and quarantines Day-1 poisoned servers/tools before writing piton.yaml + piton.lock
piton init --repo . --probe

# 3. Wrap any local STDIO MCP server in Cursor / Claude Code to block live rug pulls & over-bounds calls
piton wrap --enforce --traces "" --server github -- npx -y @modelcontextprotocol/server-github
```

### Drop Into Any Repo in 5 Lines of GitHub Actions

```yaml
- name: Piton — AI Agent Supply-Chain & MCP Lockfile Gate
  uses: gaussian-labs/piton@v0.5.5
  with:
    scan-only: "true" # or `probe: "true"` / `manifest: observed_tools.json` for MCP lockfile diffs
```

Fails pull requests loudly on:
- **Third-party MCP rug pulls** (`description_sha256` drift on `third_party` servers)
- **Structural `inputSchema` drift** (`structural_sha256` drift on **all** servers—while `internal` docstring edits only warn so you never break deploys)
- **Cross-server tool shadowing** (duplicate tool names across distinct MCP servers)
- **Day-1 MCP tool poisoning** (NFKC homoglyphs, zero-width/bidi Unicode, covert tags, exfil directives)
- **Coding-agent config RCE** (`.claude/settings.json` `curl|sh` / reverse shell / credential-harvesting hooks, unsafe `Bash(*)` wildcards, `.vscode/tasks.json` `folderOpen` autorun, poisoned `.cursor/rules` & skill files)

---

## Why Split-Hash Pinning + Shadow Replay?

1. **Split-Hash Lockfiles (`structural_sha256` vs `description_sha256`)** — Naive single-hash pinning breaks CI every time an internal team fixes a typo in a docstring. Piton separates machine contract hashes (`name` + structural `inputSchema`, always hard-blocked) from prose hashes (`description` + property descriptions: hard-blocked on `third_party` MCPs, warning-only on `internal` MCPs unless poisoning lint triggers).
2. **Shadow-to-Enforce Policy Calibration (`piton replay`)** — The #1 reason teams disable agent security proxies is false blocks and hand-writing policy. Piton records **PII-preserving tokenized traces** (`alice@acme.com` → `tok_8f1a2b3c@acme.com`, keeping domains and numeric ceilings replayable without storing raw PII) OR ingests existing **OpenTelemetry (OTel) JSONL spans**, replays them offline to compute exact false-block rates, and exports calibrated policies straight to your existing gateway:

```bash
# Calibrate bounds offline against shadow traces or OTel spans until false-block rate = 0%
piton replay --config piton.yaml --traces .piton/traces.jsonl --simulate-enforce

# Export calibrated policies directly to agentgateway (CEL) or ToolHive / AWS AgentCore (Cedar)
piton replay --config piton.yaml --traces .piton/traces.jsonl --export cel
piton replay --config piton.yaml --traces .piton/traces.jsonl --export cedar
```

---

## Try the 60-Second End-to-End Local Demo

Runs live Day-1 poisoning quarantine, zero-secret `/gw` egress key swapping + chunk-boundary response secret scrubbing, shadow recording, Go↔Python HMAC ledger verification, and `replay` calibration with zero external API keys:

```bash
git clone https://github.com/gaussian-labs/piton.git
cd piton
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
bash examples/quickstart-billing-agent/run_demo.sh
```

---

## Advanced / Experimental: Enterprise Runtime & Gateway Integration

When you move from local coding agents and CI gates into production multi-agent Kubernetes fleets, Piton includes a **hardened static Go sidecar** (`sidecar/`, prebuilt multi-arch binaries + distroless GHCR image) and a **zero-dependency Control Plane**:

```text
  [ Repo / CI ] ──► piton scan + piton init --probe ──► piton.yaml + piton.lock
                                                                │
  [ Envoy / agentgateway / Agent ] ◄──► [ Go Sidecar (Envoy v3 ext_proc gRPC + /mcp + /gw) ]
                                           • RS256/ES256 OIDC JWKS + RFC 8693 OBO (`sub`/`act`)
                                           • Live tools/list Rug-Pull Pin (`BodyMutation` -32001)
                                           • Declarative Response Projection (token & exfil reduction)
                                           • MCP 2026-07-28 MRTR `input_required` + signed approval retry
                                           • Optional Redis/Valkey shared 1h budgets across K8s replicas
                                           • Sliding-window multi-encoding secret scrubber
                                                                │
                                                                ▼
                                        [ Piton Control Plane (`piton control-plane`) ]
                                           • Slack Block Kit & Web UI MRTR Approval Bridge
                                           • Multi-Pod Signed Ledger Collector (Go↔Python HMAC)
                                           • Per-Agent Shadow→Enforce Readiness Scorecards
                                           • Tamper-Evident Signed SOC2 / EU AI Act Audit Export
```

### Kubernetes + Envoy Gateway Deployment (Helm)

```bash
helm install piton-sidecar ./deploy/helm/piton-sidecar \
  --set image.repository=ghcr.io/gaussian-labs/piton-sidecar \
  --set secrets.existingSecret=piton-sidecar-keys \
  --set redis.enabled=true \
  --set redis.addr=redis-master.default.svc.cluster.local:6379 \
  --set controlPlane.collectorUrl=http://piton-control-plane:8090 \
  --set envoyGateway.enabled=true \
  --set envoyGateway.targetRef.name=mcp-agents-route
```

### Real Envoy Proxy v1.33 Wire E2E Harness

Every commit is verified in CI against a live `envoyproxy/envoy:v1.33-latest` container wired to our distroless Go sidecar over HTTP/2 gRPC `ext_proc`:

```bash
cd deploy/envoy-e2e
docker compose up -d --build
python3 verify_envoy_e2e.py
docker compose down -v
```

### Enterprise Control Plane (MRTR Slack/Web Approval Bridge + Fleet Ledger)

```bash
# Terminal 1: Start central Governance UI, Fleet Ledger Collector & MRTR Slack/Web Approval Bridge
PITON_LEDGER_SIGNING_KEY="dev-secret-key-32-bytes-minimum" \
  piton control-plane --host 127.0.0.1 --port 8090

# Terminal 2: Run agent with zero real secrets in env, streaming telemetry & escalations to Control Plane
PITON_LEDGER_SIGNING_KEY="dev-secret-key-32-bytes-minimum" \
  piton run --collector-url http://127.0.0.1:8090 -- python my_agent.py
```

---

## Gateway & IDE Integration Guides

- [Using Piton with Solo.io `agentgateway` (CEL compilation & OTel replay)](https://github.com/gaussian-labs/piton/blob/main/docs/integrations/solo-agentgateway.md)
- [Using Piton with Stacklok ToolHive (Cedar policies & IDE allowlists)](https://github.com/gaussian-labs/piton/blob/main/docs/integrations/stacklok-toolhive.md)

---

## CLI Reference

```bash
piton scan --repo . [--format sarif -o piton.sarif]         # Scan Claude/Cursor hooks, tasks, rules & skills
piton init --repo . [--probe] [--manifest tools.json]       # Generate piton.yaml (shadow), piton.lock & .env.agent
piton lock --diff [--probe | --manifest tools.json]         # PR gate: split-hash drift + shadowing + hook RCE (--format sarif)
piton lock --update [--probe | --manifest tools.json]       # Refresh approved lockfile hashes after review
piton wrap --server <name> -- <stdio-mcp-cmd>               # Runtime STDIO pin & bounds for Cursor / Claude Code
piton replay --simulate-enforce [--export cel|cedar]        # Calibrate bounds from ledger or OTel spans
piton export --format cel|cedar|claude-managed-mcp|cursor-allowlist  # Compile piton.yaml + piton.lock for gateways & IDEs
piton run [--collector-url URL] -- <agent-cmd>              # Zero-secret local agent runner (auto-fetches sidecar)
piton top --traces .piton/traces.jsonl [--follow]           # Live PII-tokenized flight recorder
piton ledger-verify --traces .piton/traces.jsonl            # Verify Go↔Python HMAC chain integrity
piton control-plane --host 127.0.0.1 --port 8090            # Fleet ledger collector, MRTR bridge & SOC2 export UI
```

---

## Running All Tests

```bash
# Go sidecar race tests (Envoy v3 gRPC ext_proc, OIDC RS256/ES256, Redis store, Response Projection)
(cd sidecar && go test -race -v ./...)

# Python supply-chain, live MCP probe/wrap, Control Plane E2E & cross-language Go↔Python suites
pytest tests/ -v
```

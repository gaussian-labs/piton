# Piton Zero-Egress Security Attestation (`v0.5.5`)

This document is for security, AppSec, and procurement teams evaluating `piton-cli` for CI/CD pipelines.

## 1. Zero Network Egress in Static Mode (`piton scan`)

When invoked with `piton scan --repo .` (or `piton lock --diff` without `--probe`):

- **Zero outbound network connections:** Piton reads repository files strictly from the local filesystem. It does not phone home, send telemetry, upload configs, or call any external LLM or cloud API.
- **Zero code execution:** Piton parses JSON/JSONC, YAML, and Markdown statically. It never executes repo hooks, MCP STDIO servers, `package.json` scripts, or Makefile targets.
- **Minimal attack surface:** `piton-cli` has exactly **2 runtime dependencies** (`pydantic` and `pyyaml`).
- **Path-traversal & symlink hardening (`v0.5.4+`):** Symlinks resolving outside `--repo` are blocked from reading and reported as `AGENT_SYMLINK_ESCAPE`. Scanned files are capped at 256 KB per file.

### Verify Zero Egress Yourself (`strace`)

You can verify that `piton scan` opens zero network sockets on Linux in one command:

```bash
strace -f -e trace=network piton scan --repo .
```

Expected output: zero `connect()`, `sendto()`, or DNS socket calls.

*(Note: `piton init --probe` and `piton lock --diff --probe` explicitly connect to the MCP server URLs configured in your `.mcp.json` to fetch `tools/list`. Even in `--probe` mode, `file://` URLs and HTTP redirects are blocked to prevent SSRF.)*

## 2. Supply-Chain Pinned CI Installation (No Unpinned `uvx` Required)

We do **not** recommend running unpinned `uvx piton-cli` inside privileged CI runners holding production credentials. Pin the exact wheel SHA-256 hash or vendor the wheel into your internal artifact registry.

### PyPI `piton-cli==0.5.5` SHA-256 Digests

- `piton_cli-0.5.5-py3-none-any.whl`:
  `9f965d60ffbd5ee1af2f70d0917a4124a27255d766f2f44baa773e5fbc1f02da`
- `piton_cli-0.5.5.tar.gz`:
  `605526a6cdf5078802398fe250b252e96b2891d65eccf99019d07e9b8ebf134d`

### Pinned GitHub Actions Example (Offline, Read-Only Permissions)

```yaml
name: Agent Config Security Gate
on: [pull_request]

permissions:
  contents: read

jobs:
  piton-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Install hash-pinned piton-cli
        run: |
          pip install --no-deps --require-hashes -r <(cat <<'EOF'
          piton-cli==0.5.5 \
            --hash=sha256:9f965d60ffbd5ee1af2f70d0917a4124a27255d766f2f44baa773e5fbc1f02da
          EOF
          )
          pip install pydantic pyyaml
      - name: Run offline static scan
        run: piton scan --repo .
```

For air-gapped or fully hash-locked environments, generate a full `requirements.txt` with `pip-compile --generate-hashes` and mirror wheels internally.

## 3. Explicit Scope Boundaries

- **What `piton scan` covers:** Static detection of `.claude/settings*.json`, `.vscode/tasks.json`, `.mcp.json` / `.cursor/mcp.json`, and instruction/rule files (`CLAUDE.md`, `AGENTS.md`, `.cursor/rules/*`, `.github/copilot-instructions.md`, `.claude/skills/**/*.md`), plus split-hash MCP lockfile diffs (`piton.lock`).
- **What `piton scan` does NOT cover:** Runtime semantic/LLM classification of novel natural-language prompt injections, or endpoint/MDM discovery of unmanaged remote OAuth MCP servers outside Git repositories.

## 4. License & Ownership

- **License:** MIT (`LICENSE`). No proprietary telemetry, no license server, no vendor lock-in.
- **Contact:** `bright@gaussianlabs.dev`

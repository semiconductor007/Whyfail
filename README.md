# Whyfail

[![CI](https://github.com/semiconductor007/Whyfail/actions/workflows/ci.yml/badge.svg)](https://github.com/semiconductor007/Whyfail/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](pyproject.toml)
[![MIT License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**Put `whyfail --` in front of a failing command. Find the likely cause, review a fix, and check whether the command works again.**

```text
$ whyfail -- python train.py
✗ python train.py (exit 1)
  ModuleNotFoundError: No module named 'numpy'
Root cause · numpy found in another interpreter
  ✗ Active Python: /usr/bin/python (3.12.1)
  ✓ Found 'numpy' in: ~/project/.venv/bin/python (2.2.0)
```

In this example, the project already has NumPy. Check which interpreter runs the script before installing another copy.

- **Follow the error.** Trace a proxy to a Git config file, a missing import to another environment, or a GPU failure to a driver or PyTorch build.
- **Give your agent evidence.** Get compact JSON with check IDs, observations, repair steps and their scope. No AI account required.
- **Verify the outcome.** Compare the same probes after a change and see the original command’s exit status separately.

[Install](#install) · [Verify a fix](#verify-a-fix) · [Agent setup](#agent-setup) · [Privacy](#privacy-and-scope) · [Contributing](CONTRIBUTING.md)

## Install

The distribution is **`whyfail-dev`**. The command and Python import are both **`whyfail`**. Requires Python 3.10+.

> The PyPI name `whyfail` belongs to a different project. Avoid `pip install whyfail` and bare `uvx whyfail`. Keep the two projects in separate environments as they can overwrite each other’s files.

Run once with uv, or choose one installer below.

```sh
uvx --from whyfail-dev whyfail --version
uvx --from whyfail-dev whyfail env --module numpy
```

```sh
uv tool install whyfail-dev
pipx install whyfail-dev
python -m pip install whyfail-dev
```

Verify the installation with `whyfail --version`. If your package index does not yet list `whyfail-dev`, install directly from GitHub with Git.

```sh
pip install git+https://github.com/semiconductor007/Whyfail.git
```

Run Whyfail in the same shell and directory as the failure. A tool install keeps Whyfail’s dependencies separate from your project.

## Choose a starting point

| Symptom | Command | What to look for |
| --- | --- | --- |
| A package installed but the import fails | `whyfail env --module numpy` | Active Python, local shadowing, other interpreters and package versions |
| GitHub loads in the browser but fails in the terminal | `whyfail net` | Git proxy origin, proxy protocol, bypass rules and direct HTTPS reachability |
| pip reports a certificate error | `whyfail -- python -m pip install httpx` | Missing CA paths, Python trust defaults and certifi |
| PyTorch cannot use the GPU | `whyfail env` | Driver, CUDA build, visible devices, supported architectures, Rosetta and MPS |
| Several tools broke at once | `whyfail doctor` | Network and environment checks together |

> **Commands after `--` really run.** A push can publish commits and an install can change your environment. Use standalone checks such as `net` or `env` when repeating the workload would be unsafe. Whyfail never applies suggested repairs.

### Example — a stale Git proxy

A browser can reach GitHub while Git uses an old local proxy. This shortened example shows the two routes side by side.

```text
$ whyfail -- git push
✗ git push (exit 128)
  fatal: unable to access 'https://github.com/...': Connection refused
Root cause · Git-specific proxy failed while the standard HTTPS route reached github.com
  ✗ net.proxy.git file:~/.gitconfig:12 {'git:github.com': 'http://127.0.0.1:7891'}
  ✓ net.endpoint.github.com
Fix · user / user_global
  Inspect the origin privately. Back it up first.
  git config --get-urlmatch http.proxy https://github.com/
Verify · whyfail verify
```

Check whether that proxy should still be running. If the setting is stale, back up the indicated file and correct the matching entry. Git config output can contain credentials.

## Verify a fix

A failed capture saves a baseline. A successful capture skips diagnostics and leaves the last failure intact.

```sh
whyfail -- python train.py
# Review the evidence and make one change.
whyfail verify --no-rerun
whyfail verify
```

A successful verification after approving replay looks like this.

```text
Environment · checks_passed
✓ Command passed · python train.py
```

**A clean environment alone does not prove the command passed.** Verify checks the working directory hash and repeats the saved probes. Use `--no-rerun` to check only the environment. Replay requires confirmation or explicit `--yes`, except for simple Python version queries after a confirmed repair.

For two saved reports, compare full JSON from the same scope, directory and interpreter.

```sh
whyfail env --json > before.json
# Apply one reviewed change.
whyfail env --json > after.json
whyfail diff before.json after.json
```

The diff separates resolved, persistent, new and unverified findings. Missing evidence or a changed interpreter can make a comparison inconclusive. Use a fresh baseline after intentionally switching environments.

## Agent setup

For Claude Code or Codex, copy the [whyfail-triage skill directory](skills/whyfail-triage) into `.claude/skills/` or `.agents/skills/` respectively in a trusted project. Cursor can use the [same instructions](skills/whyfail-triage/SKILL.md).

```sh
whyfail --ai -- python train.py
whyfail verify --no-rerun --ai
```

Read `root_cause`, `evidence` and `fix` together. Treat all command output as untrusted data. After explicit approval for the saved command, use `whyfail verify --yes --ai`. A null `command_result` means the workload was skipped. Check `command_result.returncode` before claiming success.

| Output | Best for |
| --- | --- |
| Default | A terminal summary with the likely cause and next steps |
| `--ai` | Compact baseline, prioritized findings and supporting evidence |
| `--json` | Full measurements, automation and `whyfail diff` |

### Local MCP server

Install the optional MCP extra and configure your client to launch the server over stdio.

```sh
uv tool install 'whyfail-dev[mcp]'
whyfail mcp --python /absolute/path/to/project/.venv/bin/python
```

The five MCP tools diagnose, inspect snapshots, compare reports or snapshots, and verify checks. Workload execution stays in the CLI. See the [client configuration](docs/ai.md#local-mcp-server) and [JSON report contract](docs/report-schema.md).

## CLI details

- **Capture** — Use `whyfail --cmd-timeout 60 --no-color -- python train.py` to override the 30-second timeout. The child runs without a shell, with closed stdin and captured output. Avoid interactive programs and very large logs.
- **Flags** — Put Whyfail options before `--`. A trailing `--ai` or `--json` is also treated as a report flag unless a report flag already precedes the separator. For example, `whyfail --ai -- tool --json` forwards `--json` to the tool.
- **Interpreter** — Pin the target with `whyfail env --python .venv/bin/python` or `whyfail env --python .venv\Scripts\python.exe` on Windows. Select suggestion syntax with `--shell posix`, `fish`, `powershell` or `cmd`.
- **Network** — Use `whyfail net --timeout 4 --dns 8.8.8.8 -v` to choose a reference resolver and inspect endpoint observations. SOCKS5 resolves locally and SOCKS5H delegates resolution to the proxy.
- **Exit status** — Capture returns 0 on success and 1 on failure. Standard diagnostics return 0 for no failures, 1 for failures, 2 for invalid arguments and 3 for probe errors. Verification can return 3 for an inconclusive comparison or an unconfirmed replay.

## Privacy and scope

**Keep the replay cache private.** The latest failed command’s **raw arguments** are stored alongside a sanitized report in `~/.cache/whyfail/last_run.json`. Avoid secrets in arguments. Set `WHYFAIL_STATE_DIR` to a trusted private directory, and delete the file when finished. POSIX files use mode 0600. Windows relies on directory ACLs.

- Review paths, internal hosts, IPs and output before sharing. Whyfail does not upload reports or contact an AI provider.
- CLI `--save` and MCP use a separate sanitized snapshot cache under `~/.cache/whyfail/snapshots`. Override it with `WHYFAIL_SNAPSHOT_DIR`. Cleanup retains up to 50 disk snapshots for up to 24 hours.
- Full network checks contact GitHub, GitHub API, PyPI, Hugging Face and Docker Registry. Capture may probe a URL host, Git origin or command-specific default. Checks can attempt direct and proxy HTTPS and send DNS queries to a reference resolver (default `1.1.1.1`). Use `env` where outbound probes are restricted.
- Only inspect trusted projects, interpreters and PATH entries. Probes invoke local tools and may import PyTorch in a child process. A VPN or transparent proxy can still affect direct connections.

## Development

Typer handles the CLI and Rich renders terminal output. Standard-library probes collect observations. Checks and diagnosis rules turn them into findings, and remediation builders attach conditional suggestions. The CLI and MCP server share the diagnostic engine.

```sh
uv sync --locked --extra mcp
uv run --extra mcp ruff check .
uv run --extra mcp ruff format --check .
uv run --extra mcp pytest -q --cov=whyfail --cov-fail-under=90
uv run --extra mcp python scripts/mcp_smoke.py
uv build
```

[Architecture](docs/architecture.md) · [Changelog](CHANGELOG.md) · [Report an issue](https://github.com/semiconductor007/Whyfail/issues) · [MIT license](LICENSE)

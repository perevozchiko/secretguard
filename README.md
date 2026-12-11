# secretguard

Keeps your secrets away from AI coding agents on macOS and Linux.

Coding agents read files and run shell commands. One `cat .env`, `env`, or
`grep -r KEY .` and your API keys are in the model's context, in a transcript,
and sometimes in a commit. `secretguard` is a small native hook that sits in
front of the agent's tools and stops that from happening, while leaving
ordinary work alone.

It works with **Claude Code** today (PreToolUse, PostToolUse and
UserPromptSubmit hooks). It is a single C++20 binary with no dependencies and
takes about 4 ms per tool call.

```
$ secretguard check --cmd 'bash -c "cat .e\"nv\""'
DENY [path:.env] secretguard: reading .env is blocked because it holds secrets (rule .env). ...

$ secretguard check --cmd 'docker run --env-file .env app'
ALLOW
```

## What it does

**Blocks reading secret files**, however the read is spelled:

- `.env`, `.env.*`, `.envrc`, `*.pem`, `*.key`, `id_rsa`, `~/.ssh/*`, `~/.aws/credentials`,
  `~/.kube/config`, `~/.netrc`, `*.tfstate`, cloud CLI token stores, shell history and more
  (`.env.example`, `*.pub`, `known_hosts` stay readable)
- through any reader: `cat`, `less`, `head`, `sed`, `awk`, `cp`, `tar`, `curl -F f=@.env`,
  `git show HEAD:.env`, `git add .env`, `dd if=.env`, redirections like `< .env`
- through tricks: quoting (`.e"nv"`, `$'\x2eenv'`), globs (`.en*`, `.e?v`), symlinks,
  variables (`f=.env; cat $f`), `$(...)` and backticks, `bash -c`, `eval`, heredocs,
  `sudo`/`env`/`xargs`/`timeout` wrappers, `python -c`, `node -e`, `ruby -e`
- recursive searches that would sweep secret files in (`grep -r KEY .`, `rg --hidden`,
  `find -exec cat`), with a hint to add `--exclude='.env*'`

**Blocks dumping the environment**: `env`, `printenv`, `export -p`, `set`, `ps e`,
`echo $OPENAI_API_KEY`, `print(os.environ)`, `console.log(process.env)`.
`printenv PATH`, `env FOO=1 cmd` and `print(bool(os.environ.get("KEY")))` are fine.

**Blocks secret-manager reads**: `op read`, `aws secretsmanager get-secret-value`,
`gcloud auth print-access-token`, `vault kv get`, `kubectl get secret -o yaml`,
`gh auth token`, `security find-generic-password -w`, `sops -d` and others.
Running a program with secrets injected (`op run -- npm start`, `docker run --env-file`,
`source .env && ./app`) is allowed: the program gets the values, the agent does not.

**Knows your real secrets.** `secretguard index` reads your `.env` files, cloud
credential files and secret-named environment variables and stores only salted
SHA-256 fingerprints (file mode 0600, no values). From then on it recognises those
exact values anywhere: inside a file the agent opens, in a command line, in a URL
the agent fetches, in text the agent writes to disk, in tool output and in your
own prompts. This catches company-internal tokens that no regex knows about.

**Scans file contents, not just names.** Reading `config/prod.yml` is blocked
if line 3 holds a live Stripe key, with the line number in the message, and the
agent can still read the other lines with `offset`/`limit`.

**Detects common formats** without indexing: AWS, GitHub, GitLab, Slack, Stripe,
OpenAI, Anthropic, Google, Hugging Face, npm, PyPI, SendGrid, DigitalOcean,
private keys, JWTs, and high-entropy values assigned to secret-named variables.

**Protects itself.** The agent may not edit Claude Code settings files, the
secretguard config, fingerprints or audit log, or remove the binary. Only the
user-level config file is read, and nothing in the project or the environment
can switch the guard off.

**Fails closed.** If the hook cannot parse its input or hits an internal error,
the tool call is blocked (exit code 2) instead of silently allowed.

**Keeps an audit log** at `~/.local/state/secretguard/audit.jsonl`, with values redacted.

Every message tells the agent *why* the call was blocked and what to do
instead, so it can carry on with its task.

## Install

Requirements: CMake 3.16+ and a C++20 compiler (recent GCC, Clang or Apple Clang).

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
sudo cmake --install build          # installs /usr/local/bin/secretguard

secretguard install                 # adds the hooks to ~/.claude/settings.json
secretguard index                   # learn your secrets (run it in your project dirs too)
secretguard status
```

`secretguard install --project` writes to `.claude/settings.json` in the current
project instead, `--local` to `.claude/settings.local.json`. A backup of the
settings file is kept next to it (`*.bak-secretguard`). `secretguard uninstall`
removes only its own entries.

Restart Claude Code after installing so it picks up the hooks.

## Everyday use

```sh
secretguard keys .env               # variable names only, safe to show the agent
secretguard scan .                  # find secrets in a tree (exit 1 if any)
secretguard check --cmd 'grep -r TOKEN .'
secretguard check --read config/prod.yml
secretguard audit -n 20             # last decisions
```

The agent itself may run `secretguard keys`, `scan`, `check`, `status` and
`audit`; it may not run `install`, `uninstall` or `index`.

If you need to paste a secret into a prompt on purpose, start the prompt with
`!sg-allow`.

## Configuration

Optional, at `~/.config/secretguard/config.json` (or `$XDG_CONFIG_HOME/secretguard/config.json`):

```json
{
  "mode": "block",
  "fail_closed": true,
  "max_scan_bytes": 4194304,
  "allow_paths": ["~/work/demo/.env"],
  "deny_paths": ["~/vault/**", "**/secrets/*.yaml"]
}
```

- `mode`: `block` (default) denies; `ask` turns every deny into a Claude Code
  permission prompt for you; `monitor` only logs and warns.
- `fail_closed`: block on internal errors (default `true`).
- `allow_paths` / `deny_paths`: glob patterns (`*`, `?`, `[...]`, `**`, `~`) added to the built-in rules.

## Limits

This is a guardrail against accidents and careless agents, not a sandbox. Be honest
with yourself about what a hook can and cannot do:

- It reads commands, it does not run them. A determined program can still build a
  path at run time (`echo LmVudg== | base64 -d | xargs cat`) or read a file from a
  compiled binary. Tool output is scanned afterwards and the agent is told to stop,
  but by then the output is already in its context.
- If the hook times out, Claude Code lets the call through. Recent Claude Code
  versions support `"onFailure": "block"` on a hook entry if you want timeouts to block.
- Only Claude Code is supported for now. Cursor, Codex CLI and Gemini CLI adapters are planned.
- Tested on Linux. macOS support is written and set up in CI (`.github/workflows/ci.yml`), but has not run on a Mac yet.

For hard isolation, run the agent in a container or VM that never sees your
secrets, and use secretguard inside it as a second layer.

## Development

```sh
cmake -S . -B build -DBUILD_TESTING=ON -DSECRETGUARD_SANITIZE=ON
cmake --build build && ctest --test-dir build --output-on-failure
```

`tests/test_main.cpp` holds the unit tests (detection, false positives, shell
parsing, evasions, everyday commands that must stay allowed); `tests/e2e.sh`
drives the real binary the way Claude Code does.

## License

MIT

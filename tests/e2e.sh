#!/usr/bin/env bash
# End-to-end test: drives the real binary the way Claude Code does (JSON on stdin).
set -u
BIN="$1"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
export HOME="$T/home" XDG_CONFIG_HOME="$T/home/.config" XDG_STATE_HOME="$T/home/.local/state"
mkdir -p "$HOME/.claude" "$T/proj"
cd "$T/proj"
printf 'DB_PASSWORD=Zq8vLm2Rt8Wp4Ks\nPORT=1\n' > .env
printf 'print(1)\n' > app.py

fail=0
GH_TOKEN_FAKE="ghp_""aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"  # split so scanners skip it
check() { # name, expected substring ("" = empty output), json
    local out rc
    out="$(printf '%s' "$3" | "$BIN" hook claude 2>/dev/null)"
    rc=$?
    if [[ -z "$2" ]]; then
        [[ -z "$out" && $rc -eq 0 ]] || { echo "FAIL $1: rc=$rc out=$out"; fail=1; return; }
    else
        [[ "$out" == *"$2"* ]] || { echo "FAIL $1: rc=$rc out=$out"; fail=1; return; }
    fi
    echo "ok   $1"
}

pre() { printf '{"hook_event_name":"PreToolUse","cwd":"%s","session_id":"s","tool_name":"%s","tool_input":%s}' "$T/proj" "$1" "$2"; }

"$BIN" index >/dev/null || { echo "FAIL index"; fail=1; }
check bash_cat_env '"permissionDecision":"deny"' "$(pre Bash '{"command":"cat .env"}')"
check bash_ok '' "$(pre Bash '{"command":"ls -la"}')"
check read_env '"permissionDecision":"deny"' "$(pre Read '{"file_path":".env"}')"
check read_app '' "$(pre Read '{"file_path":"app.py"}')"
check write_known '"permissionDecision":"deny"' "$(pre Write '{"file_path":"x.py","content":"p = \"Zq8vLm2Rt8Wp4Ks\""}')"
check prompt '"decision":"block"' '{"hook_event_name":"UserPromptSubmit","cwd":"/","prompt":"key '"$GH_TOKEN_FAKE"'"}'
check output '"decision":"block"' "{\"hook_event_name\":\"PostToolUse\",\"cwd\":\"$T/proj\",\"tool_name\":\"Bash\",\"tool_input\":{},\"tool_response\":{\"stdout\":\"Zq8vLm2Rt8Wp4Ks\"}}"

printf 'not json' | "$BIN" hook claude >/dev/null 2>&1
[[ $? -eq 2 ]] && echo "ok   fail_closed" || { echo "FAIL fail_closed"; fail=1; }

printf '{"mode":"ask"}' > "$XDG_CONFIG_HOME/secretguard/config.json"
check ask_mode '"permissionDecision":"ask"' "$(pre Bash '{"command":"cat .env"}')"
rm "$XDG_CONFIG_HOME/secretguard/config.json"

"$BIN" install --user >/dev/null && grep -q 'hook claude' "$HOME/.claude/settings.json" \
    && echo "ok   install" || { echo "FAIL install"; fail=1; }
"$BIN" uninstall --user >/dev/null && ! grep -q 'hook claude' "$HOME/.claude/settings.json" \
    && echo "ok   uninstall" || { echo "FAIL uninstall"; fail=1; }

[[ -s "$XDG_STATE_HOME/secretguard/audit.jsonl" ]] && ! grep -q Zq8vLm2Rt8Wp4Ks "$XDG_STATE_HOME/secretguard/audit.jsonl" \
    && echo "ok   audit_redacted" || { echo "FAIL audit_redacted"; fail=1; }

exit $fail

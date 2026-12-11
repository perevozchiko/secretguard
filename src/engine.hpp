// The decision engine: given what an agent is about to do, decide whether it would
// expose a secret. Agent-neutral; adapters (Claude Code, ...) translate I/O.
#pragma once

#include <string>
#include <string_view>

#include "config.hpp"
#include "detect.hpp"
#include "json.hpp"
#include "paths.hpp"

namespace sg {

struct Decision {
    bool deny = false;
    std::string rule;    // short id for the audit log, e.g. "path:.env", "cmd:printenv"
    std::string reason;  // message shown to the agent / user

    static Decision allow() { return {}; }
    static Decision block(std::string rule, std::string reason) { return {true, std::move(rule), std::move(reason)}; }
};

struct Context {
    const PathPolicy& paths;
    const Fingerprints* fp;  // may be null
    const Config& cfg;
    std::string cwd;
};

// Before a tool runs. tool is the agent's tool name ("Read", "Bash", "mcp__x__y", ...).
Decision check_tool(const Context& ctx, const std::string& tool, const json::Value& input);

// A shell command, as the agent wants to run it.
Decision check_command(const Context& ctx, std::string_view command, int depth = 0);

// A prompt the user is about to send to the model.
Decision check_prompt(const Context& ctx, std::string_view prompt);

// After a tool ran: did its output carry a secret into the agent's context?
Decision check_output(const Context& ctx, const std::string& tool, const json::Value& response);

}  // namespace sg

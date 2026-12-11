#include <iostream>
#include <string>
#include <vector>

#include "app.hpp"

namespace {

const char* kUsage = R"(secretguard - keeps secrets away from AI coding agents

Usage:
  secretguard install [--user|--project|--local]   add hooks to Claude Code settings
  secretguard uninstall [--user|--project|--local] remove them
  secretguard index [FILES...] [--no-env]         learn your real secrets (salted hashes only)
  secretguard index --stdin                       learn secrets from stdin, one per line
  secretguard keys FILE...                        list variable names in a dotenv file, no values
  secretguard scan [PATHS...]                     find secrets in files (exit 1 if any)
  secretguard check [--cwd DIR] --cmd CMD | --read PATH | --prompt TEXT
                                                  show what the hook would decide
  secretguard status                              show setup
  secretguard audit [-n N]                        show the last decisions
  secretguard hook claude                         the Claude Code hook (reads JSON on stdin)
  secretguard version
)";

}  // namespace

int main(int argc, char** argv) {
    std::vector<std::string> args(argv + 1, argv + argc);
    if (args.empty() || args[0] == "help" || args[0] == "--help" || args[0] == "-h") {
        std::cout << kUsage;
        return args.empty() ? 64 : 0;
    }
    sg::Env env = sg::current_env();
    std::string cmd = args[0];
    std::vector<std::string> rest(args.begin() + 1, args.end());
    if (cmd == "hook") {
        if (rest.empty() || rest[0] != "claude") {
            std::cerr << "usage: secretguard hook claude\n";
            return 64;
        }
        return sg::cmd_hook_claude(env, std::cin, std::cout, std::cerr);
    }
    if (cmd == "install") return sg::cmd_install(env, rest, std::cout, std::cerr);
    if (cmd == "uninstall") return sg::cmd_uninstall(env, rest, std::cout, std::cerr);
    if (cmd == "index") return sg::cmd_index(env, rest, std::cin, std::cout, std::cerr);
    if (cmd == "keys") return sg::cmd_keys(env, rest, std::cout, std::cerr);
    if (cmd == "scan") return sg::cmd_scan(env, rest, std::cout, std::cerr);
    if (cmd == "check") return sg::cmd_check(env, rest, std::cout, std::cerr);
    if (cmd == "status" || cmd == "doctor") return sg::cmd_status(env, std::cout);
    if (cmd == "audit") return sg::cmd_audit(env, rest, std::cout);
    if (cmd == "version" || cmd == "--version") {
        std::cout << "secretguard " << sg::kVersion << "\n";
        return 0;
    }
    std::cerr << "unknown command: " << cmd << "\n" << kUsage;
    return 64;
}

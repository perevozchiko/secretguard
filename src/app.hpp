// Commands of the secretguard binary.
#pragma once

#include <iosfwd>
#include <string>
#include <vector>

#include "config.hpp"

namespace sg {

inline constexpr const char* kVersion = "0.1.0";

struct Env {
    Dirs dirs;
    std::string self_exe;
    std::string cwd;
};

Env current_env();

int cmd_hook_claude(const Env& env, std::istream& in, std::ostream& out, std::ostream& err);
int cmd_install(const Env& env, const std::vector<std::string>& args, std::ostream& out, std::ostream& err);
int cmd_uninstall(const Env& env, const std::vector<std::string>& args, std::ostream& out, std::ostream& err);
int cmd_index(const Env& env, const std::vector<std::string>& args, std::istream& in, std::ostream& out,
              std::ostream& err);
int cmd_keys(const Env& env, const std::vector<std::string>& args, std::ostream& out, std::ostream& err);
int cmd_scan(const Env& env, const std::vector<std::string>& args, std::ostream& out, std::ostream& err);
int cmd_check(const Env& env, const std::vector<std::string>& args, std::ostream& out, std::ostream& err);
int cmd_status(const Env& env, std::ostream& out);
int cmd_audit(const Env& env, const std::vector<std::string>& args, std::ostream& out);

// Exposed for tests.
std::string claude_settings_path(const Env& env, const std::string& scope);
bool install_into_settings(const std::string& path, const std::string& command, std::string* message);
bool uninstall_from_settings(const std::string& path, std::string* message);
void append_audit(const Dirs& dirs, const std::string& event, const std::string& tool, const std::string& decision,
                  const std::string& rule, const std::string& detail, const std::string& cwd,
                  const std::string& session);

}  // namespace sg

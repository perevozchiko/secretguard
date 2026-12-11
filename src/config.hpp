// User-level configuration. Only the user's own config directory is read: a project
// directory is writable by the agent, so it must not be able to relax the policy.
#pragma once

#include <string>
#include <vector>

namespace sg {

enum class Mode { Block, Ask, Monitor };

struct Config {
    Mode mode = Mode::Block;
    bool fail_closed = true;              // internal error => block
    bool scan_reads = true;               // scan contents of every file the agent reads
    size_t max_scan_bytes = 4 * 1024 * 1024;
    std::vector<std::string> allow_paths;  // globs; "~/" allowed
    std::vector<std::string> deny_paths;
    std::vector<std::string> scan_paths;
    bool loaded_from_file = false;
    std::string error;                     // non-empty if the file exists but could not be parsed
};

struct Dirs {
    std::string home;
    std::string config_dir;   // $XDG_CONFIG_HOME/secretguard or ~/.config/secretguard
    std::string state_dir;    // $XDG_STATE_HOME/secretguard or ~/.local/state/secretguard
    std::string config_file() const { return config_dir + "/config.json"; }
    std::string fingerprints_file() const { return config_dir + "/fingerprints"; }
    std::string audit_file() const { return state_dir + "/audit.jsonl"; }
};

Dirs default_dirs();
Config load_config(const Dirs& dirs);
const char* mode_name(Mode m);
bool ensure_dir(const std::string& path, unsigned mode = 0700);
std::string read_file(const std::string& path, size_t max_bytes, bool* ok = nullptr);

}  // namespace sg

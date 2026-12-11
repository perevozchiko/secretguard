// Which files hold secrets, which are scanned before reading, and which belong to the
// guard itself (agent may not modify them).
#pragma once

#include <string>
#include <string_view>
#include <vector>

#include "config.hpp"

namespace sg {

enum class Level { None = 0, Scan = 1, Deny = 2 };

struct PathVerdict {
    Level level = Level::None;
    bool protected_file = false;  // guard/agent settings: never modified by the agent
    std::string rule;             // pattern that matched
};

class PathPolicy {
public:
    PathPolicy(Dirs dirs, const Config& cfg, std::string self_exe = {});

    // path must already be absolute and normalized. Both it and its realpath are checked.
    PathVerdict classify(const std::string& abs_path) const;

    // Could a wildcard pattern (e.g. ".env*", "*.pem") name a secret file?
    bool pattern_targets_secrets(std::string_view pattern, std::string* example = nullptr) const;

    const Dirs& dirs() const { return dirs_; }

private:
    struct Rule {
        std::string pattern;  // absolute glob, or basename glob when it has no '/'
        Level level;
        bool protect;
    };
    Dirs dirs_;
    std::vector<Rule> rules_;
    std::vector<std::string> allow_;
    std::string self_exe_;

    PathVerdict classify_one(const std::string& path) const;
    std::string expand(const std::string& pattern) const;
};

// Expand "~", "$HOME", "${HOME}", make absolute against cwd, remove "." and "..".
std::string normalize_path(std::string_view path, const std::string& cwd, const std::string& home);
std::string real_path(const std::string& path);  // empty if it does not exist
std::string base_name(std::string_view path);
bool is_regular_file(const std::string& path, size_t* size = nullptr);
bool is_directory(const std::string& path);

}  // namespace sg

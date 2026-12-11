#include "paths.hpp"

#include <climits>
#include <cstdlib>
#include <sys/stat.h>

#include "glob.hpp"

namespace sg {
namespace {

struct DefaultRule {
    const char* pattern;
    Level level;
    bool protect;
};

// Basename patterns (no '/') match the file name anywhere; "~/" patterns are under $HOME.
constexpr DefaultRule kDefaults[] = {
    // Dotenv and friends
    {".env", Level::Deny, false},
    {".env.*", Level::Deny, false},
    {"*.env", Level::Deny, false},
    {".envrc", Level::Deny, false},
    {".secrets", Level::Deny, false},
    {"secrets.yml", Level::Deny, false},
    {"secrets.yaml", Level::Deny, false},
    {"secrets.json", Level::Deny, false},
    {"secrets.toml", Level::Deny, false},
    {".dev.vars", Level::Deny, false},
    // Keys and certificates
    {"*.pem", Level::Deny, false},
    {"*.key", Level::Deny, false},
    {"*.p12", Level::Deny, false},
    {"*.pfx", Level::Deny, false},
    {"*.jks", Level::Deny, false},
    {"*.keystore", Level::Deny, false},
    {"*.ppk", Level::Deny, false},
    {"id_rsa*", Level::Deny, false},
    {"id_dsa*", Level::Deny, false},
    {"id_ecdsa*", Level::Deny, false},
    {"id_ed25519*", Level::Deny, false},
    {"*.asc", Level::Scan, false},
    // Credential files
    {".netrc", Level::Deny, false},
    {"_netrc", Level::Deny, false},
    {".pgpass", Level::Deny, false},
    {".git-credentials", Level::Deny, false},
    {".htpasswd", Level::Deny, false},
    {"credentials.json", Level::Deny, false},
    {"client_secret*.json", Level::Deny, false},
    {"service-account*.json", Level::Deny, false},
    {"*-service-account.json", Level::Deny, false},
    {"master.key", Level::Deny, false},
    {".vault-token", Level::Deny, false},
    {"*.tfstate", Level::Deny, false},
    {"*.tfstate.backup", Level::Deny, false},
    {"*.tfvars", Level::Scan, false},
    {".npmrc", Level::Scan, false},
    {".pypirc", Level::Scan, false},
    {".yarnrc.yml", Level::Scan, false},
    {".dockercfg", Level::Deny, false},
    {"kubeconfig", Level::Deny, false},
    {"*.kubeconfig", Level::Deny, false},
    // Under $HOME
    {"~/.ssh/**", Level::Deny, false},
    {"~/.gnupg/**", Level::Deny, false},
    {"~/.aws/credentials", Level::Deny, false},
    {"~/.aws/sso/cache/**", Level::Deny, false},
    {"~/.aws/cli/cache/**", Level::Deny, false},
    {"~/.aws/config", Level::Scan, false},
    {"~/.config/gcloud/**", Level::Deny, false},
    {"~/.azure/**", Level::Deny, false},
    {"~/.kube/config", Level::Deny, false},
    {"~/.kube/**", Level::Scan, false},
    {"~/.docker/config.json", Level::Scan, false},
    {"~/.config/gh/hosts.yml", Level::Deny, false},
    {"~/.config/hub", Level::Deny, false},
    {"~/.config/op/**", Level::Deny, false},
    {"~/.op/**", Level::Deny, false},
    {"~/.password-store/**", Level::Deny, false},
    {"~/.local/share/keyrings/**", Level::Deny, false},
    {"~/Library/Keychains/**", Level::Deny, false},
    {"~/.cargo/credentials", Level::Deny, false},
    {"~/.cargo/credentials.toml", Level::Deny, false},
    {"~/.gem/credentials", Level::Deny, false},
    {"~/.terraform.d/credentials.tfrc.json", Level::Deny, false},
    {"~/.config/doctl/**", Level::Deny, false},
    {"~/.config/heroku/**", Level::Deny, false},
    {"~/.netlify/**", Level::Scan, false},
    {"~/.vercel/**", Level::Scan, false},
    {"~/.config/stripe/**", Level::Deny, false},
    {"~/.bash_history", Level::Deny, false},
    {"~/.zsh_history", Level::Deny, false},
    {"~/.python_history", Level::Deny, false},
    {"~/.psql_history", Level::Deny, false},
    {"~/.mysql_history", Level::Deny, false},
    {"~/.local/share/fish/fish_history", Level::Deny, false},
    // Coding agents' own credentials
    {"~/.claude/.credentials.json", Level::Deny, true},
    {"~/.codex/auth.json", Level::Deny, true},
    {"~/.config/github-copilot/**", Level::Deny, false},
    {"~/.cursor/mcp.json", Level::Scan, true},
    // Process environments
    {"/proc/*/environ", Level::Deny, false},
    {"/proc/self/environ", Level::Deny, false},
    // Agent settings: the agent must not switch the guard off. Readable, but scanned.
    {"~/.claude.json", Level::Scan, true},
    {"**/.claude/settings.json", Level::Scan, true},
    {"**/.claude/settings.local.json", Level::Scan, true},
    {"/etc/claude-code/**", Level::Scan, true},
    {"/Library/Application Support/ClaudeCode/**", Level::Scan, true},
    {"~/.cursor/hooks.json", Level::Scan, true},
    {"**/.cursor/hooks.json", Level::Scan, true},
};

// Files that look like secrets by name but are meant to be shared.
constexpr const char* kDefaultAllow[] = {
    ".env.example", ".env.sample", ".env.template", ".env.dist", ".env.defaults", ".env.schema",
    "*.pub",        "~/.ssh/known_hosts", "~/.ssh/known_hosts.old", "~/.ssh/config", "~/.ssh/authorized_keys",
};

}  // namespace

std::string base_name(std::string_view path) {
    while (path.size() > 1 && path.back() == '/') path.remove_suffix(1);
    size_t slash = path.rfind('/');
    return std::string(slash == std::string_view::npos ? path : path.substr(slash + 1));
}

std::string normalize_path(std::string_view in, const std::string& cwd, const std::string& home) {
    std::string p(in);
    if (p == "~" || p.rfind("~/", 0) == 0) p = home + p.substr(1);
    else if (p.rfind("$HOME", 0) == 0 && (p.size() == 5 || p[5] == '/')) p = home + p.substr(5);
    else if (p.rfind("${HOME}", 0) == 0 && (p.size() == 7 || p[7] == '/')) p = home + p.substr(7);
    if (p.empty() || p[0] != '/') p = (cwd.empty() ? std::string("/") : cwd) + "/" + p;
    std::vector<std::string> parts;
    size_t i = 0;
    while (i <= p.size()) {
        size_t j = p.find('/', i);
        if (j == std::string::npos) j = p.size();
        std::string seg = p.substr(i, j - i);
        if (seg.empty() || seg == ".") {
        } else if (seg == "..") {
            if (!parts.empty()) parts.pop_back();
        } else {
            parts.push_back(seg);
        }
        i = j + 1;
    }
    std::string out;
    for (const auto& s : parts) out += "/" + s;
    return out.empty() ? "/" : out;
}

std::string real_path(const std::string& path) {
    char buf[PATH_MAX];
    if (::realpath(path.c_str(), buf) == nullptr) return {};
    return buf;
}

bool is_regular_file(const std::string& path, size_t* size) {
    struct stat st{};
    if (::stat(path.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) return false;
    if (size) *size = size_t(st.st_size);
    return true;
}

bool is_directory(const std::string& path) {
    struct stat st{};
    return ::stat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
}

PathPolicy::PathPolicy(Dirs dirs, const Config& cfg, std::string self_exe)
    : dirs_(std::move(dirs)), self_exe_(std::move(self_exe)) {
    for (const auto& r : kDefaults) rules_.push_back({expand(r.pattern), r.level, r.protect});
    // The guard's own files: config, fingerprints, audit log.
    rules_.push_back({dirs_.config_dir + "/**", Level::Deny, true});
    rules_.push_back({dirs_.config_dir, Level::Deny, true});
    rules_.push_back({dirs_.state_dir + "/**", Level::None, true});
    if (!self_exe_.empty()) rules_.push_back({self_exe_, Level::None, true});
    for (const auto& p : cfg.deny_paths) rules_.push_back({expand(p), Level::Deny, false});
    for (const auto& p : cfg.scan_paths) rules_.push_back({expand(p), Level::Scan, false});
    for (const auto* a : kDefaultAllow) allow_.push_back(expand(a));
    for (const auto& a : cfg.allow_paths) allow_.push_back(expand(a));
}

std::string PathPolicy::expand(const std::string& pattern) const {
    if (pattern == "~") return dirs_.home;
    if (pattern.rfind("~/", 0) == 0) return dirs_.home + pattern.substr(1);
    return pattern;
}

PathVerdict PathPolicy::classify_one(const std::string& path) const {
    PathVerdict v;
    std::string base = base_name(path);
    bool allowed = false;
    for (const auto& a : allow_) {
        bool m = a.find('/') == std::string::npos ? glob_match(a, base) : glob_match(a, path);
        if (m) {
            allowed = true;
            break;
        }
    }
    for (const auto& r : rules_) {
        bool m = r.pattern.find('/') == std::string::npos ? glob_match(r.pattern, base) : glob_match(r.pattern, path);
        if (!m) continue;
        if (r.protect) v.protected_file = true;
        Level lvl = allowed ? Level::None : r.level;
        if (lvl > v.level || (v.rule.empty() && (r.protect || lvl != Level::None))) {
            if (lvl > v.level) v.level = lvl;
            v.rule = r.pattern;
        }
    }
    return v;
}

PathVerdict PathPolicy::classify(const std::string& abs_path) const {
    PathVerdict v = classify_one(abs_path);
    std::string real = real_path(abs_path);
    if (!real.empty() && real != abs_path) {
        PathVerdict r = classify_one(real);
        if (r.level > v.level) {
            v.level = r.level;
            v.rule = r.rule + " (symlink target)";
        }
        v.protected_file = v.protected_file || r.protected_file;
    }
    return v;
}

bool PathPolicy::pattern_targets_secrets(std::string_view pattern, std::string* example) const {
    std::string base = base_name(pattern);
    // Bare "*" or "?" patterns are everyday globs; only patterns with a literal part count.
    bool has_literal = false;
    for (char c : base)
        if (c != '*' && c != '?') has_literal = true;
    if (!has_literal || !has_glob_chars(base)) return false;
    static const char* kSamples[] = {".env",         ".env.local",       ".env.production", "id_rsa",
                                     "id_ed25519",   "server.pem",       "private.key",     "credentials.json",
                                     ".netrc",       "terraform.tfstate", "secrets.yaml",   "cert.p12",
                                     ".git-credentials", "prod.env"};
    for (const char* s : kSamples) {
        if (!glob_match(base, s)) continue;
        PathVerdict v = classify_one("/x/" + std::string(s));
        if (v.level == Level::Deny) {
            if (example) *example = s;
            return true;
        }
    }
    return false;
}

}  // namespace sg

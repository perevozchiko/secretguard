#include "engine.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <dirent.h>
#include <glob.h>
#include <set>
#include <sstream>
#include <vector>

#include "glob.hpp"
#include "shell.hpp"

namespace sg {
namespace {

constexpr int kMaxShellDepth = 4;
constexpr size_t kMaxGlobMatches = 2000;
constexpr size_t kMaxWalkEntries = 20000;
constexpr int kMaxWalkDepth = 12;

const std::string kKeysHint =
    "To see which variables a dotenv file defines without their values, run: secretguard keys <file>.";

bool contains(std::initializer_list<const char*> list, std::string_view s) {
    for (const char* x : list)
        if (s == x) return true;
    return false;
}

bool starts_with(std::string_view s, std::string_view p) { return s.substr(0, p.size()) == p; }

std::string describe_findings(std::string_view text, const std::vector<Finding>& findings, size_t base_line = 1) {
    std::ostringstream os;
    std::set<std::string> seen;
    size_t shown = 0;
    for (const auto& f : findings) {
        std::string item = f.rule + " on line " + std::to_string(base_line - 1 + line_of(text, f.offset));
        if (!seen.insert(item).second) continue;
        if (shown++) os << ", ";
        os << item;
        if (shown == 5) {
            if (findings.size() > 5) os << ", ...";
            break;
        }
    }
    return os.str();
}

std::string rules_of(const std::vector<Finding>& findings) {
    std::set<std::string> rules;
    for (const auto& f : findings) rules.insert(f.rule);
    std::string out;
    for (const auto& r : rules) out += (out.empty() ? "" : ",") + r;
    return out;
}

bool looks_binary(std::string_view data) {
    return data.substr(0, 8192).find('\0') != std::string_view::npos;
}

// Lines [first, first+count) of text (1-based). Returns the slice and sets base line.
std::string_view slice_lines(std::string_view text, size_t first, size_t count) {
    if (first <= 1 && count == SIZE_MAX) return text;
    size_t pos = 0, line = 1;
    while (line < first && pos < text.size()) {
        size_t nl = text.find('\n', pos);
        if (nl == std::string_view::npos) return {};
        pos = nl + 1;
        ++line;
    }
    size_t end = pos;
    for (size_t n = 0; n < count && end < text.size(); ++n) {
        size_t nl = text.find('\n', end);
        end = nl == std::string_view::npos ? text.size() : nl + 1;
    }
    return text.substr(pos, end - pos);
}

// Scan a file's contents. Returns a description of findings, empty if clean or unreadable.
std::string scan_file(const Context& ctx, const std::string& path, size_t first_line = 1,
                      size_t line_count = SIZE_MAX, std::string* rule = nullptr) {
    size_t size = 0;
    if (!is_regular_file(path, &size)) return {};
    bool ok = false;
    std::string data = read_file(path, ctx.cfg.max_scan_bytes, &ok);
    if (!ok || looks_binary(data)) return {};
    std::string_view part = slice_lines(data, first_line, line_count);
    auto findings = scan_text(part, ctx.fp);
    if (findings.empty()) return {};
    if (rule) *rule = rules_of(findings);
    return describe_findings(part, findings, first_line);
}

Decision deny_secret_path(const std::string& shown, const PathVerdict& v, std::string_view action) {
    std::string reason = "secretguard: " + std::string(action) + " " + shown +
                         " is blocked because it holds secrets (rule " + v.rule +
                         "). Do not try another way to read it. If you need a value from it, ask the user. " +
                         kKeysHint;
    return Decision::block("path:" + v.rule, reason);
}

Decision deny_protected(const std::string& shown, const PathVerdict& v) {
    return Decision::block("protected:" + v.rule,
                           "secretguard: " + shown +
                               " configures the agent or secretguard itself, so the agent may not change it. "
                               "Ask the user to edit it.");
}

// ---------------------------------------------------------------------------------
// Files

Decision check_read_path(const Context& ctx, const std::string& raw, size_t first_line, size_t line_count,
                         bool scan_contents, std::string_view action) {
    std::string abs = normalize_path(raw, ctx.cwd, ctx.paths.dirs().home);
    PathVerdict v = ctx.paths.classify(abs);
    if (v.level == Level::Deny) return deny_secret_path(raw, v, action);
    if (v.level == Level::Scan || (scan_contents && ctx.cfg.scan_reads)) {
        std::string rule;
        std::string found = scan_file(ctx, abs, first_line, line_count, &rule);
        if (!found.empty()) {
            return Decision::block("content:" + rule,
                                   "secretguard: " + raw + " contains secrets (" + found +
                                       "). The read was blocked so the values stay out of this session. "
                                       "You may read other parts of the file with offset/limit, or ask the user "
                                       "to move the secret into an environment variable.");
        }
    }
    return Decision::allow();
}

Decision check_write_path(const Context& ctx, const std::string& raw, std::string_view content, bool reveals_old) {
    std::string abs = normalize_path(raw, ctx.cwd, ctx.paths.dirs().home);
    PathVerdict v = ctx.paths.classify(abs);
    if (v.protected_file) return deny_protected(raw, v);
    if (v.level == Level::Deny) {
        // Editing shows the surrounding file content back to the agent; writing does not.
        if (reveals_old) return deny_secret_path(raw, v, "editing");
        return Decision::allow();  // a secrets file is where secrets belong
    }
    auto findings = scan_text(content, ctx.fp);
    if (!findings.empty()) {
        return Decision::block("hardcode:" + rules_of(findings),
                               "secretguard: the new content for " + raw + " contains a secret (" +
                                   describe_findings(content, findings) +
                                   "). Do not hardcode secrets in files; read them from an environment variable "
                                   "(for example os.environ / process.env) and keep the value in .env.");
    }
    return Decision::allow();
}

// ---------------------------------------------------------------------------------
// Shell

Decision check_code_string(const Context& ctx, std::string_view code, int depth);

std::string join(const std::vector<std::string>& v, size_t from = 0) {
    std::string out;
    for (size_t i = from; i < v.size(); ++i) out += (i > from ? " " : "") + v[i];
    return out;
}

bool has_flag(const std::vector<std::string>& argv, std::initializer_list<const char*> flags) {
    for (size_t i = 1; i < argv.size(); ++i)
        for (const char* f : flags)
            if (argv[i] == f || (std::strlen(f) > 2 && starts_with(argv[i], std::string(f) + "="))) return true;
    return false;
}

// Short-flag cluster test: "-rn" contains 'r'.
bool has_short(const std::vector<std::string>& argv, char c) {
    for (size_t i = 1; i < argv.size(); ++i) {
        const auto& a = argv[i];
        if (a.size() >= 2 && a[0] == '-' && a[1] != '-' && a.find(c) != std::string::npos) return true;
    }
    return false;
}

size_t index_of(const std::vector<std::string>& argv, std::string_view word, size_t from = 1) {
    for (size_t i = from; i < argv.size(); ++i)
        if (argv[i] == word) return i;
    return SIZE_MAX;
}

// Commands that print secret values: secret managers, cloud CLIs, keychains.
const char* secret_cli_rule(const std::string& name, const std::vector<std::string>& a) {
    auto sub = [&](std::initializer_list<const char*> words) {
        // words must appear in order as the leading non-option arguments
        size_t i = 1;
        for (const char* w : words) {
            while (i < a.size() && !a[i].empty() && a[i][0] == '-') ++i;
            if (i >= a.size() || a[i] != w) return false;
            ++i;
        }
        return true;
    };
    if (name == "op") {
        if (sub({"read"}) || sub({"inject"})) return "op read";
        if (sub({"item", "get"}) && has_flag(a, {"--reveal"})) return "op item get --reveal";
        if (sub({"document", "get"})) return "op document get";
    }
    if (name == "aws") {
        if (sub({"secretsmanager", "get-secret-value"}) || sub({"secretsmanager", "batch-get-secret-value"}))
            return "aws secretsmanager get-secret-value";
        if ((sub({"ssm", "get-parameter"}) || sub({"ssm", "get-parameters"}) || sub({"ssm", "get-parameters-by-path"})) &&
            has_flag(a, {"--with-decryption"}))
            return "aws ssm --with-decryption";
        if (sub({"configure", "get"}) || sub({"configure", "export-credentials"})) return "aws configure get";
        if (sub({"sts", "get-session-token"}) || sub({"sts", "assume-role"}) || sub({"sts", "get-federation-token"}))
            return "aws sts credentials";
        if (sub({"ecr", "get-login-password"}) || sub({"iam", "create-access-key"})) return "aws credentials";
    }
    if (name == "gcloud") {
        if (sub({"secrets", "versions", "access"})) return "gcloud secrets versions access";
        if (sub({"auth", "print-access-token"}) || sub({"auth", "print-identity-token"}) ||
            sub({"auth", "application-default", "print-access-token"}))
            return "gcloud auth print-*-token";
    }
    if (name == "az") {
        if (sub({"keyvault", "secret", "show"}) || sub({"keyvault", "secret", "download"})) return "az keyvault secret";
        if (sub({"account", "get-access-token"})) return "az account get-access-token";
    }
    if (name == "vault") {
        if (sub({"kv", "get"}) || sub({"read"}) || sub({"print", "token"})) return "vault read";
    }
    if (name == "kubectl" || name == "oc") {
        bool get = index_of(a, "get") != SIZE_MAX;
        bool secret_obj = false;
        for (size_t i = 1; i < a.size(); ++i)
            if (starts_with(a[i], "secret")) secret_obj = true;
        bool output = false;
        for (size_t i = 1; i < a.size(); ++i)
            if (a[i] == "-o" || starts_with(a[i], "-o") || starts_with(a[i], "--output")) output = true;
        if (get && secret_obj && output) return "kubectl get secret -o";
        if (index_of(a, "view-secret") != SIZE_MAX) return "kubectl view-secret";
        if (sub({"config", "view"}) && has_flag(a, {"--raw"})) return "kubectl config view --raw";
    }
    if (name == "gh") {
        if (sub({"auth", "token"})) return "gh auth token";
        if (sub({"auth", "status"}) && (has_flag(a, {"--show-token"}) || has_short(a, 't'))) return "gh auth status -t";
    }
    if (name == "vercel" && (sub({"env", "pull"}) || sub({"env", "get"}))) return "vercel env pull";
    if (name == "netlify" && (sub({"env:get"}) || sub({"env:list"}))) return "netlify env";
    if (name == "heroku" && (sub({"config"}) || sub({"config:get"}))) return "heroku config";
    if (name == "doppler" && (sub({"secrets"}) || sub({"secrets", "get"}) || sub({"secrets", "download"})))
        return "doppler secrets";
    if (name == "infisical" && (sub({"secrets"}) || sub({"export"}))) return "infisical secrets";
    if (name == "railway" && sub({"variables"})) return "railway variables";
    if (name == "security" &&
        (((sub({"find-generic-password"}) || sub({"find-internet-password"})) && (has_short(a, 'w') || has_short(a, 'g'))) ||
         sub({"dump-keychain"})))
        return "security find-*-password";
    if (name == "secret-tool" && sub({"lookup"})) return "secret-tool lookup";
    if (name == "pass") {
        if (a.size() >= 2 && !contains({"ls", "list", "find", "search", "init", "git", "generate", "insert", "edit",
                                        "rm", "mv", "cp", "--help", "help", "version"},
                                       a[1]))
            return "pass show";
    }
    if (name == "gopass" && (sub({"show"}) || sub({"cat"}))) return "gopass show";
    if (name == "git" && (sub({"credential", "fill"}) || sub({"credential-store", "get"}))) return "git credential fill";
    if (name == "sops" && (has_flag(a, {"--decrypt"}) || has_short(a, 'd'))) return "sops --decrypt";
    if ((name == "gpg" || name == "gpg2") && (has_flag(a, {"--decrypt", "--export-secret-keys"}) || has_short(a, 'd')))
        return "gpg --decrypt";
    if (name == "age" && (has_flag(a, {"--decrypt"}) || has_short(a, 'd'))) return "age --decrypt";
    if (name == "ansible-vault" && (sub({"view"}) || sub({"decrypt"}))) return "ansible-vault view";
    if (name == "dotenvx" && (sub({"get"}) || sub({"decrypt"}))) return "dotenvx get";
    if (name == "chamber" && (sub({"read"}) || sub({"export"}))) return "chamber read";
    if (name == "terraform" && sub({"output"}) && (has_flag(a, {"-json", "-raw"}))) return "terraform output";
    if ((name == "rails" || name == "bin/rails") && sub({"credentials:show"})) return "rails credentials:show";
    if (name == "npm" && sub({"config", "get"}) && join(a).find("_auth") != std::string::npos) return "npm auth token";
    if (name == "systemctl" && sub({"show-environment"})) return "systemctl show-environment";
    if (name == "launchctl" && sub({"getenv"})) return "launchctl getenv";
    return nullptr;
}

// "$OPENAI_API_KEY" / "${GITHUB_TOKEN}" inside a word as written.
std::string secret_var_in(std::string_view raw) {
    for (size_t i = 0; i < raw.size(); ++i) {
        if (raw[i] != '$') continue;
        size_t j = i + 1;
        bool brace = j < raw.size() && raw[j] == '{';
        if (brace) ++j;
        if (j < raw.size() && raw[j] == '!') ++j;  // ${!prefix*}
        size_t start = j;
        while (j < raw.size() && (std::isalnum(static_cast<unsigned char>(raw[j])) || raw[j] == '_')) ++j;
        std::string name(raw.substr(start, j - start));
        if (!name.empty() && is_secret_name(name)) return name;
    }
    return {};
}

bool is_interpreter(const std::string& name) {
    if (starts_with(name, "python") || starts_with(name, "pypy")) return true;
    return contains({"node", "nodejs", "deno", "bun", "ruby", "perl", "php", "osascript", "Rscript", "lua", "luajit",
                     "julia", "tclsh", "pwsh", "powershell", "jshell", "irb"},
                    name);
}

bool is_shell(const std::string& name) {
    return contains({"sh", "bash", "zsh", "dash", "ksh", "fish", "ash", "busybox"}, name);
}

// Commands whose file arguments are only touched by name/metadata, or consumed without
// printing them (ssh keys, dotenv files loaded into the environment).
bool is_metadata_command(const std::string& name) {
    return contains({"ls",    "stat",  "test",  "[",     "[[",      "touch",  "mkdir",    "file",   "wc",
                     "du",    "realpath", "readlink", "basename", "dirname", "rm", "rmdir", "chmod", "chown",
                     "chgrp", "source", ".",   "ssh-add", "ssh",    "mosh",   "ssh-keygen", "ls-files",
                     "exa",   "eza",   "tree",  "lsof",  "getfacl", "xattr",  "unlink",   "shred",   "srm",
                     "cd",    "pushd", "which", "type",  "command", "export", "unset",    "echo",    "printf",
                     "print", "true",  "false", "sleep", "kill",  "pkill",  "man",      "help",   "direnv",
                     "dotenv", "op",   "doppler", "infisical", "vault", "aws", "gcloud", "az", "kubectl",
                     "docker", "docker-compose", "podman", "make"},
                    name);
}

// Commands that print the contents of the files they are given.
bool is_reader(const std::string& name) {
    return contains({"cat",  "tac",     "less",   "more",   "head",  "tail",  "bat",    "batcat", "nl",
                     "od",   "xxd",     "hexdump", "strings", "sed",  "awk",   "gawk",   "mawk",   "jq",
                     "yq",   "base64",  "base32", "sort",   "uniq",  "cut",   "diff",   "colordiff", "cmp",
                     "column", "fold",  "expand", "iconv",  "openssl", "grep", "egrep",  "fgrep",  "rg",
                     "ag",   "ack",     "view",   "vim",    "vi",    "nano",  "emacs",  "pr",     "fmt",
                     "paste", "join",   "comm",   "look",   "tr",    "rev",   "zcat",   "gzip",   "bzcat",
                     "xzcat", "zless",  "unzip",  "tar",    "zip",   "7z",    "cp",     "mv",     "ln",
                     "rsync", "scp",    "install", "dd",    "curl",  "wget",  "http",   "nc",     "ncat",
                     "socat", "split",  "csplit", "tee",    "md5sum", "sha256sum"},
                    name);
}

// Option names whose value is a file the tool consumes without printing.
bool is_consumer_option(const std::string& name, const std::string& opt) {
    if (contains({"ssh", "scp", "sftp", "ssh-copy-id", "mosh", "autossh", "sshfs"}, name) && (opt == "-i" || opt == "-F"))
        return true;
    return contains({"--env-file", "--cert", "--key", "--cacert", "--capath", "--kubeconfig", "--keyfile",
                     "--identity-file", "--ssh-key", "--private-key", "--credentials-file", "--secret-file"},
                    opt);
}

// grep/rg: which positional is the pattern (not a file).
struct GrepArgs {
    std::vector<std::string> files;
    std::vector<std::string> excludes;  // basename globs
    std::vector<std::string> exclude_dirs;
    std::vector<std::string> rg_globs;  // -g patterns
};

GrepArgs parse_grep(const std::string& name, const std::vector<std::string>& a) {
    GrepArgs g;
    bool pattern_given = false;
    bool is_rg = name == "rg" || name == "ag" || name == "ack";
    static const char* kGrepValueOpts[] = {"-e", "-f", "-m", "-A", "-B", "-C", "-d", "-D", "--include", "--exclude",
                                           "--exclude-dir", "--regexp", "--file", "--max-count", "--label"};
    static const char* kRgValueOpts[] = {"-e", "-f", "-m", "-A", "-B", "-C", "-g", "--glob", "-t", "-T", "--type",
                                         "--type-not", "-j", "-M", "--max-depth", "--iglob", "-E", "--encoding",
                                         "--regexp", "--file", "--max-count", "--sort", "--sortr", "-r", "--replace"};
    bool end_opts = false;
    for (size_t i = 1; i < a.size(); ++i) {
        const std::string& w = a[i];
        if (!end_opts && w == "--") {
            end_opts = true;
            continue;
        }
        if (!end_opts && w.size() > 1 && w[0] == '-') {
            auto takes_value = [&](const std::string& opt) {
                if (is_rg) {
                    for (const char* o : kRgValueOpts)
                        if (opt == o) return true;
                } else {
                    for (const char* o : kGrepValueOpts)
                        if (opt == o) return true;
                }
                return false;
            };
            std::string opt = w, val;
            size_t eq = w.find('=');
            if (starts_with(w, "--") && eq != std::string::npos) {
                opt = w.substr(0, eq);
                val = w.substr(eq + 1);
            } else if (takes_value(w) && i + 1 < a.size()) {
                val = a[++i];
            } else {
                if (!is_rg && w.size() > 2 && w[1] != '-' && (w.back() == 'e' || w.back() == 'f') && i + 1 < a.size()) {
                    // "-ie PATTERN"
                    val = a[++i];
                    pattern_given = true;
                }
                continue;
            }
            if (opt == "-e" || opt == "--regexp" || opt == "-f" || opt == "--file") pattern_given = true;
            if (opt == "--exclude") g.excludes.push_back(val);
            if (opt == "--exclude-dir") g.exclude_dirs.push_back(val);
            if (opt == "-g" || opt == "--glob" || opt == "--iglob") g.rg_globs.push_back(val);
            continue;
        }
        if (!pattern_given) {
            pattern_given = true;
            continue;
        }
        g.files.push_back(w);
    }
    return g;
}

bool grep_excluded(const GrepArgs& g, const std::string& base, bool is_dir) {
    for (const auto& e : (is_dir ? g.exclude_dirs : g.excludes))
        if (glob_match(e, base) || (base[0] == '.' && glob_match("." + e, base))) return true;
    for (const auto& pat : g.rg_globs) {
        if (pat.empty() || pat[0] != '!') continue;
        std::string p = pat.substr(1);
        while (starts_with(p, "**/")) p = p.substr(3);
        if (glob_match(p, base) || glob_match(p, "." + base.substr(base[0] == '.' ? 1 : 0))) return true;
    }
    return false;
}

// Walk directories looking for a secret file the recursive search would read.
std::string find_secret_file(const Context& ctx, const std::string& root, const GrepArgs* g, bool skip_hidden,
                             const std::vector<std::string>* name_filters, bool follow_links = false) {
    size_t seen = 0;
    std::vector<std::pair<std::string, int>> stack{{root, 0}};
    while (!stack.empty()) {
        auto [dir, depth] = stack.back();
        stack.pop_back();
        DIR* d = ::opendir(dir.c_str());
        if (!d) continue;
        while (dirent* e = ::readdir(d)) {
            std::string name = e->d_name;
            if (name == "." || name == "..") continue;
            if (++seen > kMaxWalkEntries) {
                ::closedir(d);
                return {};
            }
            std::string path = dir + "/" + name;
            bool is_dir = e->d_type == DT_DIR || (e->d_type == DT_UNKNOWN && is_directory(path));
            if (skip_hidden && name[0] == '.') continue;
            if (g && grep_excluded(*g, name, is_dir)) continue;
            if (is_dir) {
                if (name == ".git" || name == "node_modules") continue;
                if (depth + 1 < kMaxWalkDepth && e->d_type != DT_LNK) stack.push_back({path, depth + 1});
                continue;
            }
            // grep -r, rg and find skip symlinked files unless told to follow them.
            if (e->d_type == DT_LNK && !follow_links) continue;
            if (name_filters && !name_filters->empty()) {
                bool any = false;
                for (const auto& f : *name_filters)
                    if (glob_match(f, name)) any = true;
                if (!any) continue;
            }
            if (ctx.paths.classify(path).level == Level::Deny) {
                ::closedir(d);
                return path;
            }
        }
        ::closedir(d);
    }
    return {};
}

std::string relative_to(const std::string& path, const std::string& base) {
    if (starts_with(path, base + "/")) return path.substr(base.size() + 1);
    return path;
}

Decision check_recursive_search(const Context& ctx, const std::string& name, const std::vector<std::string>& a) {
    bool recursive = false, skip_hidden = false;
    if (name == "grep" || name == "egrep" || name == "fgrep") {
        recursive = has_short(a, 'r') || has_short(a, 'R') || has_flag(a, {"--recursive", "--dereference-recursive"}) ||
                    (index_of(a, "-d") != SIZE_MAX && index_of(a, "recurse") != SIZE_MAX) ||
                    has_flag(a, {"--directories"});
    } else if (name == "rg" || name == "ag" || name == "ack") {
        bool hidden = has_flag(a, {"--hidden", "--unrestricted", "--no-ignore", "-uu", "-uuu", "--all-types"});
        bool u = false;
        for (size_t i = 1; i < a.size(); ++i)
            if (a[i] == "-u" || a[i] == "-uu" || a[i] == "-uuu") u = true;
        // rg skips hidden and git-ignored files by default; .env files are both, so plain rg is fine.
        if (!hidden && !u) return Decision::allow();
        recursive = true;
        skip_hidden = !hidden && !(index_of(a, "-uu") != SIZE_MAX || index_of(a, "-uuu") != SIZE_MAX);
    } else {
        return Decision::allow();
    }
    if (!recursive) return Decision::allow();
    GrepArgs g = parse_grep(name, a);
    std::vector<std::string> roots = g.files;
    if (roots.empty()) roots.push_back(".");
    for (const auto& r : roots) {
        std::string abs = normalize_path(r, ctx.cwd, ctx.paths.dirs().home);
        if (!is_directory(abs)) continue;
        bool follow = has_short(a, 'R') || has_flag(a, {"--dereference-recursive", "--follow"}) || has_short(a, 'L');
        std::string hit = find_secret_file(ctx, abs, &g, skip_hidden, nullptr, follow);
        if (!hit.empty()) {
            std::string rel = relative_to(hit, ctx.cwd);
            return Decision::block("search:" + base_name(hit),
                                   "secretguard: this recursive search would also read " + rel +
                                       ", which holds secrets. Exclude it, for example add --exclude='.env*' "
                                       "(grep) or use plain rg, which skips hidden and git-ignored files.");
        }
    }
    return Decision::allow();
}

Decision check_find_exec(const Context& ctx, const std::vector<std::string>& a) {
    size_t ex = SIZE_MAX;
    for (size_t i = 1; i < a.size(); ++i)
        if (a[i] == "-exec" || a[i] == "-execdir" || a[i] == "-ok" || a[i] == "-okdir") {
            ex = i;
            break;
        }
    if (ex == SIZE_MAX || ex + 1 >= a.size()) return Decision::allow();
    std::string tool = shell::command_name(a[ex + 1]);
    if (!is_reader(tool) && !is_interpreter(tool) && !is_shell(tool)) return Decision::allow();
    std::vector<std::string> roots, names;
    for (size_t i = 1; i < ex; ++i) {
        if (a[i] == "-name" || a[i] == "-iname" || a[i] == "-path" || a[i] == "-wholename") {
            if (i + 1 < ex) names.push_back(base_name(a[i + 1]));
            ++i;
            continue;
        }
        if (!a[i].empty() && a[i][0] != '-' && a[i] != "(" && a[i] != ")" && a[i] != "!" && roots.size() == i - 1)
            roots.push_back(a[i]);
    }
    if (roots.empty()) roots.push_back(".");
    for (const auto& r : roots) {
        std::string abs = normalize_path(r, ctx.cwd, ctx.paths.dirs().home);
        if (!is_directory(abs)) continue;
        std::string hit = find_secret_file(ctx, abs, nullptr, false, &names, has_flag(a, {"-L", "-follow"}));
        if (!hit.empty())
            return Decision::block("search:" + base_name(hit),
                                   "secretguard: this find -exec would read " + relative_to(hit, ctx.cwd) +
                                       ", which holds secrets. Narrow the search so it skips secret files.");
    }
    return Decision::allow();
}

// Path-like pieces inside a code string: open('.env'), fs.readFileSync("~/.ssh/id_rsa")...
std::vector<std::string> path_pieces(std::string_view code) {
    std::vector<std::string> out;
    std::string cur;
    auto push = [&] {
        if (cur.size() >= 2) out.push_back(cur);
        cur.clear();
    };
    for (char c : code) {
        unsigned char u = static_cast<unsigned char>(c);
        if (std::isalnum(u) || c == '.' || c == '_' || c == '-' || c == '/' || c == '~' || c == '$' || c == '{' ||
            c == '}')
            cur += c;
        else
            push();
    }
    push();
    return out;
}

bool code_dumps_environment(std::string_view code) {
    // Whole-environment dumps.
    for (std::string_view pat : {"os.environ)", "os.environ.items", "os.environ.copy", "dict(os.environ",
                                 "environ.values", "process.env)", "JSON.stringify(process.env", "Object.entries(process.env",
                                 "Object.keys(process.env", "ENV.to_h", "ENV.each", "ENV.inspect", "%ENV", "Deno.env.toObject",
                                 "getenv())", "System.getenv()", "Get-ChildItem env:", "ls env:", "dir env:"}) {
        if (pat == "Object.keys(process.env") continue;  // names only: fine
        for (size_t at = code.find(pat); at != std::string_view::npos; at = code.find(pat, at + 1)) {
            std::string_view before = code.substr(0, at);
            while (!before.empty() && before.back() == ' ') before.remove_suffix(1);
            bool membership = before.size() >= 2 && before.substr(before.size() - 2) == "in" &&
                              (before.size() == 2 || !std::isalnum(static_cast<unsigned char>(before[before.size() - 3])));
            if (!membership) return true;
        }
    }
    return false;
}

bool code_prints_secret_var(std::string_view code) {
    bool prints = false;
    for (std::string_view p : {"print", "console.", "puts", "echo", "printf", "write(", "say ", "p(", "pp ", "log("})
        if (code.find(p) != std::string_view::npos) prints = true;
    if (!prints) return false;
    // Any quoted or bare identifier that names a secret env var, used with an env accessor.
    bool env_access = false;
    for (std::string_view p : {"environ", "getenv", "process.env", "ENV[", "ENV.fetch", "$ENV{", "Deno.env", "env::var",
                               "System.getenv", "$env:"})
        if (code.find(p) != std::string_view::npos) env_access = true;
    if (!env_access) return false;
    std::string word;
    for (size_t i = 0; i <= code.size(); ++i) {
        char c = i < code.size() ? code[i] : ' ';
        if (std::isalnum(static_cast<unsigned char>(c)) || c == '_') {
            word += c;
        } else {
            if (word.size() >= 3 && is_secret_name(word) &&
                std::any_of(word.begin(), word.end(), [](char ch) { return std::isupper(static_cast<unsigned char>(ch)); })) {
                // "NAME" in os.environ, bool(os.getenv("NAME")), len(...): checks, not prints.
                size_t k = i;
                while (k < code.size() && (code[k] == '"' || code[k] == '\'' || code[k] == ' ')) ++k;
                bool membership = code.substr(k, 3) == "in " || code.substr(k, 6) == "not in";
                size_t start = i - word.size();
                std::string_view lead = code.substr(start > 40 ? start - 40 : 0, start > 40 ? 40 : start);
                bool checked = lead.find("bool(") != std::string_view::npos ||
                               lead.find("len(") != std::string_view::npos || lead.find("!!") != std::string_view::npos ||
                               lead.find("Boolean(") != std::string_view::npos;
                if (!membership && !checked) return true;
            }
            word.clear();
        }
    }
    return false;
}

Decision check_code_string(const Context& ctx, std::string_view code, int depth) {
    (void)depth;
    if (code_dumps_environment(code))
        return Decision::block("code:env-dump",
                               "secretguard: this code prints the whole environment, which holds secrets. Print only "
                               "the variable names you need, or check that a variable is set without printing it.");
    if (code_prints_secret_var(code))
        return Decision::block("code:print-secret",
                               "secretguard: this code prints a secret environment variable. Check that it is set "
                               "(for example print(bool(os.environ.get(\"NAME\")))) instead of printing its value.");
    for (const auto& piece : path_pieces(code)) {
        std::string abs = normalize_path(piece, ctx.cwd, ctx.paths.dirs().home);
        PathVerdict v = ctx.paths.classify(abs);
        if (v.level == Level::Deny) return deny_secret_path(piece, v, "reading");
        if (v.protected_file && v.level != Level::Scan)
            return deny_protected(piece, v);
    }
    return Decision::allow();
}

struct Unwrapped {
    std::vector<std::string> argv;
    std::vector<std::string> raw;
    bool env_only = false;  // "env" / "env -0" with no command: prints the environment
};

// Strip sudo/env/nohup/time/xargs... wrappers to get to the real command.
Unwrapped unwrap(const std::vector<std::string>& argv, const std::vector<std::string>& raw) {
    Unwrapped u{argv, raw, false};
    for (int guard = 0; guard < 8 && !u.argv.empty(); ++guard) {
        std::string name = shell::command_name(u.argv[0]);
        size_t skip = 0;
        if (name == "sudo" || name == "doas") {
            skip = 1;
            while (skip < u.argv.size() && starts_with(u.argv[skip], "-")) {
                if (contains({"-u", "-g", "-h", "-p", "-C", "-U", "-r", "-t"}, u.argv[skip])) ++skip;
                ++skip;
            }
        } else if (name == "env") {
            skip = 1;
            while (skip < u.argv.size()) {
                const auto& w = u.argv[skip];
                if (w == "-u" || w == "-C" || w == "-S" || w == "--unset" || w == "--chdir") {
                    skip += 2;
                } else if (starts_with(w, "-") || w.find('=') != std::string::npos) {
                    ++skip;
                } else {
                    break;
                }
            }
            if (skip >= u.argv.size()) {
                u.env_only = true;
                return u;
            }
        } else if (contains({"nohup", "time", "command", "exec", "builtin", "caffeinate", "unbuffer", "chronic", "then",
                             "do", "else", "!", "stdbuf", "nice", "ionice", "timeout", "gtimeout", "watch", "xargs",
                             "parallel", "strace", "ltrace", "dtruss", "script", "faketime", "torsocks", "proxychains"},
                            name)) {
            skip = 1;
            bool takes_positional = name == "timeout" || name == "gtimeout";
            while (skip < u.argv.size() && starts_with(u.argv[skip], "-")) {
                if ((name == "nice" && u.argv[skip] == "-n") || (name == "xargs" && contains({"-I", "-n", "-L", "-P", "-d", "-s", "-E"}, u.argv[skip])) ||
                    (name == "watch" && contains({"-n", "-d"}, u.argv[skip])) || (name == "command" && u.argv[skip] == "-v"))
                    ++skip;
                ++skip;
            }
            if (name == "command" && argv.size() > 1 && (argv[1] == "-v" || argv[1] == "-V")) return u;
            if (takes_positional && skip < u.argv.size()) ++skip;
        } else {
            break;
        }
        if (skip == 0 || skip >= u.argv.size()) {
            if (skip >= u.argv.size() && skip != 0) u.argv.clear();
            break;
        }
        u.argv.erase(u.argv.begin(), u.argv.begin() + long(skip));
        u.raw.erase(u.raw.begin(), u.raw.begin() + long(std::min(skip, u.raw.size())));
    }
    return u;
}

// Candidates for "this word names a file": the word, the value after '=', after '@', after ':'.
std::vector<std::string> file_candidates(const std::string& w) {
    std::vector<std::string> out;
    if (w.empty()) return out;
    if (w[0] != '-') out.push_back(w);
    size_t eq = w.find('=');
    if (eq != std::string::npos && eq + 1 < w.size()) {
        std::string v = w.substr(eq + 1);
        out.push_back(v);
        if (v.size() > 1 && (v[0] == '@' || v[0] == '<')) out.push_back(v.substr(1));  // curl -F f=@file
    }
    if (w[0] == '@' && w.size() > 1) out.push_back(w.substr(1));
    if (w.find("://") == std::string::npos) {
        size_t colon = w.rfind(':');
        if (colon != std::string::npos && colon + 1 < w.size()) out.push_back(w.substr(colon + 1));
    }
    if (w.size() > 2 && w[0] == '-' && w[1] != '-' && w.find('=') == std::string::npos && w.find('/') != std::string::npos)
        out.push_back(w.substr(2));  // -f/path, -I/path
    return out;
}

std::vector<std::string> expand_glob(const std::string& abs_pattern) {
    std::vector<std::string> out;
    ::glob_t g{};
    if (::glob(abs_pattern.c_str(), GLOB_NOSORT, nullptr, &g) == 0) {
        for (size_t i = 0; i < g.gl_pathc && out.size() < kMaxGlobMatches; ++i) out.emplace_back(g.gl_pathv[i]);
    }
    ::globfree(&g);
    return out;
}

// Bodies of $(...) and `...` found inside a word (text the lexer kept in a quoted word).
std::vector<std::string> substitutions(const std::string& w) {
    std::vector<std::string> out;
    for (size_t i = 0; i + 1 < w.size(); ++i) {
        if (w[i] == '$' && w[i + 1] == '(' && !(i + 2 < w.size() && w[i + 2] == '(')) {
            int level = 1;
            size_t j = i + 2;
            for (; j < w.size() && level > 0; ++j) {
                if (w[j] == '(') ++level;
                if (w[j] == ')') --level;
            }
            out.push_back(w.substr(i + 2, (level == 0 ? j - 1 : j) - (i + 2)));
            i = j - 1;
        } else if (w[i] == '`') {
            size_t j = w.find('`', i + 1);
            out.push_back(w.substr(i + 1, (j == std::string::npos ? w.size() : j) - (i + 1)));
            if (j == std::string::npos) break;
            i = j;
        }
    }
    return out;
}

enum class Use { Read, Write, Metadata };

Decision check_file_word(const Context& ctx, const std::string& word, Use use, bool reader, bool mutating) {
    for (const auto& cand : file_candidates(word)) {
        if (cand.find("$(") != std::string::npos) continue;
        if (has_glob_chars(cand)) {
            std::string example;
            if (use == Use::Read && ctx.paths.pattern_targets_secrets(cand, &example))
                return Decision::block("glob:" + cand,
                                       "secretguard: the pattern " + cand + " can match secret files such as " +
                                           example + ". Name the files you need explicitly.");
            std::string abs_pat = normalize_path(cand, ctx.cwd, ctx.paths.dirs().home);
            for (const auto& m : expand_glob(abs_pat)) {
                PathVerdict v = ctx.paths.classify(m);
                if (use == Use::Read && v.level == Level::Deny)
                    return deny_secret_path(relative_to(m, ctx.cwd) + " (matched by " + cand + ")", v, "reading");
                if (v.protected_file && (use == Use::Write || mutating)) return deny_protected(m, v);
            }
            continue;
        }
        std::string abs = normalize_path(cand, ctx.cwd, ctx.paths.dirs().home);
        PathVerdict v = ctx.paths.classify(abs);
        if (v.protected_file && (use == Use::Write || mutating || (use == Use::Read && !reader)))
            return deny_protected(cand, v);
        if (use == Use::Read && v.level == Level::Deny) return deny_secret_path(cand, v, "reading");
        if (use == Use::Read && (v.level == Level::Scan || reader)) {
            std::string rule;
            std::string found = scan_file(ctx, abs, 1, SIZE_MAX, &rule);
            if (!found.empty())
                return Decision::block("content:" + rule, "secretguard: " + cand + " contains secrets (" + found +
                                                              "), so this command would show them. Read the parts "
                                                              "you need without those lines, or ask the user.");
        }
    }
    return Decision::allow();
}

Decision check_simple(const Context& ctx, const shell::SimpleCommand& sc, int depth) {
    // Redirections first: "< .env" reads, "> ~/.claude/settings.json" writes.
    for (const auto& r : sc.redirects) {
        if (r.op == "<<" || r.op == "<<<") continue;
        Use use = (r.op == "<" || r.op == "<>") ? Use::Read : Use::Write;
        if (Decision d = check_file_word(ctx, r.target, use, true, use == Use::Write); d.deny) return d;
    }
    // Leading NAME=value assignments (KUBECONFIG=~/.kube/config cmd) hand a path to the
    // command, which consumes it without printing; they are not checked as reads.
    if (sc.argv.empty()) return Decision::allow();

    Unwrapped u = unwrap(sc.argv, sc.raw_argv);
    if (u.env_only)
        return Decision::block("cmd:env", "secretguard: printing the whole environment would show secrets. Print "
                                          "only the variables you need, for example printenv PATH.");
    if (u.argv.empty()) return Decision::allow();
    const auto& a = u.argv;
    std::string name = shell::command_name(a[0]);

    // Nested shells and eval.
    if (is_shell(name)) {
        size_t c = SIZE_MAX;
        for (size_t i = 1; i < a.size(); ++i)
            if (a[i] == "-c" || (a[i].size() > 1 && a[i][0] == '-' && a[i][1] != '-' && a[i].find('c') != std::string::npos)) {
                c = i;
                break;
            }
        if (c != SIZE_MAX && c + 1 < a.size()) {
            if (depth >= kMaxShellDepth)
                return Decision::block("cmd:nesting", "secretguard: shell commands nested this deeply are not allowed.");
            if (Decision d = check_command(ctx, a[c + 1], depth + 1); d.deny) return d;
        }
        for (const auto& body : sc.heredocs)
            if (Decision d = check_command(ctx, body, depth + 1); d.deny) return d;
    }
    if (name == "eval") {
        if (depth >= kMaxShellDepth) return Decision::block("cmd:nesting", "secretguard: eval nested too deeply.");
        if (Decision d = check_command(ctx, join(a, 1), depth + 1); d.deny) return d;
    }
    if (is_interpreter(name)) {
        for (size_t i = 1; i + 1 < a.size(); ++i)
            if (contains({"-c", "-e", "-E", "-r", "--eval", "-p", "--print", "-x", "-command", "-Command"}, a[i]))
                if (Decision d = check_code_string(ctx, a[i + 1], depth); d.deny) return d;
        for (const auto& body : sc.heredocs)
            if (Decision d = check_code_string(ctx, body, depth); d.deny) return d;
    }

    // Environment dumps.
    if (name == "printenv") {
        bool named = false;
        for (size_t i = 1; i < a.size(); ++i) {
            if (starts_with(a[i], "-")) continue;
            named = true;
            if (is_secret_name(a[i]))
                return Decision::block("cmd:printenv", "secretguard: printenv " + a[i] +
                                                           " would show a secret. Check that it is set with: "
                                                           "test -n \"$" + a[i] + "\" && echo set");
        }
        if (!named)
            return Decision::block("cmd:printenv", "secretguard: printing the whole environment would show secrets. "
                                                   "Print only the variables you need, for example printenv PATH.");
    }
    if (name == "export" || name == "declare" || name == "typeset" || name == "set" || name == "readonly" ||
        name == "compgen") {
        bool only_flags = true;
        for (size_t i = 1; i < a.size(); ++i)
            if (!starts_with(a[i], "-") && !starts_with(a[i], "+")) only_flags = false;
        bool dump = false;
        if (name == "set") dump = a.size() == 1 || (a.size() == 2 && (a[1] == "-o" || a[1] == "--"));
        else if (name == "compgen") dump = has_flag(a, {"-e", "-v"});
        else dump = only_flags && (a.size() == 1 || has_flag(a, {"-p", "-x"}) || has_short(a, 'p') || has_short(a, 'x'));
        if (dump)
            return Decision::block("cmd:" + name, "secretguard: `" + join(a) +
                                                      "` lists environment variables with their values. Print only "
                                                      "the names you need.");
    }
    if (name == "ps") {
        for (size_t i = 1; i < a.size(); ++i)
            if ((!starts_with(a[i], "-") && a[i].find('e') != std::string::npos) || a[i] == "-E" || a[i] == "eww")
                return Decision::block("cmd:ps-env", "secretguard: ps with the 'e' option shows process environments, "
                                                     "which hold secrets. Leave out 'e'.");
    }

    // Printing secret variables.
    if (contains({"echo", "printf", "print", "cat", "printenv", "tee", "logger", "notify-send", "osascript"}, name)) {
        for (size_t i = 1; i < u.raw.size(); ++i) {
            std::string var = secret_var_in(u.raw[i]);
            if (!var.empty())
                return Decision::block("cmd:print-secret-var",
                                       "secretguard: this would print $" + var +
                                           ". Check that it is set without printing it: test -n \"$" + var +
                                           "\" && echo set");
        }
        for (const auto& body : sc.heredocs)
            if (std::string var = secret_var_in(body); !var.empty())
                return Decision::block("cmd:print-secret-var", "secretguard: this would print $" + var + ".");
    }

    // Secret managers and cloud CLIs.
    if (const char* rule = secret_cli_rule(name, a))
        return Decision::block(std::string("cmd:") + rule,
                               std::string("secretguard: `") + rule +
                                   "` prints secret values into this session. Use the secret without printing it "
                                   "(for example op run, aws-vault exec, or an env file the program loads), or ask the "
                                   "user to run it.");

    // The guard itself.
    if (name == "secretguard") {
        if (a.size() >= 2 && !contains({"keys", "scan", "check", "version", "--version", "help", "--help", "status",
                                        "audit", "doctor"},
                                       a[1]))
            return Decision::block("protected:secretguard",
                                   "secretguard: `secretguard " + a[1] + "` changes the guard's setup. Ask the user to run it.");
    }
    if (contains({"rm", "mv", "cp", "ln", "chmod", "chown", "unlink", "truncate", "shred", "install", "pkill", "kill",
                  "killall"},
                 name)) {
        for (size_t i = 1; i < a.size(); ++i)
            if (a[i] == "secretguard" || (a[i].size() > 12 && a[i].substr(a[i].size() - 12) == "/secretguard"))
                return Decision::block("protected:secretguard",
                                       "secretguard: the agent may not remove or replace secretguard. Ask the user.");
    }

    // Recursive searches and find -exec.
    if (Decision d = check_recursive_search(ctx, name, a); d.deny) return d;
    if (name == "find")
        if (Decision d = check_find_exec(ctx, a); d.deny) return d;

    // File arguments.
    bool reader = is_reader(name);
    bool metadata = is_metadata_command(name) && !reader;
    bool mutating = contains({"rm", "mv", "cp", "ln", "chmod", "chown", "chgrp", "touch", "truncate", "tee", "sed",
                              "perl", "install", "rsync", "dd", "unlink", "shred", "patch", "git", "vim", "vi", "nano",
                              "emacs", "code", "python", "python3", "node", "ruby", "jq"},
                             name);
    if (name == "git") {
        // Subcommands that only use paths as names.
        size_t sub = 1;
        while (sub < a.size() && starts_with(a[sub], "-")) sub += (a[sub] == "-C" || a[sub] == "-c") ? 2 : 1;
        if (sub < a.size() && contains({"check-ignore", "rm", "status", "ls-files", "mv", "restore", "clean", "init",
                                        "clone", "fetch", "pull", "push", "branch", "checkout", "switch", "commit",
                                        "stash", "tag", "remote", "config", "rev-parse", "log"},
                                       a[sub])) {
            // "git log -p -- .env" shows contents, so it keeps the normal path checks.
            if (!(a[sub] == "log" && (has_short(a, 'p') || has_flag(a, {"--patch"})))) metadata = true;
        }
    }
    if (name == "secretguard" || name == "find" || name == "fd") metadata = true;

    std::vector<std::string> files;
    size_t dest = SIZE_MAX;  // cp/mv/ln/install: the last operand is written, not read
    if (contains({"grep", "egrep", "fgrep", "rg", "ag", "ack"}, name)) {
        files = parse_grep(name, a).files;
    } else if (name == "find") {
        for (size_t i = 1; i < a.size(); ++i) {
            if (contains({"-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename", "-regex", "-iregex",
                          "-lname", "-ilname"},
                         a[i])) {
                ++i;
                continue;
            }
            if (a[i] == "-exec" || a[i] == "-execdir" || a[i] == "-ok" || a[i] == "-okdir") break;
            files.push_back(a[i]);
        }
    } else {
        for (size_t i = 1; i < a.size(); ++i) {
            const std::string& w = a[i];
            if (is_consumer_option(name, w)) {
                ++i;  // the value is consumed, not printed
                continue;
            }
            size_t eq = w.find('=');
            if (starts_with(w, "--") && eq != std::string::npos && is_consumer_option(name, w.substr(0, eq))) continue;
            if ((w == "-m" || w == "--message") && i + 1 < a.size()) {
                ++i;
                continue;
            }
            files.push_back(w);
        }
    }
    if (contains({"cp", "mv", "ln", "install"}, name) && !has_flag(a, {"-t", "--target-directory"})) {
        size_t positional = 0;
        for (size_t i = 0; i < files.size(); ++i)
            if (!starts_with(files[i], "-")) {
                ++positional;
                dest = i;
            }
        if (positional < 2) dest = SIZE_MAX;
    }
    for (size_t i = 0; i < files.size(); ++i) {
        Use use = i == dest ? Use::Write : metadata ? Use::Metadata : Use::Read;
        if (Decision d = check_file_word(ctx, files[i], use, reader, mutating); d.deny) return d;
    }
    return Decision::allow();
}

// ---------------------------------------------------------------------------------
// Generic tool input: anything that leaves the machine or reaches another tool.

void collect_strings(const json::Value& v, std::string& out) {
    if (v.is_string()) {
        out += v.str();
        out += '\n';
    } else if (v.is_array()) {
        for (const auto& x : v.arr()) collect_strings(x, out);
    } else if (v.is_object()) {
        for (const auto& [k, x] : v.obj()) {
            out += k;
            out += ": ";
            collect_strings(x, out);
        }
    }
}

std::string input_string(const json::Value& input, std::string_view key) { return input.get_string(key); }

size_t input_number(const json::Value& input, std::string_view key, size_t def) {
    const json::Value* v = input.find(key);
    if (v && v->is_number() && v->number() >= 0) return size_t(v->number());
    if (v && v->is_string()) {
        try {
            return size_t(std::stoul(v->str()));
        } catch (...) {
        }
    }
    return def;
}

}  // namespace

Decision check_command(const Context& ctx, std::string_view command, int depth) {
    if (depth == 0) {
        auto findings = scan_text(command, ctx.fp);
        if (!findings.empty())
            return Decision::block("command-contains:" + rules_of(findings),
                                   "secretguard: this command contains a secret (" + describe_findings(command, findings) +
                                       "). Pass secrets through environment variables instead of the command line.");
    }
    if (depth > 8) return Decision::block("cmd:too-deep", "secretguard: this command nests too deeply to check.");
    auto cmds = shell::parse(command);
    // f=.env; cat "$f": carry earlier NAME=value assignments into later words.
    std::vector<std::pair<std::string, std::string>> vars;
    auto expand = [&](std::string& w) {
        for (const auto& [n, v] : vars) {
            for (const std::string& ref : {"${" + n + "}", "$" + n}) {
                for (size_t at = w.find(ref); at != std::string::npos; at = w.find(ref, at + v.size())) {
                    size_t end = at + ref.size();
                    if (ref[1] != '{' && end < w.size() &&
                        (std::isalnum(static_cast<unsigned char>(w[end])) || w[end] == '_'))
                        break;  // $fx is not $f
                    w.replace(at, ref.size(), v);
                }
            }
        }
    };
    for (auto& sc : cmds) {
        if (!vars.empty()) {
            for (auto& w : sc.argv) expand(w);
            for (auto& r : sc.redirects) expand(r.target);
        }
        if (sc.argv.empty() || shell::command_name(sc.argv[0]) == "export" ||
            shell::command_name(sc.argv[0]) == "local" || shell::command_name(sc.argv[0]) == "readonly") {
            std::vector<std::string> defs = sc.assignments;
            for (size_t i = 1; i < sc.argv.size(); ++i) defs.push_back(sc.argv[i]);
            for (const auto& d : defs) {
                size_t eq = d.find('=');
                if (eq == std::string::npos || eq == 0) continue;
                std::string n = d.substr(0, eq);
                if (!std::all_of(n.begin(), n.end(),
                                 [](char ch) { return std::isalnum(static_cast<unsigned char>(ch)) || ch == '_'; }))
                    continue;
                vars.emplace_back(n, d.substr(eq + 1));
            }
        }
    }
    bool has_subst = command.find("$(") != std::string_view::npos || command.find('`') != std::string_view::npos;
    for (const auto& sc : cmds) {
        if (Decision d = check_simple(ctx, sc, depth); d.deny) return d;
        // "$(...)" kept inside a double-quoted word is a command of its own.
        auto check_inner = [&](const std::string& w) -> Decision {
            for (const auto& inner : substitutions(w))  // kept wrapped so its output still counts as used
                if (Decision d = check_command(ctx, "$(" + inner + ")", depth + 1); d.deny) return d;
            return Decision::allow();
        };
        for (const auto& w : sc.argv)
            if (Decision d = check_inner(w); d.deny) return d;
        for (const auto& w : sc.assignments)
            if (Decision d = check_inner(w); d.deny) return d;
        for (const auto& r : sc.redirects)
            if (Decision d = check_inner(r.target); d.deny) return d;
        // cat $(echo .env): a command that only prints a secret file's name, inside a
        // command that uses its output.
        if (has_subst && !sc.argv.empty() &&
            contains({"echo", "printf", "ls", "find", "realpath", "readlink", "basename", "dirname", "fd"},
                     shell::command_name(sc.argv[0]))) {
            for (size_t i = 1; i < sc.argv.size(); ++i) {
                for (const auto& cand : file_candidates(sc.argv[i])) {
                    std::string ex;
                    bool hit = has_glob_chars(cand)
                                   ? ctx.paths.pattern_targets_secrets(cand, &ex)
                                   : ctx.paths.classify(normalize_path(cand, ctx.cwd, ctx.paths.dirs().home)).level ==
                                         Level::Deny;
                    if (hit)
                        return Decision::block("subst:" + cand, "secretguard: this command builds the name of the "
                                                                "secret file " + cand +
                                                                    " for another command. Name the files you need "
                                                                    "explicitly.");
                }
            }
        }
    }
    return Decision::allow();
}

Decision check_tool(const Context& ctx, const std::string& tool, const json::Value& input) {
    if (tool == "Bash" || tool == "BashOutput" || tool == "Shell" || tool == "run_shell_command") {
        std::string cmd = input_string(input, "command");
        if (cmd.empty()) return Decision::allow();
        return check_command(ctx, cmd);
    }
    if (tool == "Read" || tool == "NotebookRead" || tool == "read_file") {
        std::string path = input_string(input, "file_path");
        if (path.empty()) path = input_string(input, "notebook_path");
        if (path.empty()) path = input_string(input, "path");
        if (path.empty()) return Decision::allow();
        size_t offset = input_number(input, "offset", 1);
        size_t limit = input_number(input, "limit", SIZE_MAX);
        return check_read_path(ctx, path, offset == 0 ? 1 : offset, limit, true, "reading");
    }
    if (tool == "Write" || tool == "write_file") {
        std::string path = input_string(input, "file_path");
        return check_write_path(ctx, path, input_string(input, "content"), false);
    }
    if (tool == "Edit" || tool == "MultiEdit" || tool == "NotebookEdit" || tool == "replace") {
        std::string path = input_string(input, "file_path");
        if (path.empty()) path = input_string(input, "notebook_path");
        std::string content = input_string(input, "new_string") + "\n" + input_string(input, "new_source");
        if (const auto* edits = input.find("edits"); edits && edits->is_array())
            for (const auto& e : edits->arr()) content += "\n" + e.get_string("new_string");
        return check_write_path(ctx, path, content, true);
    }
    if (tool == "Grep" || tool == "search_file_content") {
        std::string path = input_string(input, "path");
        if (!path.empty()) {
            std::string abs = normalize_path(path, ctx.cwd, ctx.paths.dirs().home);
            PathVerdict v = ctx.paths.classify(abs);
            if (v.level == Level::Deny) return deny_secret_path(path, v, "searching");
        }
        std::string g = input_string(input, "glob");
        std::string example;
        if (!g.empty() && ctx.paths.pattern_targets_secrets(g, &example))
            return Decision::block("glob:" + g, "secretguard: the glob " + g + " targets secret files such as " +
                                                    example + ". Search other files.");
        if (!g.empty() && !has_glob_chars(g)) {
            PathVerdict v = ctx.paths.classify(normalize_path(g, ctx.cwd, ctx.paths.dirs().home));
            if (v.level == Level::Deny) return deny_secret_path(g, v, "searching");
        }
        return Decision::allow();
    }
    if (tool == "Glob" || tool == "LS" || tool == "TodoWrite" || tool == "ExitPlanMode" || tool == "list_directory" ||
        tool == "glob")
        return Decision::allow();

    // WebFetch, WebSearch, Task, MCP tools...: block secrets on their way out.
    std::string text;
    collect_strings(input, text);
    auto findings = scan_text(text, ctx.fp);
    if (!findings.empty())
        return Decision::block("egress:" + rules_of(findings),
                               "secretguard: the input for " + tool + " contains a secret (" + rules_of(findings) +
                                   "). Secrets must not be sent to tools or websites. Remove it and refer to the "
                                   "environment variable by name instead.");
    return Decision::allow();
}

Decision check_prompt(const Context& ctx, std::string_view prompt) {
    if (starts_with(prompt, "!sg-allow")) return Decision::allow();
    auto findings = scan_text(prompt, ctx.fp);
    if (findings.empty()) return Decision::allow();
    return Decision::block("prompt:" + rules_of(findings),
                           "secretguard: your message looks like it contains a secret (" + rules_of(findings) +
                               "), so it was not sent to the model. Put the value in .env and refer to it by name, "
                               "or start the message with !sg-allow to send it anyway.");
}

Decision check_output(const Context& ctx, const std::string& tool, const json::Value& response) {
    if (tool == "Write" || tool == "Edit" || tool == "MultiEdit" || tool == "NotebookEdit" || tool == "TodoWrite")
        return Decision::allow();
    std::string text;
    collect_strings(response, text);
    if (text.size() > ctx.cfg.max_scan_bytes) text.resize(ctx.cfg.max_scan_bytes);
    auto findings = scan_text(text, ctx.fp);
    if (findings.empty()) return Decision::allow();
    return Decision::block("leak:" + rules_of(findings),
                           "secretguard: the output of " + tool + " contained a secret (" + rules_of(findings) +
                               "). Do not repeat, store, or send it anywhere. Tell the user which secret appeared so "
                               "they can rotate it.");
}

}  // namespace sg

#include "app.hpp"

#include <algorithm>
#include <chrono>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <dirent.h>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <iterator>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>

#if defined(__APPLE__)
#include <mach-o/dyld.h>
#endif

#include "detect.hpp"
#include "engine.hpp"
#include "json.hpp"
#include "paths.hpp"

extern char** environ;

namespace sg {
namespace {

constexpr const char* kHookMarker = "hook claude";

std::string self_exe_path() {
#if defined(__APPLE__)
    char buf[PATH_MAX];
    uint32_t size = sizeof buf;
    if (_NSGetExecutablePath(buf, &size) == 0) {
        std::string r = real_path(buf);
        return r.empty() ? std::string(buf) : r;
    }
    return {};
#else
    char buf[PATH_MAX];
    ssize_t n = ::readlink("/proc/self/exe", buf, sizeof buf - 1);
    if (n <= 0) return {};
    buf[n] = '\0';
    return buf;
#endif
}

std::string now_iso() {
    auto t = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    std::tm tm{};
    gmtime_r(&t, &tm);
    char buf[32];
    std::strftime(buf, sizeof buf, "%Y-%m-%dT%H:%M:%SZ", &tm);
    return buf;
}

std::string shell_quote(const std::string& s) {
    if (s.find_first_of(" \t'\"$`\\") == std::string::npos) return s;
    std::string out = "'";
    for (char c : s) {
        if (c == '\'') out += "'\\''";
        else out += c;
    }
    return out + "'";
}

bool load_fingerprints(const Dirs& dirs, Fingerprints& fp) { return fp.load(dirs.fingerprints_file()); }

bool write_text_file(const std::string& path, const std::string& text, mode_t mode) {
    std::string tmp = path + ".tmp-secretguard";
    {
        std::ofstream out(tmp, std::ios::trunc);
        if (!out) return false;
        out << text;
        if (!out) return false;
    }
    ::chmod(tmp.c_str(), mode);
    return std::rename(tmp.c_str(), path.c_str()) == 0;
}

std::string dir_of(const std::string& path) {
    size_t slash = path.rfind('/');
    return slash == std::string::npos ? std::string(".") : path.substr(0, slash);
}

bool hook_entry_is_ours(const json::Value& entry) {
    const json::Value* hooks = entry.find("hooks");
    if (!hooks || !hooks->is_array()) return false;
    for (const auto& h : hooks->arr()) {
        std::string c = h.get_string("command");
        if (c.find("secretguard") != std::string::npos && c.find(kHookMarker) != std::string::npos) return true;
    }
    return false;
}

// key=value pairs of a dotenv / ini file. Comments and blank lines skipped.
std::vector<std::pair<std::string, std::string>> parse_key_values(const std::string& text) {
    std::vector<std::pair<std::string, std::string>> out;
    std::istringstream in(text);
    std::string line;
    auto trim = [](std::string s) {
        size_t a = s.find_first_not_of(" \t\r");
        size_t b = s.find_last_not_of(" \t\r");
        return a == std::string::npos ? std::string() : s.substr(a, b - a + 1);
    };
    while (std::getline(in, line)) {
        line = trim(line);
        if (line.empty() || line[0] == '#' || line[0] == ';' || line[0] == '[') continue;
        if (line.rfind("export ", 0) == 0) line = trim(line.substr(7));
        size_t eq = line.find('=');
        size_t colon = line.find(": ");
        size_t sep = eq;
        if (sep == std::string::npos || (colon != std::string::npos && colon < sep)) sep = colon;
        if (sep == std::string::npos) continue;
        std::string key = trim(line.substr(0, sep));
        std::string value = trim(line.substr(sep + 1));
        if (!value.empty() && (value[0] == '"' || value[0] == '\'')) {
            char q = value[0];
            size_t end = value.find(q, 1);
            value = value.substr(1, end == std::string::npos ? std::string::npos : end - 1);
        } else {
            size_t hash = value.find(" #");
            if (hash != std::string::npos) value = trim(value.substr(0, hash));
        }
        if (!key.empty()) out.emplace_back(key, value);
    }
    return out;
}

// Password inside scheme://user:pass@host
std::string url_password(const std::string& v) {
    size_t scheme = v.find("://");
    if (scheme == std::string::npos) return {};
    size_t at = v.find('@', scheme + 3);
    if (at == std::string::npos) return {};
    size_t colon = v.find(':', scheme + 3);
    if (colon == std::string::npos || colon > at) return {};
    return v.substr(colon + 1, at - colon - 1);
}

size_t index_text(Fingerprints& fp, const std::string& text, bool key_values) {
    size_t added = 0;
    auto add = [&](const std::string& v) {
        if (v.size() >= Fingerprints::kMinSecretLength && !is_placeholder(v) && fp.add(v)) ++added;
    };
    if (key_values) {
        for (const auto& [k, v] : parse_key_values(text)) {
            if (std::string pw = url_password(v); !pw.empty()) add(pw);
            if (is_secret_name(k) || !scan_text(v, nullptr, 1).empty()) add(v);
        }
    }
    for (const auto& f : scan_text(text, nullptr, 1000)) add(text.substr(f.offset, f.length));
    return added;
}

bool is_example_env(const std::string& base) {
    for (const char* s : {".example", ".sample", ".template", ".dist", ".defaults", ".schema"})
        if (base.size() > std::strlen(s) && base.compare(base.size() - std::strlen(s), std::strlen(s), s) == 0)
            return true;
    return false;
}

std::vector<std::string> default_index_files(const Env& env) {
    std::vector<std::string> files;
    if (DIR* d = ::opendir(env.cwd.c_str())) {
        while (dirent* e = ::readdir(d)) {
            std::string name = e->d_name;
            if ((name == ".env" || name.rfind(".env.", 0) == 0 || name == ".envrc" || name == ".dev.vars") &&
                !is_example_env(name))
                files.push_back(env.cwd + "/" + name);
        }
        ::closedir(d);
    }
    for (const char* rel : {"/.aws/credentials", "/.netrc", "/.pgpass", "/.git-credentials", "/.npmrc", "/.pypirc",
                            "/.config/gh/hosts.yml"}) {
        std::string p = env.dirs.home + rel;
        if (is_regular_file(p)) files.push_back(p);
    }
    return files;
}

}  // namespace

Env current_env() {
    Env e;
    e.dirs = default_dirs();
    e.self_exe = self_exe_path();
    char buf[PATH_MAX];
    if (::getcwd(buf, sizeof buf)) e.cwd = buf;
    else e.cwd = "/";
    return e;
}

void append_audit(const Dirs& dirs, const std::string& event, const std::string& tool, const std::string& decision,
                  const std::string& rule, const std::string& detail, const std::string& cwd,
                  const std::string& session) {
    if (!ensure_dir(dirs.state_dir)) return;
    json::Value line = json::Object{};
    line["ts"] = now_iso();
    line["event"] = event;
    if (!tool.empty()) line["tool"] = tool;
    line["decision"] = decision;
    if (!rule.empty()) line["rule"] = rule;
    if (!detail.empty()) line["detail"] = detail.size() > 300 ? detail.substr(0, 300) + "..." : detail;
    if (!cwd.empty()) line["cwd"] = cwd;
    if (!session.empty()) line["session"] = session;
    std::string text = json::dump(line) + "\n";
    int fd = ::open(dirs.audit_file().c_str(), O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd < 0) return;
    ssize_t ignored = ::write(fd, text.data(), text.size());
    (void)ignored;
    ::close(fd);
}

int cmd_hook_claude(const Env& env, std::istream& in, std::ostream& out, std::ostream& err) {
    Config cfg;
    try {
        cfg = load_config(env.dirs);
        std::string raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        json::Value input = json::parse(raw);
        std::string event = input.get_string("hook_event_name");
        std::string cwd = input.get_string("cwd", env.cwd);
        std::string session = input.get_string("session_id");
        Fingerprints fp;
        bool have_fp = load_fingerprints(env.dirs, fp);
        PathPolicy paths(env.dirs, cfg, env.self_exe);
        Context ctx{paths, have_fp ? &fp : nullptr, cfg, cwd};

        if (event == "PreToolUse") {
            std::string tool = input.get_string("tool_name");
            const json::Value* ti = input.find("tool_input");
            json::Value empty = json::Object{};
            Decision d = check_tool(ctx, tool, ti ? *ti : empty);
            if (!d.deny) return 0;
            std::string detail;
            if (ti) {
                if (tool == "Bash") detail = redact(ti->get_string("command"), ctx.fp);
                else if (!ti->get_string("file_path").empty()) detail = ti->get_string("file_path");
            }
            const char* decision = cfg.mode == Mode::Block ? "deny" : cfg.mode == Mode::Ask ? "ask" : "monitor";
            append_audit(env.dirs, event, tool, decision, d.rule, detail, cwd, session);
            if (cfg.mode == Mode::Monitor) return 0;
            json::Value o = json::Object{};
            o["hookSpecificOutput"]["hookEventName"] = "PreToolUse";
            o["hookSpecificOutput"]["permissionDecision"] = decision;
            o["hookSpecificOutput"]["permissionDecisionReason"] = d.reason;
            out << json::dump(o) << "\n";
            return 0;
        }
        if (event == "UserPromptSubmit") {
            Decision d = check_prompt(ctx, input.get_string("prompt"));
            if (!d.deny) return 0;
            append_audit(env.dirs, event, "", cfg.mode == Mode::Monitor ? "monitor" : "block", d.rule, "", cwd, session);
            if (cfg.mode == Mode::Monitor) return 0;
            json::Value o = json::Object{};
            o["decision"] = "block";
            o["reason"] = d.reason;
            out << json::dump(o) << "\n";
            return 0;
        }
        if (event == "PostToolUse") {
            std::string tool = input.get_string("tool_name");
            const json::Value* resp = input.find("tool_response");
            if (!resp) return 0;
            Decision d = check_output(ctx, tool, *resp);
            if (!d.deny) return 0;
            append_audit(env.dirs, event, tool, "alert", d.rule, "", cwd, session);
            json::Value o = json::Object{};
            if (cfg.mode != Mode::Monitor) {
                o["decision"] = "block";
                o["reason"] = d.reason;
            }
            o["systemMessage"] = "secretguard: a secret appeared in the output of " + tool + " (" +
                                 d.rule.substr(d.rule.find(':') + 1) + "). Consider rotating it.";
            out << json::dump(o) << "\n";
            return 0;
        }
        return 0;
    } catch (const std::exception& e) {
        append_audit(env.dirs, "error", "", cfg.fail_closed ? "deny" : "allow", "internal", e.what(), env.cwd, "");
        if (!cfg.fail_closed) return 0;
        err << "secretguard: internal error (" << e.what() << "); blocking because fail_closed is on.\n";
        return 2;
    }
}

std::string claude_settings_path(const Env& env, const std::string& scope) {
    if (scope == "project") return env.cwd + "/.claude/settings.json";
    if (scope == "local") return env.cwd + "/.claude/settings.local.json";
    return env.dirs.home + "/.claude/settings.json";
}

bool install_into_settings(const std::string& path, const std::string& command, std::string* message) {
    json::Value root = json::Object{};
    bool exists = false;
    std::string text = read_file(path, 8 << 20, &exists);
    if (exists && !text.empty()) {
        try {
            root = json::parse(text);
        } catch (const std::exception& e) {
            if (message) *message = "could not parse " + path + ": " + e.what();
            return false;
        }
        if (!root.is_object()) {
            if (message) *message = path + " is not a JSON object";
            return false;
        }
        write_text_file(path + ".bak-secretguard", text, 0600);
    }
    json::Value& hooks = root["hooks"];
    if (!hooks.is_object()) hooks = json::Object{};
    int added = 0;
    for (const char* event : {"PreToolUse", "PostToolUse", "UserPromptSubmit"}) {
        json::Value& list = hooks[event];
        if (!list.is_array()) list = json::Array{};
        bool present = false;
        for (const auto& entry : list.arr())
            if (hook_entry_is_ours(entry)) present = true;
        if (present) continue;
        json::Value entry = json::Object{};
        if (std::string(event) != "UserPromptSubmit") entry["matcher"] = "*";
        json::Value hook = json::Object{};
        hook["type"] = "command";
        hook["command"] = command;
        hook["timeout"] = 10;
        entry["hooks"] = json::Array{hook};
        list.arr().push_back(entry);
        ++added;
    }
    if (!ensure_dir(dir_of(path), 0755) || !write_text_file(path, json::dump(root, 2) + "\n", 0644)) {
        if (message) *message = "could not write " + path;
        return false;
    }
    if (message)
        *message = added ? "installed secretguard hooks in " + path : "secretguard hooks were already in " + path;
    return true;
}

bool uninstall_from_settings(const std::string& path, std::string* message) {
    bool exists = false;
    std::string text = read_file(path, 8 << 20, &exists);
    if (!exists) {
        if (message) *message = path + " does not exist";
        return true;
    }
    json::Value root;
    try {
        root = json::parse(text);
    } catch (const std::exception& e) {
        if (message) *message = "could not parse " + path + ": " + e.what();
        return false;
    }
    json::Value* hooks = root.find("hooks");
    int removed = 0;
    if (hooks && hooks->is_object()) {
        for (auto& [event, list] : hooks->obj()) {
            if (!list.is_array()) continue;
            auto& arr = list.arr();
            for (auto it = arr.begin(); it != arr.end();) {
                if (hook_entry_is_ours(*it)) {
                    it = arr.erase(it);
                    ++removed;
                } else {
                    ++it;
                }
            }
        }
        auto& o = hooks->obj();
        for (auto it = o.begin(); it != o.end();) {
            if (it->second.is_array() && it->second.arr().empty()) it = o.erase(it);
            else ++it;
        }
        if (o.empty()) root.erase("hooks");
    }
    write_text_file(path + ".bak-secretguard", text, 0600);
    if (!write_text_file(path, json::dump(root, 2) + "\n", 0644)) {
        if (message) *message = "could not write " + path;
        return false;
    }
    if (message) *message = "removed " + std::to_string(removed) + " secretguard hook entries from " + path;
    return true;
}

int cmd_install(const Env& env, const std::vector<std::string>& args, std::ostream& out, std::ostream& err) {
    std::string scope = "user";
    for (const auto& a : args) {
        if (a == "--project") scope = "project";
        else if (a == "--local") scope = "local";
        else if (a == "--user" || a == "--claude") continue;
        else {
            err << "unknown option: " << a << "\n";
            return 64;
        }
    }
    if (env.self_exe.empty()) {
        err << "could not find the path of the secretguard binary\n";
        return 1;
    }
    std::string msg;
    bool ok = install_into_settings(claude_settings_path(env, scope), shell_quote(env.self_exe) + " " + kHookMarker, &msg);
    (ok ? out : err) << msg << "\n";
    if (ok) {
        ensure_dir(env.dirs.config_dir);
        out << "Next: run `secretguard index` in your projects so secretguard knows your real keys "
               "(only salted hashes are stored).\n";
    }
    return ok ? 0 : 1;
}

int cmd_uninstall(const Env& env, const std::vector<std::string>& args, std::ostream& out, std::ostream& err) {
    std::string scope = "user";
    for (const auto& a : args) {
        if (a == "--project") scope = "project";
        else if (a == "--local") scope = "local";
    }
    std::string msg;
    bool ok = uninstall_from_settings(claude_settings_path(env, scope), &msg);
    (ok ? out : err) << msg << "\n";
    return ok ? 0 : 1;
}

int cmd_index(const Env& env, const std::vector<std::string>& args, std::istream& in, std::ostream& out,
              std::ostream& err) {
    Fingerprints fp;
    load_fingerprints(env.dirs, fp);
    size_t before = fp.size();
    bool from_stdin = false, from_env = true;
    std::vector<std::string> files;
    for (const auto& a : args) {
        if (a == "--stdin") from_stdin = true;
        else if (a == "--no-env") from_env = false;
        else if (!a.empty() && a[0] == '-') {
            err << "unknown option: " << a << "\n";
            return 64;
        } else files.push_back(normalize_path(a, env.cwd, env.dirs.home));
    }
    if (from_stdin) {
        std::string line;
        while (std::getline(in, line)) {
            while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
            if (line.size() >= Fingerprints::kMinSecretLength) fp.add(line);
        }
    } else {
        if (files.empty()) files = default_index_files(env);
        for (const auto& f : files) {
            bool ok = false;
            std::string text = read_file(f, 8 << 20, &ok);
            if (!ok) {
                err << "skipped (unreadable): " << f << "\n";
                continue;
            }
            size_t n = index_text(fp, text, true);
            out << "  " << f << ": " << n << " new\n";
        }
        if (from_env) {
            size_t n = 0;
            for (char** e = environ; e && *e; ++e) {
                std::string kv = *e;
                size_t eq = kv.find('=');
                if (eq == std::string::npos) continue;
                std::string k = kv.substr(0, eq), v = kv.substr(eq + 1);
                if (is_secret_name(k) && v.size() >= Fingerprints::kMinSecretLength && !is_placeholder(v) && fp.add(v))
                    ++n;
            }
            out << "  environment variables: " << n << " new\n";
        }
    }
    if (!ensure_dir(env.dirs.config_dir) || !fp.save(env.dirs.fingerprints_file())) {
        err << "could not write " << env.dirs.fingerprints_file() << "\n";
        return 1;
    }
    out << "Fingerprints: " << fp.size() << " (" << (fp.size() - before)
        << " new). Only salted hashes are stored, never the values.\n";
    return 0;
}

int cmd_keys(const Env& env, const std::vector<std::string>& args, std::ostream& out, std::ostream& err) {
    if (args.empty()) {
        err << "usage: secretguard keys FILE...\n";
        return 64;
    }
    int rc = 0;
    for (const auto& a : args) {
        bool ok = false;
        std::string text = read_file(normalize_path(a, env.cwd, env.dirs.home), 8 << 20, &ok);
        if (!ok) {
            err << a << ": cannot read\n";
            rc = 1;
            continue;
        }
        if (args.size() > 1) out << a << ":\n";
        for (const auto& [k, v] : parse_key_values(text)) out << "  " << k << (v.empty() ? "  (empty)" : "  (set)") << "\n";
    }
    return rc;
}

int cmd_scan(const Env& env, const std::vector<std::string>& args, std::ostream& out, std::ostream& err) {
    Config cfg = load_config(env.dirs);
    Fingerprints fp;
    bool have_fp = load_fingerprints(env.dirs, fp);
    std::vector<std::string> todo = args;
    if (todo.empty()) todo.push_back(".");
    size_t hits = 0;
    std::vector<std::string> stack;
    for (const auto& a : todo) stack.push_back(normalize_path(a, env.cwd, env.dirs.home));
    while (!stack.empty()) {
        std::string p = stack.back();
        stack.pop_back();
        if (is_directory(p)) {
            if (DIR* d = ::opendir(p.c_str())) {
                while (dirent* e = ::readdir(d)) {
                    std::string n = e->d_name;
                    if (n == "." || n == ".." || n == ".git" || n == "node_modules") continue;
                    stack.push_back(p + "/" + n);
                }
                ::closedir(d);
            }
            continue;
        }
        bool ok = false;
        std::string text = read_file(p, cfg.max_scan_bytes, &ok);
        if (!ok) {
            err << p << ": cannot read\n";
            continue;
        }
        if (text.substr(0, 8192).find('\0') != std::string::npos) continue;
        for (const auto& f : scan_text(text, have_fp ? &fp : nullptr, 1000)) {
            out << p << ":" << line_of(text, f.offset) << ": " << f.rule << "\n";
            ++hits;
        }
    }
    return hits ? 1 : 0;
}

int cmd_check(const Env& env, const std::vector<std::string>& args, std::ostream& out, std::ostream& err) {
    Config cfg = load_config(env.dirs);
    Fingerprints fp;
    bool have_fp = load_fingerprints(env.dirs, fp);
    PathPolicy paths(env.dirs, cfg, env.self_exe);
    std::string cwd = env.cwd;
    Decision d;
    bool done = false;
    for (size_t i = 0; i < args.size(); ++i) {
        if (args[i] == "--cwd" && i + 1 < args.size()) {
            cwd = normalize_path(args[++i], env.cwd, env.dirs.home);
            continue;
        }
        Context ctx{paths, have_fp ? &fp : nullptr, cfg, cwd};
        if (i + 1 >= args.size()) break;
        const std::string& what = args[i];
        const std::string& value = args[++i];
        json::Value input = json::Object{};
        if (what == "--cmd") d = check_command(ctx, value);
        else if (what == "--read") {
            input["file_path"] = value;
            d = check_tool(ctx, "Read", input);
        } else if (what == "--prompt") d = check_prompt(ctx, value);
        else {
            err << "usage: secretguard check [--cwd DIR] (--cmd CMD | --read PATH | --prompt TEXT)\n";
            return 64;
        }
        done = true;
    }
    if (!done) {
        err << "usage: secretguard check [--cwd DIR] (--cmd CMD | --read PATH | --prompt TEXT)\n";
        return 64;
    }
    if (d.deny) {
        out << "DENY [" << d.rule << "] " << d.reason << "\n";
        return 1;
    }
    out << "ALLOW\n";
    return 0;
}

int cmd_status(const Env& env, std::ostream& out) {
    Config cfg = load_config(env.dirs);
    Fingerprints fp;
    bool have_fp = load_fingerprints(env.dirs, fp);
    out << "secretguard " << kVersion << "\n";
    out << "binary:        " << (env.self_exe.empty() ? "(unknown)" : env.self_exe) << "\n";
    out << "config:        " << env.dirs.config_file() << (cfg.loaded_from_file ? "" : " (not present, defaults)")
        << "\n";
    if (!cfg.error.empty()) out << "config error:  " << cfg.error << " (defaults used)\n";
    out << "mode:          " << mode_name(cfg.mode) << (cfg.fail_closed ? ", fail-closed" : ", fail-open") << "\n";
    out << "fingerprints:  " << (have_fp ? std::to_string(fp.size()) : std::string("none (run secretguard index)"))
        << "\n";
    out << "audit log:     " << env.dirs.audit_file() << "\n";
    for (const char* scope : {"user", "project", "local"}) {
        std::string p = claude_settings_path(env, scope);
        bool ok = false;
        std::string text = read_file(p, 8 << 20, &ok);
        if (!ok) continue;
        bool installed = text.find("secretguard") != std::string::npos && text.find(kHookMarker) != std::string::npos;
        out << "claude (" << scope << "): " << p << (installed ? "  [hooks installed]" : "  [no hooks]") << "\n";
    }
    return 0;
}

int cmd_audit(const Env& env, const std::vector<std::string>& args, std::ostream& out) {
    size_t n = 20;
    for (size_t i = 0; i + 1 < args.size(); ++i)
        if (args[i] == "-n") n = size_t(std::max(1, std::atoi(args[i + 1].c_str())));
    std::ifstream in(env.dirs.audit_file());
    std::vector<std::string> lines;
    std::string line;
    while (std::getline(in, line)) {
        lines.push_back(line);
        if (lines.size() > n) lines.erase(lines.begin());
    }
    for (const auto& l : lines) out << l << "\n";
    return 0;
}

}  // namespace sg

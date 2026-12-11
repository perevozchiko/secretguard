#include "config.hpp"

#include <cerrno>
#include <cstdlib>
#include <fstream>
#include <pwd.h>
#include <sys/stat.h>
#include <unistd.h>

#include "json.hpp"

namespace sg {

Dirs default_dirs() {
    Dirs d;
    const char* home = std::getenv("HOME");
    if (home && *home) {
        d.home = home;
    } else if (passwd* pw = getpwuid(getuid())) {
        d.home = pw->pw_dir;
    } else {
        d.home = "/";
    }
    while (d.home.size() > 1 && d.home.back() == '/') d.home.pop_back();
    const char* xc = std::getenv("XDG_CONFIG_HOME");
    d.config_dir = (xc && *xc == '/' ? std::string(xc) : d.home + "/.config") + "/secretguard";
    const char* xs = std::getenv("XDG_STATE_HOME");
    d.state_dir = (xs && *xs == '/' ? std::string(xs) : d.home + "/.local/state") + "/secretguard";
    return d;
}

const char* mode_name(Mode m) {
    switch (m) {
        case Mode::Block: return "block";
        case Mode::Ask: return "ask";
        case Mode::Monitor: return "monitor";
    }
    return "block";
}

bool ensure_dir(const std::string& path, unsigned mode) {
    if (path.empty()) return false;
    std::string cur;
    size_t pos = 0;
    while (pos != std::string::npos) {
        pos = path.find('/', pos + 1);
        cur = path.substr(0, pos);
        if (cur.empty()) continue;
        if (::mkdir(cur.c_str(), mode) != 0 && errno != EEXIST) return false;
    }
    return true;
}

std::string read_file(const std::string& path, size_t max_bytes, bool* ok) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        if (ok) *ok = false;
        return {};
    }
    std::string data(max_bytes, '\0');
    in.read(data.data(), std::streamsize(max_bytes));
    data.resize(size_t(in.gcount()));
    if (ok) *ok = true;
    return data;
}

Config load_config(const Dirs& dirs) {
    Config cfg;
    bool ok = false;
    std::string text = read_file(dirs.config_file(), 1 << 20, &ok);
    if (!ok) return cfg;
    cfg.loaded_from_file = true;
    try {
        json::Value v = json::parse(text);
        std::string mode = v.get_string("mode", "block");
        if (mode == "ask") cfg.mode = Mode::Ask;
        else if (mode == "monitor") cfg.mode = Mode::Monitor;
        else cfg.mode = Mode::Block;
        if (const auto* f = v.find("fail_closed"); f && f->is_bool()) cfg.fail_closed = f->boolean();
        if (const auto* f = v.find("scan_reads"); f && f->is_bool()) cfg.scan_reads = f->boolean();
        if (const auto* f = v.find("max_scan_bytes"); f && f->is_number() && f->number() > 0)
            cfg.max_scan_bytes = size_t(f->number());
        auto list = [&](const char* key, std::vector<std::string>& out) {
            if (const auto* a = v.find(key); a && a->is_array())
                for (const auto& item : a->arr())
                    if (item.is_string()) out.push_back(item.str());
        };
        list("allow_paths", cfg.allow_paths);
        list("deny_paths", cfg.deny_paths);
        list("scan_paths", cfg.scan_paths);
    } catch (const std::exception& e) {
        cfg.error = e.what();
    }
    return cfg;
}

}  // namespace sg

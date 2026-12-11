#include "glob.hpp"

namespace sg {
namespace {

bool at_segment_start(std::string_view text, size_t ti) { return ti == 0 || text[ti - 1] == '/'; }

bool match_class(std::string_view p, size_t& pi, char c) {
    // p[pi] == '['
    size_t i = pi + 1;
    bool negate = false;
    if (i < p.size() && (p[i] == '!' || p[i] == '^')) {
        negate = true;
        ++i;
    }
    bool matched = false;
    bool first = true;
    while (i < p.size() && (first || p[i] != ']')) {
        first = false;
        char lo = p[i];
        if (i + 2 < p.size() && p[i + 1] == '-' && p[i + 2] != ']') {
            char hi = p[i + 2];
            if (c >= lo && c <= hi) matched = true;
            i += 3;
        } else {
            if (c == lo) matched = true;
            ++i;
        }
    }
    if (i >= p.size()) return false;  // unterminated: treat as no match
    pi = i + 1;
    return matched != negate;
}

bool match(std::string_view p, size_t pi, std::string_view t, size_t ti, int depth) {
    if (depth > 64) return false;
    while (pi < p.size()) {
        char pc = p[pi];
        if (pc == '*') {
            bool dbl = pi + 1 < p.size() && p[pi + 1] == '*';
            if (dbl) {
                size_t next = pi + 2;
                bool slash_after = next < p.size() && p[next] == '/';
                // "**/" may match zero segments.
                if (slash_after && match(p, next + 1, t, ti, depth + 1)) return true;
                for (size_t k = ti; k <= t.size(); ++k) {
                    if (match(p, next, t, k, depth + 1)) return true;
                }
                return false;
            }
            if (ti < t.size() && t[ti] == '.' && at_segment_start(t, ti)) return false;
            for (size_t k = ti; k <= t.size(); ++k) {
                if (match(p, pi + 1, t, k, depth + 1)) return true;
                if (k < t.size() && t[k] == '/') break;
            }
            return false;
        }
        if (ti >= t.size()) return false;
        if (pc == '?') {
            if (t[ti] == '/' || (t[ti] == '.' && at_segment_start(t, ti))) return false;
            ++pi;
            ++ti;
            continue;
        }
        if (pc == '[') {
            if (t[ti] == '/') return false;
            size_t save = pi;
            if (!match_class(p, pi, t[ti])) {
                (void)save;
                return false;
            }
            ++ti;
            continue;
        }
        if (pc == '\\' && pi + 1 < p.size()) {
            ++pi;
            pc = p[pi];
        }
        if (pc != t[ti]) return false;
        ++pi;
        ++ti;
    }
    return ti == t.size();
}

}  // namespace

bool glob_match(std::string_view pattern, std::string_view text) { return match(pattern, 0, text, 0, 0); }

bool has_glob_chars(std::string_view s) { return s.find_first_of("*?[") != std::string_view::npos; }

}  // namespace sg

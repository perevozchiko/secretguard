#include "shell.hpp"

#include <algorithm>
#include <cctype>

namespace sg::shell {
namespace {

bool is_op_char(char c) { return c == '|' || c == '&' || c == ';' || c == '<' || c == '>' || c == '(' || c == ')'; }

const char* kOps[] = {"&&", "||", ";;", "|&", ">>", "<<<", "<<", "&>>", "&>", ">&", "<&", ">|", "<>",
                      "|",  "&",  ";",  "<",  ">",  "(",   ")"};

}  // namespace

std::vector<Token> lex(std::string_view s) {
    std::vector<Token> out;
    std::vector<std::string> heredoc_delims;
    bool want_delim = false;
    size_t i = 0;
    std::string word, raw;
    bool in_word = false, quoted = false;
    auto flush = [&] {
        if (in_word) {
            out.push_back({Kind::Word, word, raw, quoted});
            if (want_delim) {
                heredoc_delims.push_back(word);
                want_delim = false;
            }
        }
        word.clear();
        raw.clear();
        in_word = false;
        quoted = false;
    };
    auto op = [&](std::string text) {
        flush();
        out.push_back({Kind::Op, std::move(text), {}, false});
    };
    while (i < s.size()) {
        char c = s[i];
        if (c == '\n') {
            op("\n");
            ++i;
            for (const auto& delim : heredoc_delims) {
                std::string body;
                while (i < s.size()) {
                    size_t eol = s.find('\n', i);
                    if (eol == std::string_view::npos) eol = s.size();
                    std::string_view line = s.substr(i, eol - i);
                    i = std::min(eol + 1, s.size());
                    std::string_view trimmed = line;
                    while (!trimmed.empty() && trimmed.front() == '\t') trimmed.remove_prefix(1);
                    if (trimmed == delim) break;
                    body.append(line);
                    body += '\n';
                }
                out.push_back({Kind::Op, "heredoc-body", body, false});
            }
            heredoc_delims.clear();
            continue;
        }
        if (c == ' ' || c == '\t' || c == '\r') {
            flush();
            ++i;
            continue;
        }
        if (c == '#' && !in_word) {
            while (i < s.size() && s[i] != '\n') ++i;
            continue;
        }
        if (c == '\\') {
            if (i + 1 < s.size()) {
                if (s[i + 1] == '\n') {  // line continuation
                    i += 2;
                    continue;
                }
                word += s[i + 1];
                raw += s.substr(i, 2);
                in_word = true;
                i += 2;
            } else {
                ++i;
            }
            continue;
        }
        if (c == '\'') {
            size_t end = s.find('\'', i + 1);
            if (end == std::string_view::npos) end = s.size();
            word += s.substr(i + 1, end - i - 1);
            raw += s.substr(i, std::min(end + 1, s.size()) - i);
            in_word = quoted = true;
            i = end + 1;
            continue;
        }
        if (c == '$' && i + 1 < s.size() && s[i + 1] == '\'') {  // $'ANSI-C'
            size_t j = i + 2;
            std::string val;
            while (j < s.size() && s[j] != '\'') {
                if (s[j] == '\\' && j + 1 < s.size()) {
                    char e = s[j + 1];
                    j += 2;
                    switch (e) {
                        case 'n': val += '\n'; break;
                        case 't': val += '\t'; break;
                        case 'r': val += '\r'; break;
                        case '\\': val += '\\'; break;
                        case '\'': val += '\''; break;
                        case '"': val += '"'; break;
                        case 'x': {
                            int v = 0, n = 0;
                            while (n < 2 && j < s.size() && std::isxdigit(static_cast<unsigned char>(s[j]))) {
                                char h = char(std::tolower(static_cast<unsigned char>(s[j])));
                                v = v * 16 + (h <= '9' ? h - '0' : h - 'a' + 10);
                                ++j;
                                ++n;
                            }
                            val += char(v);
                            break;
                        }
                        default:
                            if (e >= '0' && e <= '7') {
                                int v = e - '0', n = 1;
                                while (n < 3 && j < s.size() && s[j] >= '0' && s[j] <= '7') {
                                    v = v * 8 + (s[j] - '0');
                                    ++j;
                                    ++n;
                                }
                                val += char(v);
                            } else {
                                val += '\\';
                                val += e;
                            }
                    }
                } else {
                    val += s[j++];
                }
            }
            word += val;
            raw += s.substr(i, std::min(j + 1, s.size()) - i);
            in_word = quoted = true;
            i = j + 1;
            continue;
        }
        if (c == '"') {
            size_t j = i + 1;
            while (j < s.size() && s[j] != '"') {
                if (s[j] == '\\' && j + 1 < s.size() &&
                    (s[j + 1] == '"' || s[j + 1] == '\\' || s[j + 1] == '$' || s[j + 1] == '`')) {
                    word += s[j + 1];
                    j += 2;
                } else {
                    word += s[j++];
                }
            }
            raw += s.substr(i, std::min(j + 1, s.size()) - i);
            in_word = quoted = true;
            i = j + 1;
            continue;
        }
        if (c == '$' && i + 1 < s.size() && s[i + 1] == '(') {
            if (i + 2 < s.size() && s[i + 2] == '(') {  // $(( arithmetic ))
                word += "$((";
                raw += "$((";
                in_word = true;
                i += 3;
                continue;
            }
            op("$(");
            i += 2;
            continue;
        }
        if (c == '`') {
            op("`");
            ++i;
            continue;
        }
        if ((c == '<' || c == '>') && i + 1 < s.size() && s[i + 1] == '(') {  // process substitution
            op(std::string(1, c) + "(");
            i += 2;
            continue;
        }
        if (is_op_char(c)) {
            // A word made only of digits directly before a redirection is a file descriptor.
            if ((c == '<' || c == '>') && in_word && !quoted &&
                std::all_of(word.begin(), word.end(), [](char d) { return std::isdigit(static_cast<unsigned char>(d)); })) {
                word.clear();
                raw.clear();
                in_word = false;
            }
            for (const char* o : kOps) {
                std::string_view ov(o);
                if (s.substr(i, ov.size()) == ov) {
                    op(std::string(ov));
                    i += ov.size();
                    if (ov == "<<") {
                        if (i < s.size() && s[i] == '-') ++i;  // <<-
                        want_delim = true;
                    }
                    // "2>&1": swallow the fd after >& / <&
                    if ((ov == ">&" || ov == "<&") && i < s.size() &&
                        (std::isdigit(static_cast<unsigned char>(s[i])) || s[i] == '-')) {
                        while (i < s.size() && (std::isdigit(static_cast<unsigned char>(s[i])) || s[i] == '-')) ++i;
                        out.back().text = "dup";
                    }
                    break;
                }
            }
            continue;
        }
        word += c;
        raw += c;
        in_word = true;
        ++i;
    }
    flush();
    return out;
}

namespace {

bool is_assignment(const std::string& w) {
    size_t eq = w.find('=');
    if (eq == std::string::npos || eq == 0) return false;
    for (size_t i = 0; i < eq; ++i) {
        char c = w[i];
        if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '_')) return false;
        if (i == 0 && std::isdigit(static_cast<unsigned char>(c))) return false;
    }
    return true;
}

bool is_redirect(const std::string& op) {
    return op == "<" || op == ">" || op == ">>" || op == "&>" || op == "&>>" || op == ">|" || op == "<>" ||
           op == "<<<" || op == "<<" || op == ">&" || op == "<&";
}

}  // namespace

std::vector<SimpleCommand> parse(std::string_view command) {
    std::vector<SimpleCommand> cmds;
    SimpleCommand cur;
    auto finish = [&] {
        if (!cur.argv.empty() || !cur.assignments.empty() || !cur.redirects.empty() || !cur.heredocs.empty())
            cmds.push_back(std::move(cur));
        cur = SimpleCommand{};
    };
    auto tokens = lex(command);
    std::vector<size_t> pending_bodies;  // indexes into cmds (SIZE_MAX = cur)
    for (size_t i = 0; i < tokens.size(); ++i) {
        const Token& t = tokens[i];
        if (t.kind == Kind::Op) {
            if (t.text == "dup") continue;
            if (t.text == "heredoc-body") {
                if (!pending_bodies.empty()) {
                    size_t idx = pending_bodies.front();
                    pending_bodies.erase(pending_bodies.begin());
                    if (idx < cmds.size()) cmds[idx].heredocs.push_back(t.raw);
                    else cur.heredocs.push_back(t.raw);
                }
                continue;
            }
            if (is_redirect(t.text)) {
                if (t.text == "<<") pending_bodies.push_back(cmds.size());  // cur will land at this index
                if (i + 1 < tokens.size() && tokens[i + 1].kind == Kind::Word) {
                    cur.redirects.push_back({t.text, tokens[i + 1].text});
                    ++i;
                }
                continue;
            }
            finish();
            continue;
        }
        if (cur.argv.empty() && is_assignment(t.text)) {
            cur.assignments.push_back(t.text);
            continue;
        }
        cur.argv.push_back(t.text);
        cur.raw_argv.push_back(t.raw);
    }
    finish();
    return cmds;
}

std::string command_name(const std::string& argv0) {
    std::string s = argv0;
    while (!s.empty() && s[0] == '\\') s.erase(0, 1);
    size_t slash = s.rfind('/');
    return slash == std::string::npos ? s : s.substr(slash + 1);
}

}  // namespace sg::shell

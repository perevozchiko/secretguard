#include "detect.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <fstream>
#include <random>
#include <sstream>
#include <sys/stat.h>

namespace sg {
namespace {

enum class Cs { Alnum, AlnumUnderscore, B64Url, UpperDigit, Hex, AlnumDash, B64, SendGrid };

bool in_cs(Cs cs, char c) {
    unsigned char u = static_cast<unsigned char>(c);
    bool alnum = std::isalnum(u) != 0;
    switch (cs) {
        case Cs::Alnum: return alnum;
        case Cs::AlnumUnderscore: return alnum || c == '_';
        case Cs::B64Url: return alnum || c == '_' || c == '-';
        case Cs::UpperDigit: return (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
        case Cs::Hex: return std::isxdigit(u) != 0;
        case Cs::AlnumDash: return alnum || c == '-';
        case Cs::B64: return alnum || c == '+' || c == '/' || c == '=';
        case Cs::SendGrid: return alnum || c == '_' || c == '-' || c == '.';
    }
    return false;
}

struct PrefixRule {
    const char* id;
    const char* prefix;
    Cs cs;
    size_t min;  // length of the body after the prefix
    size_t max;  // min == max means exact length (a longer run is not a match)
};

// Longer / more specific prefixes first: a span claimed by one rule is not reported again.
constexpr PrefixRule kPrefixRules[] = {
    {"anthropic_api_key", "sk-ant-", Cs::B64Url, 32, 512},
    {"openai_api_key", "sk-proj-", Cs::B64Url, 32, 512},
    {"openai_api_key", "sk-svcacct-", Cs::B64Url, 32, 512},
    {"openai_api_key", "sk-admin-", Cs::B64Url, 32, 512},
    {"stripe_secret_key", "sk_live_", Cs::Alnum, 20, 256},
    {"stripe_restricted_key", "rk_live_", Cs::Alnum, 20, 256},
    {"stripe_test_key", "sk_test_", Cs::Alnum, 20, 256},
    {"github_fine_grained_pat", "github_pat_", Cs::AlnumUnderscore, 60, 255},
    {"github_token", "ghp_", Cs::Alnum, 36, 36},
    {"github_token", "gho_", Cs::Alnum, 36, 36},
    {"github_token", "ghu_", Cs::Alnum, 36, 36},
    {"github_token", "ghs_", Cs::Alnum, 36, 36},
    {"github_token", "ghr_", Cs::Alnum, 36, 36},
    {"gitlab_token", "glpat-", Cs::B64Url, 20, 64},
    {"slack_token", "xoxb-", Cs::AlnumDash, 20, 255},
    {"slack_token", "xoxp-", Cs::AlnumDash, 20, 255},
    {"slack_token", "xoxa-", Cs::AlnumDash, 20, 255},
    {"slack_token", "xoxr-", Cs::AlnumDash, 20, 255},
    {"slack_token", "xoxs-", Cs::AlnumDash, 20, 255},
    {"aws_access_key_id", "AKIA", Cs::UpperDigit, 16, 16},
    {"aws_access_key_id", "ASIA", Cs::UpperDigit, 16, 16},
    {"google_api_key", "AIza", Cs::B64Url, 35, 35},
    {"npm_token", "npm_", Cs::Alnum, 36, 36},
    {"pypi_token", "pypi-AgEIcHlwaS5vcmc", Cs::B64Url, 50, 512},
    {"huggingface_token", "hf_", Cs::Alnum, 34, 40},
    {"digitalocean_token", "dop_v1_", Cs::Hex, 64, 64},
    {"sendgrid_api_key", "SG.", Cs::SendGrid, 60, 80},
    {"openai_api_key", "sk-", Cs::Alnum, 40, 64},
};

bool is_word_char(char c) {
    unsigned char u = static_cast<unsigned char>(c);
    return std::isalnum(u) || c == '_';
}

bool overlaps(const std::vector<Finding>& out, size_t off, size_t len) {
    for (const auto& f : out)
        if (off < f.offset + f.length && f.offset < off + len) return true;
    return false;
}

void scan_prefix_rules(std::string_view text, std::vector<Finding>& out, size_t max_findings) {
    for (const auto& rule : kPrefixRules) {
        std::string_view prefix(rule.prefix);
        size_t pos = 0;
        while (out.size() < max_findings && (pos = text.find(prefix, pos)) != std::string_view::npos) {
            size_t start = pos;
            pos += prefix.size();
            if (start > 0 && is_word_char(text[start - 1])) continue;
            size_t end = pos;
            while (end < text.size() && in_cs(rule.cs, text[end])) ++end;
            size_t body = end - pos;
            if (body < rule.min) continue;
            if (rule.min == rule.max && body != rule.min) continue;
            if (body > rule.max) end = pos + rule.max;
            if (!overlaps(out, start, end - start)) out.push_back({rule.id, start, end - start});
            pos = end;
        }
    }
}

void scan_private_keys(std::string_view text, std::vector<Finding>& out, size_t max_findings) {
    size_t pos = 0;
    constexpr std::string_view kBegin = "-----BEGIN ";
    while (out.size() < max_findings && (pos = text.find(kBegin, pos)) != std::string_view::npos) {
        size_t line_end = text.find("-----", pos + kBegin.size());
        if (line_end == std::string_view::npos || line_end - pos > 64) {
            pos += kBegin.size();
            continue;
        }
        std::string_view label = text.substr(pos + kBegin.size(), line_end - pos - kBegin.size());
        if (label.find("PRIVATE KEY") != std::string_view::npos) {
            std::string end_marker = "-----END " + std::string(label) + "-----";
            size_t end = text.find(end_marker, line_end);
            size_t len = end == std::string_view::npos ? (line_end + 5 - pos) : (end + end_marker.size() - pos);
            if (!overlaps(out, pos, len)) out.push_back({"private_key", pos, len});
        }
        pos = line_end + 5;
    }
}

size_t b64url_run(std::string_view text, size_t pos) {
    size_t n = 0;
    while (pos + n < text.size() && in_cs(Cs::B64Url, text[pos + n])) ++n;
    return n;
}

void scan_jwt(std::string_view text, std::vector<Finding>& out, size_t max_findings) {
    size_t pos = 0;
    while (out.size() < max_findings && (pos = text.find("eyJ", pos)) != std::string_view::npos) {
        size_t start = pos;
        pos += 3;
        if (start > 0 && is_word_char(text[start - 1])) continue;
        size_t a = b64url_run(text, start);
        if (a < 10 || start + a >= text.size() || text[start + a] != '.') continue;
        size_t p2 = start + a + 1;
        if (text.substr(p2, 3) != "eyJ") continue;
        size_t b = b64url_run(text, p2);
        if (b < 10 || p2 + b >= text.size() || text[p2 + b] != '.') continue;
        size_t p3 = p2 + b + 1;
        size_t c = b64url_run(text, p3);
        if (c < 10) continue;
        size_t len = p3 + c - start;
        if (!overlaps(out, start, len)) out.push_back({"jwt", start, len});
        pos = start + len;
    }
}

bool value_char(char c) {
    unsigned char u = static_cast<unsigned char>(c);
    return std::isalnum(u) || c == '_' || c == '-' || c == '+' || c == '/' || c == '=' || c == '.' || c == '~' ||
           c == '!' || c == '@' || c == '#' || c == '%' || c == '^' || c == '*';
}

bool ident_char(char c) {
    unsigned char u = static_cast<unsigned char>(c);
    return std::isalnum(u) || c == '_' || c == '-' || c == '.';
}

bool looks_random(std::string_view v) {
    if (v.size() < 16 || v.size() > 512) return false;
    if (is_placeholder(v)) return false;
    bool lower = false, upper = false, digit = false;
    for (char c : v) {
        if (c >= 'a' && c <= 'z') lower = true;
        else if (c >= 'A' && c <= 'Z') upper = true;
        else if (c >= '0' && c <= '9') digit = true;
    }
    int classes = int(lower) + int(upper) + int(digit);
    if (classes < 2 || !digit) return false;
    // snake_case or dotted identifiers ("user_profile_v2", "com.example.app1") are not secrets.
    if (!upper && (v.find('_') != std::string_view::npos || v.find('.') != std::string_view::npos) &&
        v.find_first_of("+/=") == std::string_view::npos) {
        size_t letters = 0;
        for (char c : v)
            if (std::isalpha(static_cast<unsigned char>(c))) ++letters;
        if (letters * 10 > v.size() * 7) return false;
    }
    return shannon_entropy(v) >= 3.5;
}

// NAME = "value" / NAME: value / "name": "value" / NAME=value
void scan_assignments(std::string_view text, std::vector<Finding>& out, size_t max_findings) {
    for (size_t i = 0; i < text.size() && out.size() < max_findings; ++i) {
        char c = text[i];
        if (c != '=' && c != ':') continue;
        if (c == '=' && i + 1 < text.size() && text[i + 1] == '=') {  // "==" comparison
            ++i;
            continue;
        }
        // Name before the operator.
        size_t j = i;
        while (j > 0 && (text[j - 1] == ' ' || text[j - 1] == '\t')) --j;
        if (j > 0 && (text[j - 1] == '"' || text[j - 1] == '\'')) --j;
        size_t name_end = j;
        while (j > 0 && ident_char(text[j - 1])) --j;
        if (j == name_end) continue;
        std::string_view name = text.substr(j, name_end - j);
        if (!is_secret_name(name)) continue;
        // Value after the operator.
        size_t k = i + 1;
        if (c == ':' && k < text.size() && text[k] == '=') ++k;  // :=
        while (k < text.size() && (text[k] == ' ' || text[k] == '\t')) ++k;
        if (k < text.size() && (text[k] == '"' || text[k] == '\'')) ++k;
        size_t vstart = k;
        while (k < text.size() && value_char(text[k])) ++k;
        std::string_view value = text.substr(vstart, k - vstart);
        if (looks_random(value) && !overlaps(out, vstart, value.size()))
            out.push_back({"secret_assignment", vstart, value.size()});
    }
}

}  // namespace

double shannon_entropy(std::string_view s) {
    if (s.empty()) return 0;
    std::array<size_t, 256> counts{};
    for (unsigned char c : s) ++counts[c];
    double h = 0;
    for (size_t n : counts) {
        if (!n) continue;
        double p = double(n) / double(s.size());
        h -= p * std::log2(p);
    }
    return h;
}

bool is_secret_name(std::string_view name) {
    static const char* kWords[] = {"KEY",        "APIKEY",     "TOKEN",       "SECRET",    "SECRETS",
                                   "PASSWORD",   "PASSWD",     "PASSPHRASE",  "CREDENTIAL", "CREDENTIALS",
                                   "PRIVATEKEY", "ACCESSKEY",  "SECRETKEY",   "AUTHTOKEN",  "CLIENTSECRET",
                                   "APITOKEN",   "ACCESSTOKEN", "REFRESHTOKEN", "PAT",      "DSN"};
    std::string seg;
    auto check = [&](const std::string& s) {
        for (const char* w : kWords)
            if (s == w) return true;
        return false;
    };
    std::string upper;
    for (char ch : name) upper += char(std::toupper(static_cast<unsigned char>(ch)));
    // camelCase: apiKey -> API KEY
    std::string split;
    for (size_t i = 0; i < name.size(); ++i) {
        char ch = name[i];
        if (i > 0 && std::isupper(static_cast<unsigned char>(ch)) && std::islower(static_cast<unsigned char>(name[i - 1])))
            split += '_';
        split += char(std::toupper(static_cast<unsigned char>(ch)));
    }
    for (const std::string& variant : {upper, split}) {
        seg.clear();
        for (char ch : variant) {
            if (ch == '_' || ch == '-' || ch == '.') {
                if (check(seg)) return true;
                seg.clear();
            } else {
                seg += ch;
            }
        }
        if (check(seg)) return true;
    }
    return false;
}

bool is_placeholder(std::string_view value) {
    if (value.empty()) return true;
    std::string lower;
    for (char c : value) lower += char(std::tolower(static_cast<unsigned char>(c)));
    static const char* kMarkers[] = {"your",  "example", "xxxx",    "changeme", "placeholder", "dummy",
                                     "<",     "${",      "{{",      "redacted", "secret_here", "insert",
                                     "replace", "todo",  "process.env", "os.environ", "getenv"};
    for (const char* m : kMarkers)
        if (lower.find(m) != std::string::npos) return true;
    bool same = std::all_of(value.begin(), value.end(), [&](char c) { return c == value[0]; });
    if (same) return true;
    static const char* kExact[] = {"password", "true", "false", "null", "none", "secret", "test", "localhost"};
    for (const char* e : kExact)
        if (lower == e) return true;
    return false;
}

uint64_t rolling_hash(std::string_view s) {
    constexpr uint64_t B = 1099511628211ULL;
    uint64_t h = 0;
    for (unsigned char c : s) h = h * B + c + 1;
    return h;
}

void Fingerprints::ensure_salt() {
    if (!salt_.empty()) return;
    std::random_device rd;
    std::string raw(16, '\0');
    for (auto& ch : raw) ch = char(rd() & 0xFF);
    salt_ = raw;
}

Sha256Digest Fingerprints::salted(std::string_view value) const {
    Sha256 h;
    h.update(salt_);
    h.update(value);
    return h.finish();
}

bool Fingerprints::add(std::string_view secret) {
    if (secret.size() < kMinSecretLength) return false;
    ensure_salt();
    Entry e{uint32_t(rolling_hash(secret) >> 32), salted(secret)};
    auto& bucket = by_length_[secret.size()];
    for (const auto& existing : bucket)
        if (existing.digest == e.digest) return false;
    bucket.push_back(e);
    ++count_;
    return true;
}

bool Fingerprints::load(const std::string& path) {
    std::ifstream in(path);
    if (!in) return false;
    std::string header;
    std::getline(in, header);
    if (header != "secretguard-fingerprints v1") return false;
    std::string word, salt_hex;
    in >> word >> salt_hex;
    if (word != "salt" || salt_hex.size() != 32) return false;
    salt_.assign(16, '\0');
    if (!from_hex(salt_hex, reinterpret_cast<uint8_t*>(salt_.data()), 16)) return false;
    by_length_.clear();
    count_ = 0;
    size_t len;
    std::string roll_hex, digest_hex;
    while (in >> len >> roll_hex >> digest_hex) {
        Entry e{};
        uint8_t roll_bytes[4];
        if (!from_hex(roll_hex, roll_bytes, 4) || !from_hex(digest_hex, e.digest.data(), 32)) continue;
        e.roll = uint32_t(roll_bytes[0]) << 24 | uint32_t(roll_bytes[1]) << 16 | uint32_t(roll_bytes[2]) << 8 |
                 roll_bytes[3];
        by_length_[len].push_back(e);
        ++count_;
    }
    return true;
}

bool Fingerprints::save(const std::string& path) const {
    std::ostringstream os;
    os << "secretguard-fingerprints v1\n";
    os << "salt " << to_hex(reinterpret_cast<const uint8_t*>(salt_.data()), salt_.size()) << "\n";
    for (const auto& [len, entries] : by_length_) {
        for (const auto& e : entries) {
            uint8_t roll_bytes[4] = {uint8_t(e.roll >> 24), uint8_t(e.roll >> 16), uint8_t(e.roll >> 8),
                                     uint8_t(e.roll)};
            os << len << ' ' << to_hex(roll_bytes, 4) << ' ' << to_hex(e.digest.data(), 32) << "\n";
        }
    }
    std::string tmp = path + ".tmp";
    {
        std::ofstream out(tmp, std::ios::trunc);
        if (!out) return false;
        out << os.str();
        if (!out) return false;
    }
    ::chmod(tmp.c_str(), 0600);
    return std::rename(tmp.c_str(), path.c_str()) == 0;
}

void Fingerprints::find(std::string_view text, std::vector<Finding>& out, size_t max_findings) const {
    constexpr uint64_t B = 1099511628211ULL;
    for (const auto& [len, entries] : by_length_) {
        if (text.size() < len || entries.empty()) continue;
        uint64_t pow = 1;
        for (size_t i = 0; i < len; ++i) pow *= B;
        uint64_t h = rolling_hash(text.substr(0, len));
        for (size_t start = 0;; ++start) {
            uint32_t top = uint32_t(h >> 32);
            for (const auto& e : entries) {
                if (e.roll != top) continue;
                if (salted(text.substr(start, len)) == e.digest && !overlaps(out, start, len)) {
                    out.push_back({"known_secret", start, len});
                    if (out.size() >= max_findings) return;
                }
            }
            if (start + len >= text.size()) break;
            unsigned char old_c = static_cast<unsigned char>(text[start]);
            unsigned char new_c = static_cast<unsigned char>(text[start + len]);
            h = h * B + new_c + 1 - (uint64_t(old_c) + 1) * pow;
        }
    }
}

std::vector<Finding> scan_text(std::string_view text, const Fingerprints* fp, size_t max_findings) {
    std::vector<Finding> out;
    if (fp) fp->find(text, out, max_findings);
    scan_private_keys(text, out, max_findings);
    scan_prefix_rules(text, out, max_findings);
    scan_jwt(text, out, max_findings);
    scan_assignments(text, out, max_findings);
    std::sort(out.begin(), out.end(), [](const Finding& a, const Finding& b) { return a.offset < b.offset; });
    return out;
}

std::string redact(std::string_view text, const Fingerprints* fp) {
    auto findings = scan_text(text, fp, 1000);
    std::string out;
    size_t pos = 0;
    for (const auto& f : findings) {
        if (f.offset < pos) continue;
        out.append(text.substr(pos, f.offset - pos));
        out += "[REDACTED:" + f.rule + "]";
        pos = f.offset + f.length;
    }
    out.append(text.substr(pos));
    return out;
}

size_t line_of(std::string_view text, size_t offset) {
    return size_t(std::count(text.begin(), text.begin() + long(std::min(offset, text.size())), '\n')) + 1;
}

}  // namespace sg

// Secret detection in text: well-known token formats, private keys, high-entropy
// "NAME = value" assignments, and the user's own secrets by salted fingerprint.
#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "sha256.hpp"

namespace sg {

struct Finding {
    std::string rule;  // e.g. "github_token", "known_secret"
    size_t offset = 0;
    size_t length = 0;
};

// Exact-value matching of the user's real secrets. Only salted SHA-256 digests and a
// 32-bit rolling-hash prefilter are stored, never the values.
class Fingerprints {
public:
    static constexpr size_t kMinSecretLength = 8;

    bool load(const std::string& path);           // false if missing or unreadable
    bool save(const std::string& path) const;     // writes with mode 0600
    bool add(std::string_view secret);            // false if too short or already present
    size_t size() const { return count_; }
    void find(std::string_view text, std::vector<Finding>& out, size_t max_findings) const;

private:
    struct Entry {
        uint32_t roll;
        Sha256Digest digest;
    };
    std::string salt_;
    std::map<size_t, std::vector<Entry>> by_length_;
    size_t count_ = 0;

    void ensure_salt();
    Sha256Digest salted(std::string_view value) const;
};

uint64_t rolling_hash(std::string_view s);

// Scan text for secrets. fp may be null.
std::vector<Finding> scan_text(std::string_view text, const Fingerprints* fp, size_t max_findings = 32);

// Replace every finding with "[REDACTED:<rule>]".
std::string redact(std::string_view text, const Fingerprints* fp);

// 1-based line number of offset.
size_t line_of(std::string_view text, size_t offset);

// True if NAME looks like it holds a secret (API_KEY, GITHUB_TOKEN, DB_PASSWORD...).
bool is_secret_name(std::string_view name);

// True for obvious placeholders such as "changeme", "<your-key>", "${VAR}", "xxxxxxxx".
bool is_placeholder(std::string_view value);

double shannon_entropy(std::string_view s);

}  // namespace sg

// Small self-contained SHA-256 (FIPS 180-4), used for salted secret fingerprints.
#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <string_view>

namespace sg {

using Sha256Digest = std::array<uint8_t, 32>;

class Sha256 {
public:
    Sha256();
    void update(std::string_view data);
    Sha256Digest finish();

private:
    void block(const uint8_t* p);
    uint32_t h_[8];
    uint8_t buf_[64];
    size_t buf_len_ = 0;
    uint64_t total_ = 0;
};

Sha256Digest sha256(std::string_view data);
std::string to_hex(const uint8_t* data, size_t n);
bool from_hex(std::string_view hex, uint8_t* out, size_t n);

}  // namespace sg

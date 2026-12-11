// Path glob matching: '*' and '?' stay inside one path segment, '**' crosses segments,
// '[...]' is a character class. A wildcard never matches a leading '.' of a segment
// unless the pattern spells the dot, like shells do.
#pragma once

#include <string_view>

namespace sg {

bool glob_match(std::string_view pattern, std::string_view text);
bool has_glob_chars(std::string_view s);

}  // namespace sg

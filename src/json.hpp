// Minimal JSON value, parser and serializer (enough for hook I/O and settings files).
#pragma once

#include <cstddef>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace sg::json {

struct Value;
using Array = std::vector<Value>;
using Object = std::vector<std::pair<std::string, Value>>;  // keeps key order

struct ParseError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

struct Value {
    std::variant<std::nullptr_t, bool, double, std::string, Array, Object> v;

    Value() : v(nullptr) {}
    Value(std::nullptr_t) : v(nullptr) {}
    Value(bool b) : v(b) {}
    Value(double d) : v(d) {}
    Value(int i) : v(static_cast<double>(i)) {}
    Value(const char* s) : v(std::string(s)) {}
    Value(std::string s) : v(std::move(s)) {}
    Value(Array a) : v(std::move(a)) {}
    Value(Object o) : v(std::move(o)) {}

    bool is_null() const { return std::holds_alternative<std::nullptr_t>(v); }
    bool is_bool() const { return std::holds_alternative<bool>(v); }
    bool is_number() const { return std::holds_alternative<double>(v); }
    bool is_string() const { return std::holds_alternative<std::string>(v); }
    bool is_array() const { return std::holds_alternative<Array>(v); }
    bool is_object() const { return std::holds_alternative<Object>(v); }

    const std::string& str() const { return std::get<std::string>(v); }
    bool boolean() const { return std::get<bool>(v); }
    double number() const { return std::get<double>(v); }
    const Array& arr() const { return std::get<Array>(v); }
    Array& arr() { return std::get<Array>(v); }
    const Object& obj() const { return std::get<Object>(v); }
    Object& obj() { return std::get<Object>(v); }

    // Object helpers. find() returns nullptr when this is not an object or the key is absent.
    const Value* find(std::string_view key) const;
    Value* find(std::string_view key);
    Value& operator[](std::string_view key);  // turns null into an object; inserts if missing
    bool erase(std::string_view key);
    std::string get_string(std::string_view key, std::string def = {}) const;
};

Value parse(std::string_view text);
std::string dump(const Value& value, int indent = -1);

}  // namespace sg::json

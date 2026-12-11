// A small POSIX-shell lexer: enough to see which commands run and which words they get,
// after quote removal. It does not execute or fully expand anything.
#pragma once

#include <string>
#include <string_view>
#include <vector>

namespace sg::shell {

enum class Kind { Word, Op };

struct Token {
    Kind kind;
    std::string text;   // for words: after quote removal
    std::string raw;    // for words: as written (used to see "$VAR" expansions)
    bool quoted = false;
};

std::vector<Token> lex(std::string_view command);

struct Redirect {
    std::string op;      // ">", ">>", "<", "&>", ...
    std::string target;
};

struct SimpleCommand {
    std::vector<std::string> assignments;   // leading NAME=value words
    std::vector<std::string> argv;          // after quote removal
    std::vector<std::string> raw_argv;      // as written
    std::vector<Redirect> redirects;
    std::vector<std::string> heredocs;     // bodies of << here-documents, in order
};

// Split into simple commands at ; & | && || newline ( ) $( ` and redirections.
std::vector<SimpleCommand> parse(std::string_view command);

// "/usr/bin/cat" -> "cat"; strips leading "\".
std::string command_name(const std::string& argv0);

}  // namespace sg::shell

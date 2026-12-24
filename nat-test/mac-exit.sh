#!/bin/sh
# Usage: sh nat-test/mac-exit.sh /absolute/path/to/new-empty-scratch-directory
set -eu
test "$(uname -s)" = Darwin
test "$#" = 1
mkdir "$1"
clang -std=c11 -Wall -Wextra -Wno-unused-function nat-test/mac-exit.c -o "$1/mac-exit"
"$1/mac-exit"

#!/usr/bin/env bash
# Re-read the fixtures with the JDK and compare with the committed gold files.
#   tests/java/check.sh            check (CI)
#   tests/java/check.sh --update   rewrite the gold files
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
fx="$here/../fixtures"
status=0
check() { # gold-file dir globs...
  local gold="$1" dir="$2"; shift 2
  local out; out="$(mktemp)"
  # globs expand inside the fixture directory
  (cd "$fx/$dir" && eval "\"\$here/run.sh\" read $*") > "$out"
  if [ "${update:-}" = 1 ]; then mv "$out" "$fx/$dir/$gold"; return; fi
  if ! diff -u "$fx/$dir/$gold" "$out"; then status=1; fi
  rm -f "$out"
}
check_digest() { # dir gold-file inputs-file [sha512] (files in fixtures/DIR)
  local out; out="$(mktemp)"
  "$here/run.sh" digest "$fx/$1/$3" ${4:-} > "$out"
  if [ "${update:-}" = 1 ]; then mv "$out" "$fx/$1/$2"; return; fi
  if ! diff -u "$fx/$1/$2" "$out"; then status=1; fi
  rm -f "$out"
}
check_jwk() { # dir gold-file inputs-file (files in fixtures/DIR)
  local out; out="$(mktemp)"
  "$here/run.sh" jwk "$fx/$1/$3" > "$out"
  if [ "${update:-}" = 1 ]; then mv "$out" "$fx/$1/$2"; return; fi
  if ! diff -u "$fx/$1/$2" "$out"; then status=1; fi
  rm -f "$out"
}
[ "${1:-}" = --update ] && update=1
. "$here/sets.sh"
exit $status

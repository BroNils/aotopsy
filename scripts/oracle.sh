#!/usr/bin/env bash
# The execution oracle: compares the machine code of functions with their pseudocode
# (tools/semoracle/README.md, rules in tools/semoracle/RULES.md). Without arguments it prints
# its commands.
# Exit codes: 0 ok, 1 the gate has failed or the run broke off, 2 a wrong command line or
# something is missing. If the program itself crashes, that is another code than 0 too.
# Requires Go, a C compiler and libunicorn-dev, and the binaries of the lists
# tools/semoracle/testdata/*.sha256 (not redistributable / not in CI).
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
bin="$root/.tmp/oracle/oracle"

# Whatever goes wrong from here on, nobody finds the results of an earlier run of the same
# population. Without the name of one it is all of them.
case "${1:-}" in
  run | check | record)
    case " ${*:2} " in
      *" bw "*) rm -f "$root/.tmp/oracle/bw.jsonl" ;;
      *" wide "*) rm -f "$root/.tmp/oracle/wide.jsonl" ;;
      *" held-out "*) ;; # has none
      *) rm -f "$root/.tmp/oracle/bw.jsonl" "$root/.tmp/oracle/wide.jsonl" ;;
    esac
    ;;
esac

command -v go >/dev/null || { echo "oracle: go is not installed" >&2; exit 2; }
mkdir -p "$root/.tmp/oracle"
if ! (cd "$root" && go build -tags semoracle -o "$bin" ./tools/semoracle/cmd/oracle); then
  echo "oracle: the build failed; it needs a C compiler and libunicorn-dev" >&2
  exit 2
fi
ORACLE_ROOT="$root" exec "$bin" "$@"

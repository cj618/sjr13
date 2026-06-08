#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

tmp="${TMPDIR:-/tmp}/sjr13-test.$$"
mkdir "$tmp"
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

make clean
make
make -C tests test

out=$(printf 'hello world\n' | ./sjr13 encode -k test | ./sjr13 decode -k test)
test "$out" = "hello world"

./sjr13 encode -k test --armor < README.md > "$tmp/msg.sjr13"
./sjr13 decode -k test < "$tmp/msg.sjr13" > "$tmp/readme.out"
cmp README.md "$tmp/readme.out"

./sjr13 encode --hex-key 00112233445566778899 -f README.md -o "$tmp/hex.sjr13"
./sjr13 decode --hex-key 00112233445566778899 -f "$tmp/hex.sjr13" -o "$tmp/hex.out"
cmp README.md "$tmp/hex.out"

if ./sjr13 decode -k test < tests/corpus/malformed_base64.txt > "$tmp/bad.out" 2> "$tmp/bad.err"; then
	echo "malformed input was accepted" >&2
	exit 1
fi
grep "sjr13: malformed encoded message" "$tmp/bad.err" >/dev/null

if ./sjr13 encode < tests/corpus/plain_basic.txt > "$tmp/no-key.out" 2> "$tmp/no-key.err"; then
	echo "missing key was accepted" >&2
	exit 1
fi
grep "sjr13: missing key" "$tmp/no-key.err" >/dev/null

if ./sjr13 encdoe -k test < tests/corpus/plain_basic.txt > "$tmp/unknown.out" 2> "$tmp/unknown.err"; then
	echo "unknown command was accepted" >&2
	exit 1
fi
grep "sjr13: unknown command: encdoe" "$tmp/unknown.err" >/dev/null

big="$tmp/big.txt"
i=0
while [ "$i" -lt 1024 ]; do
	cat README.md >> "$big"
	i=$((i + 1))
done
./sjr13 encode -k test < "$big" | ./sjr13 decode -k test > "$tmp/big.out"
cmp "$big" "$tmp/big.out"

./sjr13 --help > "$tmp/help.out"
./sjr13 version > "$tmp/version.out"
grep "usage: sjr13 encode|decode" "$tmp/help.out" >/dev/null
grep "sjr13 " "$tmp/version.out" >/dev/null

find "$tmp" -type f -name '*.tmp' -print | grep . && exit 1

echo "all tests passed"

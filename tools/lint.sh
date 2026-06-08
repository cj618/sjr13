#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

status=0
for f in .gitignore Makefile README.md LICENSE CHANGELOG TODO man/sjr13.1 \
	tools/run-tests.sh tools/lint.sh src/*.c src/*.h src/*.cc \
	tests/Makefile tests/*.c tests/*.cc tests/corpus/*; do
	if [ -f "$f" ]; then
		if grep -n '[[:blank:]]$' "$f" >/tmp/sjr13-lint.$$ 2>/dev/null; then
			cat /tmp/sjr13-lint.$$
			status=1
		fi
	fi
done
rm -f /tmp/sjr13-lint.$$

exit "$status"

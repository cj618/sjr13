# sjr13

`sjr13` is a small local terminal message transformation utility. It reads
plain text, wraps it in a simple internal envelope, applies Skipjack in
deterministic codebook mode, encodes the result as Base64, then applies ROT13
to make a copy-and-paste-ready text message.

It can also reverse that process and write the original bytes back to standard
output or a file.

## What It Is Not

`sjr13` is not suitable for protecting sensitive communications against modern
adversaries. ROT13 provides no secrecy. Skipjack is a legacy 64-bit block
cipher, and this project intentionally uses deterministic ECB mode so the same
message and key produce the same output. ECB mode reveals repeated blocks and
is not appropriate for current protection of sensitive data.

Passphrase handling is also intentionally simple: `SHA256(passphrase)` is
computed once, with no salt and no iteration count, and the first 10 bytes are
used as the Skipjack key. This is for a legacy-compatible local transformation
tool, not for modern password-based protection.

## Build

```sh
make
```

The build uses only the base C and C++ toolchain. It is intended for OpenBSD,
FreeBSD, and macOS.

## Install

```sh
make install
```

The default install paths are:

```make
PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
MANDIR ?= $(PREFIX)/man/man1
```

Use `DESTDIR` for staged installs.

## Usage

```sh
echo "hello world" | sjr13 encode -k mykey
sjr13 decode -k mykey < message.txt
sjr13 encode -i
sjr13 decode -f encoded.txt -k mykey
printf 'hello world\n' | ./sjr13 encode -k test | ./sjr13 decode -k test
```

Commands:

```sh
sjr13 encode
sjr13 decode
sjr13 -e
sjr13 -d
sjr13 -i
sjr13 help
sjr13 version
sjr13 --help
sjr13 --version
```

Options:

```text
-k, --key s       passphrase
    --hex-key h   80-bit key as 20 hex characters
-f, --file path   read input from file
-o, --output path write output to file
    --armor       use SJR13 message armor
    --no-armor    do not use message armor
    --color       force terminal color
    --no-color    disable terminal color
-i                interactive mode
-q, --quiet       suppress non-essential messages
-h, --help        show help
-v, --version     show version
```

Utility mode reads from standard input and writes to standard output by
default. Errors are written to standard error, so the program is safe to use in
shell pipelines.

## Armor Blocks

Without `--armor`, encoding emits a single ROT13-transformed Base64 line.

With `--armor`, encoding emits:

```text
-----BEGIN SJR13 MESSAGE-----
...
-----END SJR13 MESSAGE-----
```

Armor is wrapped at 64 columns. Decode accepts armored and unarmored input and
ignores whitespace inside the encoded payload.

## Interactive Mode

Run:

```sh
sjr13
```

or:

```sh
sjr13 -i
```

Interactive mode asks whether to encode, decode, or quit. Paste input and end
it with a single line containing only a dot. Encoded output uses armor by
default so it can be copied into SMS, email, Signal, or another text channel.

## Key Modes

Passphrase mode:

```sh
sjr13 encode -k "passphrase" < plain.txt > encoded.txt
```

Raw key mode:

```sh
sjr13 encode --hex-key 00112233445566778899 < plain.txt
```

`--hex-key` requires exactly 20 hexadecimal characters. `--key` and
`--hex-key` cannot be used together.

## Exit Status

```text
0   success
1   general failure
2   command-line usage error
3   input/output error
4   decode/decryption failure
```

Decode validation failures use one public message:

```text
sjr13: decryption failed: wrong key or corrupted input
```

Malformed pasted text that is not valid transformed input is reported as:

```text
sjr13: malformed encoded message
```

## Testing

```sh
make test
make lint
make devtest
sh tools/run-tests.sh
```

The tests cover ROT13, Base64, SHA-256, key handling, armor, Skipjack block
vectors, padding and envelope checks, command-line behavior, and full
round-trips including README input.

## Compatibility Notes

The source uses C99 and C++11 with a simple BSD-style Makefile. It avoids
external libraries, package managers, CMake, autoconf, terminal UI libraries,
networking, clipboard access, and platform-specific crypto interfaces.

OpenBSD, FreeBSD, and macOS are the intended targets.

## License

See LICENSE file included with this software.
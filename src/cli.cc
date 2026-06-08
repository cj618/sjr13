/*
 * sjr13 - Copyright (c) 2026 C. R. Jervis
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#include "cli.h"

#include "key.h"
#include "transform.h"
#include "ui.h"
#include "util.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <vector>

#define SJR13_VERSION_TEXT "sjr13 0.1.0"

enum exit_code {
	EXIT_SJR13_OK = 0,
	EXIT_SJR13_GENERAL = 1,
	EXIT_SJR13_USAGE = 2,
	EXIT_SJR13_IO = 3,
	EXIT_SJR13_DECODE = 4
};

enum mode {
	MODE_NONE,
	MODE_ENCODE,
	MODE_DECODE,
	MODE_INTERACTIVE
};

struct options {
	mode run_mode;
	bool armor;
	bool armor_seen;
	bool no_armor_seen;
	bool quiet;
	bool key_seen;
	bool hex_key_seen;
	std::string key;
	std::string hex_key;
	std::string input_file;
	std::string output_file;

	options() : run_mode(MODE_NONE), armor(false), armor_seen(false),
	    no_armor_seen(false), quiet(false), key_seen(false),
	    hex_key_seen(false)
	{
	}
};

static void
print_help(std::ostream& os)
{
	os <<
"usage: sjr13 encode|decode [options]\n"
"       sjr13 -e|-d [options]\n"
"       sjr13 -i\n"
"       sjr13 help\n"
"       sjr13 version\n"
"\n"
"commands:\n"
"  encode        encode plaintext\n"
"  decode        decode transformed text\n"
"  help          show help\n"
"  version       show version\n"
"\n"
"options:\n"
"  -k, --key s       passphrase\n"
"      --hex-key h   80-bit key as 20 hex characters\n"
"  -f, --file path   read input from file\n"
"  -o, --output path write output to file\n"
"      --armor       use SJR13 message armor\n"
"      --no-armor    do not use message armor\n"
"      --color       force terminal color\n"
"      --no-color    disable terminal color\n"
"  -i                interactive mode\n"
"  -q, --quiet       suppress non-essential messages\n"
"  -h, --help        show help\n"
"  -v, --version     show version\n";
}

static void
print_version(std::ostream& os)
{
	os << SJR13_VERSION_TEXT << "\n";
}

static bool
need_value(int i, int argc, const std::string& opt)
{
	if (i + 1 < argc)
		return true;
	std::cerr << "sjr13: missing value for " << opt << "\n";
	return false;
}

static bool
set_mode(options& opt, mode m)
{
	if (opt.run_mode == MODE_NONE || opt.run_mode == m ||
	    m == MODE_INTERACTIVE) {
		opt.run_mode = m;
		return true;
	}
	std::cerr << "sjr13: conflicting commands\n";
	return false;
}

static int
parse_args(int argc, char **argv, options& opt)
{
	int i;
	std::string arg;

	for (i = 1; i < argc; i++) {
		arg = argv[i];
		if (arg == "help" || arg == "--help" || arg == "-h") {
			print_help(std::cout);
			return EXIT_SJR13_OK;
		}
		if (arg == "version" || arg == "--version" || arg == "-v") {
			print_version(std::cout);
			return EXIT_SJR13_OK;
		}
		if (arg == "encode" || arg == "-e") {
			if (!set_mode(opt, MODE_ENCODE))
				return EXIT_SJR13_USAGE;
			continue;
		}
		if (arg == "decode" || arg == "-d") {
			if (!set_mode(opt, MODE_DECODE))
				return EXIT_SJR13_USAGE;
			continue;
		}
		if (arg == "-i") {
			if (!set_mode(opt, MODE_INTERACTIVE))
				return EXIT_SJR13_USAGE;
			continue;
		}
		if (arg == "-k" || arg == "--key") {
			if (!need_value(i, argc, arg))
				return EXIT_SJR13_USAGE;
			opt.key = argv[++i];
			opt.key_seen = true;
			continue;
		}
		if (arg.compare(0, 6, "--key=") == 0) {
			opt.key = arg.substr(6);
			opt.key_seen = true;
			continue;
		}
		if (arg == "--hex-key") {
			if (!need_value(i, argc, arg))
				return EXIT_SJR13_USAGE;
			opt.hex_key = argv[++i];
			opt.hex_key_seen = true;
			continue;
		}
		if (arg.compare(0, 10, "--hex-key=") == 0) {
			opt.hex_key = arg.substr(10);
			opt.hex_key_seen = true;
			continue;
		}
		if (arg == "-f" || arg == "--file") {
			if (!need_value(i, argc, arg))
				return EXIT_SJR13_USAGE;
			opt.input_file = argv[++i];
			continue;
		}
		if (arg.compare(0, 7, "--file=") == 0) {
			opt.input_file = arg.substr(7);
			continue;
		}
		if (arg == "-o" || arg == "--output") {
			if (!need_value(i, argc, arg))
				return EXIT_SJR13_USAGE;
			opt.output_file = argv[++i];
			continue;
		}
		if (arg.compare(0, 9, "--output=") == 0) {
			opt.output_file = arg.substr(9);
			continue;
		}
		if (arg == "--armor") {
			opt.armor = true;
			opt.armor_seen = true;
			continue;
		}
		if (arg == "--no-armor") {
			opt.armor = false;
			opt.no_armor_seen = true;
			continue;
		}
		if (arg == "--color" || arg == "--no-color")
			continue;
		if (arg == "-q" || arg == "--quiet") {
			opt.quiet = true;
			continue;
		}
		if (!arg.empty() && arg[0] == '-') {
			std::cerr << "sjr13: unknown option: " << arg << "\n";
			return EXIT_SJR13_USAGE;
		}
		std::cerr << "sjr13: unknown command: " << arg << "\n";
		return EXIT_SJR13_USAGE;
	}

	return -1;
}

static int
read_input(const std::string& path, std::vector<uint8_t>& data)
{
	if (path.empty()) {
		std::string s((std::istreambuf_iterator<char>(std::cin)),
		    std::istreambuf_iterator<char>());
		data.assign(s.begin(), s.end());
		if (std::cin.bad()) {
			std::cerr << "sjr13: could not read input\n";
			return EXIT_SJR13_IO;
		}
		return EXIT_SJR13_OK;
	}

	std::ifstream file(path.c_str(), std::ios::binary);
	if (!file) {
		std::cerr << "sjr13: could not open input file: " << path << "\n";
		return EXIT_SJR13_IO;
	}
	std::string s((std::istreambuf_iterator<char>(file)),
	    std::istreambuf_iterator<char>());
	if (file.bad()) {
		std::cerr << "sjr13: could not read input file: " << path << "\n";
		return EXIT_SJR13_IO;
	}
	data.assign(s.begin(), s.end());
	return EXIT_SJR13_OK;
}

static int
write_output(const std::string& path, const uint8_t *data, size_t len)
{
	if (path.empty()) {
		std::cout.write(reinterpret_cast<const char *>(data),
		    static_cast<std::streamsize>(len));
		if (!std::cout) {
			std::cerr << "sjr13: could not write output\n";
			return EXIT_SJR13_IO;
		}
		return EXIT_SJR13_OK;
	}

	std::ofstream file(path.c_str(), std::ios::binary);
	if (!file) {
		std::cerr << "sjr13: could not open output file: " << path << "\n";
		return EXIT_SJR13_IO;
	}
	file.write(reinterpret_cast<const char *>(data),
	    static_cast<std::streamsize>(len));
	if (!file) {
		std::cerr << "sjr13: could not write output file: " << path << "\n";
		return EXIT_SJR13_IO;
	}
	return EXIT_SJR13_OK;
}

static int
write_output(const std::string& path, const std::string& data)
{
	return write_output(path, reinterpret_cast<const uint8_t *>(data.data()),
	    data.size());
}

static int
derive_key(const options& opt, uint8_t key[SJR13_KEY_LENGTH])
{
	std::string pass;

	if (opt.key_seen && opt.hex_key_seen) {
		std::cerr << "sjr13: --key and --hex-key cannot be used together\n";
		return EXIT_SJR13_USAGE;
	}
	if (!opt.key_seen && !opt.hex_key_seen) {
		std::cerr << "sjr13: missing key\n";
		return EXIT_SJR13_USAGE;
	}
	if (opt.hex_key_seen) {
		if (sjr13_key_from_hex(opt.hex_key.c_str(), key) != 0) {
			std::cerr << "sjr13: invalid hex key: expected 20 hex characters\n";
			return EXIT_SJR13_USAGE;
		}
		return EXIT_SJR13_OK;
	}

	pass = opt.key;
	if (sjr13_key_from_passphrase(pass.data(), pass.size(), key) != 0) {
		std::cerr << "sjr13: general failure\n";
		return EXIT_SJR13_GENERAL;
	}
	std::fill(pass.begin(), pass.end(), '\0');
	return EXIT_SJR13_OK;
}

int
cli_main(int argc, char **argv)
{
	options opt;
	std::vector<uint8_t> input, decoded;
	std::string encoded, err;
	uint8_t key[SJR13_KEY_LENGTH];
	int rc;

	rc = parse_args(argc, argv, opt);
	if (rc >= 0)
		return rc;
	if (opt.run_mode == MODE_NONE || opt.run_mode == MODE_INTERACTIVE)
		return ui_run();

	if (opt.run_mode == MODE_DECODE &&
	    (opt.armor_seen || opt.no_armor_seen)) {
		std::cerr << "sjr13: --armor is only meaningful when encoding\n";
		return EXIT_SJR13_USAGE;
	}
	if (opt.armor_seen && opt.no_armor_seen) {
		std::cerr << "sjr13: conflicting armor options\n";
		return EXIT_SJR13_USAGE;
	}

	rc = derive_key(opt, key);
	if (rc != EXIT_SJR13_OK) {
		util_memzero(key, sizeof(key));
		return rc;
	}
	rc = read_input(opt.input_file, input);
	if (rc != EXIT_SJR13_OK) {
		util_memzero(key, sizeof(key));
		return rc;
	}

	if (opt.run_mode == MODE_ENCODE) {
		if (transform_encode(key, sizeof(key), input.data(), input.size(),
		    opt.armor, encoded, err) != 0) {
			std::cerr << err << "\n";
			util_memzero(key, sizeof(key));
			return EXIT_SJR13_GENERAL;
		}
		rc = write_output(opt.output_file, encoded);
	} else {
		if (transform_decode(key, sizeof(key),
		    reinterpret_cast<const char *>(input.data()), input.size(),
		    decoded, err) != 0) {
			std::cerr << err << "\n";
			util_memzero(key, sizeof(key));
			return EXIT_SJR13_DECODE;
		}
		rc = write_output(opt.output_file, decoded.data(), decoded.size());
	}

	util_memzero(key, sizeof(key));
	return rc;
}

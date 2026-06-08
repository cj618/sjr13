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

#include "ui.h"

#include "key.h"
#include "transform.h"
#include "util.h"

#include <algorithm>
#include <cstdint>
#include <iostream>
#include <string>
#include <termios.h>
#include <unistd.h>
#include <vector>

static bool
read_secret(const char *prompt, std::string& out)
{
	struct termios oldt, newt;
	bool have_tty;

	std::cout << prompt;
	std::cout.flush();
	have_tty = isatty(STDIN_FILENO) &&
	    tcgetattr(STDIN_FILENO, &oldt) == 0;
	if (have_tty) {
		newt = oldt;
		newt.c_lflag &= (tcflag_t)~ECHO;
		(void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &newt);
	}
	if (!std::getline(std::cin, out)) {
		if (have_tty)
			(void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &oldt);
		std::cout << "\n";
		return false;
	}
	if (have_tty)
		(void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &oldt);
	std::cout << "\n";
	return true;
}

static bool
read_paste(std::string& out)
{
	std::string line;

	out.clear();
	while (true) {
		std::cout << "> ";
		std::cout.flush();
		if (!std::getline(std::cin, line))
			return false;
		if (line == ".")
			break;
		out += line;
		out += '\n';
	}
	return true;
}

static void
clear_string(std::string& s)
{
	std::fill(s.begin(), s.end(), '\0');
	s.clear();
}

static void
run_encode(void)
{
	std::string plain, pass, confirm, encoded, err;
	uint8_t key[SJR13_KEY_LENGTH];

	std::cout << "\nPaste plaintext below.\n";
	std::cout << "End input with a single line containing only a dot.\n\n";
	if (!read_paste(plain))
		return;

	if (!read_secret("\nPassphrase: ", pass))
		return;
	if (!read_secret("Confirm passphrase: ", confirm)) {
		clear_string(pass);
		return;
	}
	if (pass != confirm) {
		std::cout << "\npassphrases did not match\n";
		clear_string(pass);
		clear_string(confirm);
		return;
	}
	if (sjr13_key_from_passphrase(pass.data(), pass.size(), key) != 0) {
		std::cout << "\nsjr13: general failure\n";
		clear_string(pass);
		clear_string(confirm);
		return;
	}
	clear_string(pass);
	clear_string(confirm);

	if (transform_encode(key, sizeof(key),
	    reinterpret_cast<const uint8_t *>(plain.data()), plain.size(), true,
	    encoded, err) != 0) {
		std::cout << "\n" << err << "\n";
		util_memzero(key, sizeof(key));
		return;
	}

	std::cout << "\nEncoded message:\n\n";
	std::cout << encoded;
	std::cout << "\nCopy the block above into SMS, email, Signal, or another text channel.\n";
	util_memzero(key, sizeof(key));
}

static void
run_decode(void)
{
	std::string encoded, pass, err;
	std::vector<uint8_t> plain;
	uint8_t key[SJR13_KEY_LENGTH];

	std::cout << "\nPaste encoded message below.\n";
	std::cout << "End input with a single line containing only a dot.\n\n";
	if (!read_paste(encoded))
		return;

	if (!read_secret("\nPassphrase: ", pass))
		return;
	if (sjr13_key_from_passphrase(pass.data(), pass.size(), key) != 0) {
		std::cout << "\nsjr13: general failure\n";
		clear_string(pass);
		return;
	}
	clear_string(pass);

	if (transform_decode(key, sizeof(key), encoded.data(), encoded.size(),
	    plain, err) != 0) {
		std::cout << "\n" << err << "\n";
		util_memzero(key, sizeof(key));
		return;
	}

	std::cout << "\nDecoded message:\n\n";
	std::cout.write(reinterpret_cast<const char *>(plain.data()),
	    static_cast<std::streamsize>(plain.size()));
	if (plain.empty() || plain.back() != '\n')
		std::cout << "\n";
	util_memzero(key, sizeof(key));
}

int
ui_run(void)
{
	std::string choice;

	while (true) {
		std::cout <<
"\nsjr13 - message transformer\n"
"\n"
"  [e] encode a message\n"
"  [d] decode a message\n"
"  [q] quit\n"
"\n"
"choice: ";
		std::cout.flush();
		if (!std::getline(std::cin, choice))
			return 0;
		if (choice == "e" || choice == "encode")
			run_encode();
		else if (choice == "d" || choice == "decode")
			run_decode();
		else if (choice == "q" || choice == "quit")
			return 0;
		else
			std::cout << "please choose e, d, or q\n";
	}
}

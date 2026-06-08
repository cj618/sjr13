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

#include "key.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { \
	fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #x); \
	return 1; \
} } while (0)

int
main(void)
{
	uint8_t key[SJR13_KEY_LENGTH];
	const uint8_t want_pass[SJR13_KEY_LENGTH] = {
		0x9f, 0x86, 0xd0, 0x81, 0x88,
		0x4c, 0x7d, 0x65, 0x9a, 0x2f
	};
	const uint8_t want_hex[SJR13_KEY_LENGTH] = {
		0x00, 0x11, 0x22, 0x33, 0x44,
		0x55, 0x66, 0x77, 0x88, 0x99
	};

	CHECK(sjr13_key_from_passphrase("test", 4, key) == 0);
	CHECK(memcmp(key, want_pass, sizeof(key)) == 0);
	CHECK(sjr13_key_from_hex("00112233445566778899", key) == 0);
	CHECK(memcmp(key, want_hex, sizeof(key)) == 0);
	CHECK(sjr13_key_from_hex("0011223344556677889", key) != 0);
	CHECK(sjr13_key_from_hex("0011223344556677889x", key) != 0);
	CHECK(sjr13_key_from_hex("0011223344556677889900", key) != 0);
	return 0;
}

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
#include "sha256.h"
#include "util.h"

#include <string.h>

static int
hexval(unsigned char c)
{
	if (c >= '0' && c <= '9')
		return (int)(c - '0');
	if (c >= 'a' && c <= 'f')
		return (int)(c - 'a') + 10;
	if (c >= 'A' && c <= 'F')
		return (int)(c - 'A') + 10;
	return -1;
}

int
sjr13_key_from_passphrase(const char *passphrase, size_t len,
    uint8_t key[SJR13_KEY_LENGTH])
{
	uint8_t digest[SHA256_DIGEST_LENGTH];

	if (key == NULL || (passphrase == NULL && len != 0))
		return -1;
	sha256_digest((const uint8_t *)passphrase, len, digest);
	memcpy(key, digest, SJR13_KEY_LENGTH);
	util_memzero(digest, sizeof(digest));
	return 0;
}

int
sjr13_key_from_hex(const char *hex, uint8_t key[SJR13_KEY_LENGTH])
{
	size_t i;
	int hi, lo;

	if (hex == NULL || key == NULL)
		return -1;
	if (strlen(hex) != SJR13_KEY_LENGTH * 2)
		return -1;

	for (i = 0; i < SJR13_KEY_LENGTH; i++) {
		hi = hexval((unsigned char)hex[i * 2]);
		lo = hexval((unsigned char)hex[i * 2 + 1]);
		if (hi < 0 || lo < 0)
			return -1;
		key[i] = (uint8_t)((hi << 4) | lo);
	}
	return 0;
}

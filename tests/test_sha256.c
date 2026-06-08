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

#include "sha256.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { \
	fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #x); \
	return 1; \
} } while (0)

static int
from_hex(const char *hex, uint8_t *out, size_t outlen)
{
	size_t i;
	unsigned int v;

	for (i = 0; i < outlen; i++) {
		if (sscanf(hex + (i * 2), "%2x", &v) != 1)
			return -1;
		out[i] = (uint8_t)v;
	}
	return 0;
}

static int
check_digest(const char *msg, const char *hex)
{
	uint8_t got[SHA256_DIGEST_LENGTH], want[SHA256_DIGEST_LENGTH];

	CHECK(from_hex(hex, want, sizeof(want)) == 0);
	sha256_digest((const uint8_t *)msg, strlen(msg), got);
	CHECK(memcmp(got, want, sizeof(got)) == 0);
	return 0;
}

int
main(void)
{
	CHECK(check_digest("",
	    "e3b0c44298fc1c149afbf4c8996fb924"
	    "27ae41e4649b934ca495991b7852b855") == 0);
	CHECK(check_digest("abc",
	    "ba7816bf8f01cfea414140de5dae2223"
	    "b00361a396177a9cb410ff61f20015ad") == 0);
	return 0;
}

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

#include "base64.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { \
	fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #x); \
	return 1; \
} } while (0)

static int
check_encode(const char *plain, const char *want)
{
	char *out;
	size_t outlen;

	out = NULL;
	CHECK(base64_encode((const uint8_t *)plain, strlen(plain), &out,
	    &outlen) == 0);
	CHECK(outlen == strlen(want));
	CHECK(strcmp(out, want) == 0);
	free(out);
	return 0;
}

static int
check_decode(const char *enc, const char *want)
{
	uint8_t *out;
	size_t outlen;

	out = NULL;
	CHECK(base64_decode(enc, strlen(enc), &out, &outlen) == 0);
	CHECK(outlen == strlen(want));
	CHECK(memcmp(out, want, outlen) == 0);
	free(out);
	return 0;
}

static int
check_bad(const char *enc)
{
	uint8_t *out;
	size_t outlen;

	out = NULL;
	outlen = 0;
	CHECK(base64_decode(enc, strlen(enc), &out, &outlen) != 0);
	free(out);
	return 0;
}

int
main(void)
{
	CHECK(check_encode("", "") == 0);
	CHECK(check_encode("f", "Zg==") == 0);
	CHECK(check_encode("fo", "Zm8=") == 0);
	CHECK(check_encode("foo", "Zm9v") == 0);
	CHECK(check_encode("hello world", "aGVsbG8gd29ybGQ=") == 0);
	CHECK(check_decode(" Z m 9 v \n", "foo") == 0);
	CHECK(check_decode("aGVsbG8gd29ybGQ=", "hello world") == 0);
	CHECK(check_bad("abc") == 0);
	CHECK(check_bad("ab=c") == 0);
	CHECK(check_bad("A===") == 0);
	CHECK(check_bad("Zm=9") == 0);
	CHECK(check_bad("Zm9v=") == 0);
	CHECK(check_bad("Zg=A") == 0);
	return 0;
}

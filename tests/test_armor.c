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

#include "armor.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { \
	fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #x); \
	return 1; \
} } while (0)

int
main(void)
{
	char input[71];
	char *wrapped, *unwrapped;
	size_t wrapped_len, unwrapped_len;
	int armored;

	memset(input, 'A', 70);
	input[70] = '\0';
	wrapped = NULL;
	unwrapped = NULL;
	CHECK(armor_wrap(input, 70, &wrapped, &wrapped_len) == 0);
	CHECK(strstr(wrapped, SJR13_ARMOR_BEGIN) == wrapped);
	CHECK(strstr(wrapped, SJR13_ARMOR_END) != NULL);
	CHECK(armor_unwrap(wrapped, wrapped_len, &unwrapped, &unwrapped_len,
	    &armored) == 0);
	CHECK(armored == 1);
	CHECK(unwrapped_len == 72);
	CHECK(armor_unwrap("  abc\n", 6, &unwrapped, &unwrapped_len,
	    &armored) == 0);
	CHECK(armored == 0);
	CHECK(unwrapped_len == 3);
	CHECK(memcmp(unwrapped, "abc", 3) == 0);
	free(unwrapped);
	unwrapped = NULL;
	CHECK(armor_unwrap(SJR13_ARMOR_BEGIN "\n" SJR13_ARMOR_END "\n",
	    strlen(SJR13_ARMOR_BEGIN "\n" SJR13_ARMOR_END "\n"), &unwrapped,
	    &unwrapped_len, &armored) != 0);
	CHECK(armor_unwrap(SJR13_ARMOR_BEGIN "\nabc\n",
	    strlen(SJR13_ARMOR_BEGIN "\nabc\n"), &unwrapped, &unwrapped_len,
	    &armored) != 0);
	free(wrapped);
	return 0;
}

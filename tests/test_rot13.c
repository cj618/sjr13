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

#include "rot13.h"

#include <stdio.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { \
	fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #x); \
	return 1; \
} } while (0)

int
main(void)
{
	char s[] = "Hello+World/Zz=Aa09";
	char t[] = "uryyb jbeyq";

	rot13_buf(s, strlen(s));
	CHECK(strcmp(s, "Uryyb+Jbeyq/Mm=Nn09") == 0);
	rot13_buf(s, strlen(s));
	CHECK(strcmp(s, "Hello+World/Zz=Aa09") == 0);
	rot13_buf(t, strlen(t));
	CHECK(strcmp(t, "hello world") == 0);
	return 0;
}

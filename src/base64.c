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

#include <ctype.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static const char b64_alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static int
b64_value(unsigned char c)
{
	if (c >= 'A' && c <= 'Z')
		return (int)(c - 'A');
	if (c >= 'a' && c <= 'z')
		return (int)(c - 'a') + 26;
	if (c >= '0' && c <= '9')
		return (int)(c - '0') + 52;
	if (c == '+')
		return 62;
	if (c == '/')
		return 63;
	return -1;
}

int
base64_encode(const uint8_t *in, size_t inlen, char **out, size_t *outlen)
{
	char *buf;
	size_t olen, i, j;
	uint32_t v;

	if (out == NULL || outlen == NULL)
		return -1;
	*out = NULL;
	*outlen = 0;
	if (in == NULL && inlen != 0)
		return -1;
	if (inlen > (SIZE_MAX - 2) / 4 * 3)
		return -1;

	olen = ((inlen + 2) / 3) * 4;
	buf = (char *)malloc(olen + 1);
	if (buf == NULL)
		return -1;

	for (i = 0, j = 0; i < inlen;) {
		v = (uint32_t)in[i++] << 16;
		if (i < inlen)
			v |= (uint32_t)in[i++] << 8;
		if (i < inlen)
			v |= (uint32_t)in[i++];

		buf[j++] = b64_alphabet[(v >> 18) & 0x3fU];
		buf[j++] = b64_alphabet[(v >> 12) & 0x3fU];
		buf[j++] = b64_alphabet[(v >> 6) & 0x3fU];
		buf[j++] = b64_alphabet[v & 0x3fU];
	}

	if (inlen % 3 == 1) {
		buf[olen - 2] = '=';
		buf[olen - 1] = '=';
	} else if (inlen % 3 == 2) {
		buf[olen - 1] = '=';
	}
	buf[olen] = '\0';

	*out = buf;
	*outlen = olen;
	return 0;
}

int
base64_decode(const char *in, size_t inlen, uint8_t **out, size_t *outlen)
{
	char *clean;
	uint8_t *buf;
	size_t clen, olen, i, j, pad;
	int v0, v1, v2, v3;
	uint32_t v;

	if (out == NULL || outlen == NULL)
		return -1;
	*out = NULL;
	*outlen = 0;
	if (in == NULL && inlen != 0)
		return -1;

	clean = (char *)malloc(inlen + 1);
	if (clean == NULL)
		return -1;

	clen = 0;
	for (i = 0; i < inlen; i++) {
		if (isspace((unsigned char)in[i]))
			continue;
		clean[clen++] = in[i];
	}
	clean[clen] = '\0';

	if (clen == 0) {
		buf = (uint8_t *)malloc(1);
		if (buf == NULL) {
			free(clean);
			return -1;
		}
		*out = buf;
		*outlen = 0;
		free(clean);
		return 0;
	}

	if (clen % 4 != 0 || clen > (SIZE_MAX / 3) * 4) {
		free(clean);
		return -1;
	}

	pad = 0;
	if (clean[clen - 1] == '=')
		pad++;
	if (clean[clen - 2] == '=')
		pad++;
	for (i = 0; i < clen - pad; i++) {
		if (clean[i] == '=' || b64_value((unsigned char)clean[i]) < 0) {
			free(clean);
			return -1;
		}
	}
	for (; i < clen; i++) {
		if (clean[i] != '=') {
			free(clean);
			return -1;
		}
	}

	olen = (clen / 4) * 3 - pad;
	buf = (uint8_t *)malloc(olen == 0 ? 1 : olen);
	if (buf == NULL) {
		free(clean);
		return -1;
	}

	for (i = 0, j = 0; i < clen; i += 4) {
		v0 = b64_value((unsigned char)clean[i]);
		v1 = b64_value((unsigned char)clean[i + 1]);
		v2 = clean[i + 2] == '=' ? 0 :
		    b64_value((unsigned char)clean[i + 2]);
		v3 = clean[i + 3] == '=' ? 0 :
		    b64_value((unsigned char)clean[i + 3]);
		if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) {
			free(buf);
			free(clean);
			return -1;
		}
		if (i + 4 != clen && (clean[i + 2] == '=' ||
		    clean[i + 3] == '=')) {
			free(buf);
			free(clean);
			return -1;
		}
		if (i + 4 == clen) {
			if (pad == 1 && ((unsigned int)v2 & 0x03U) != 0) {
				free(buf);
				free(clean);
				return -1;
			}
			if (pad == 2 && ((unsigned int)v1 & 0x0fU) != 0) {
				free(buf);
				free(clean);
				return -1;
			}
		}

		v = ((uint32_t)v0 << 18) | ((uint32_t)v1 << 12) |
		    ((uint32_t)v2 << 6) | (uint32_t)v3;
		if (j < olen)
			buf[j++] = (uint8_t)(v >> 16);
		if (j < olen)
			buf[j++] = (uint8_t)(v >> 8);
		if (j < olen)
			buf[j++] = (uint8_t)v;
	}

	*out = buf;
	*outlen = olen;
	free(clean);
	return 0;
}

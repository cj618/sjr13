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

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

static const char begin_line[] = SJR13_ARMOR_BEGIN;
static const char end_line[] = SJR13_ARMOR_END;

static int
all_space(const char *p, size_t len)
{
	size_t i;

	for (i = 0; i < len; i++) {
		if (!isspace((unsigned char)p[i]))
			return 0;
	}
	return 1;
}

static const char *
skip_eol(const char *p, const char *end)
{
	if (p < end && *p == '\r')
		p++;
	if (p < end && *p == '\n')
		p++;
	return p;
}

int
armor_wrap(const char *in, size_t inlen, char **out, size_t *outlen)
{
	char *buf;
	size_t lines, olen, i, j, n;

	if (out == NULL || outlen == NULL)
		return -1;
	*out = NULL;
	*outlen = 0;
	if (in == NULL && inlen != 0)
		return -1;

	lines = (inlen + SJR13_ARMOR_WIDTH - 1) / SJR13_ARMOR_WIDTH;
	if (lines == 0)
		lines = 1;
	if (inlen > SIZE_MAX - sizeof(begin_line) - sizeof(end_line) -
	    lines - 4)
		return -1;

	olen = strlen(begin_line) + 1 + inlen + lines + strlen(end_line) + 1;
	buf = (char *)malloc(olen + 1);
	if (buf == NULL)
		return -1;

	j = 0;
	memcpy(buf + j, begin_line, strlen(begin_line));
	j += strlen(begin_line);
	buf[j++] = '\n';

	for (i = 0; i < inlen; i += SJR13_ARMOR_WIDTH) {
		n = inlen - i;
		if (n > SJR13_ARMOR_WIDTH)
			n = SJR13_ARMOR_WIDTH;
		memcpy(buf + j, in + i, n);
		j += n;
		buf[j++] = '\n';
	}
	if (inlen == 0)
		buf[j++] = '\n';

	memcpy(buf + j, end_line, strlen(end_line));
	j += strlen(end_line);
	buf[j++] = '\n';
	buf[j] = '\0';

	*out = buf;
	*outlen = j;
	return 0;
}

int
armor_unwrap(const char *in, size_t inlen, char **out, size_t *outlen,
    int *armored)
{
	const char *start, *end, *line_end, *payload_start;
	const char *payload_end, *scan, *after_end;
	char *buf;
	size_t begin_len, end_len, len, payload_len;

	if (out == NULL || outlen == NULL)
		return -1;
	*out = NULL;
	*outlen = 0;
	if (armored != NULL)
		*armored = 0;
	if (in == NULL && inlen != 0)
		return -1;

	start = in;
	end = in + inlen;
	while (start < end && isspace((unsigned char)*start))
		start++;
	while (end > start && isspace((unsigned char)*(end - 1)))
		end--;

	begin_len = strlen(begin_line);
	end_len = strlen(end_line);
	if ((size_t)(end - start) < begin_len ||
	    memcmp(start, begin_line, begin_len) != 0) {
		len = (size_t)(end - start);
		buf = (char *)malloc(len + 1);
		if (buf == NULL)
			return -1;
		memcpy(buf, start, len);
		buf[len] = '\0';
		*out = buf;
		*outlen = len;
		return 0;
	}

	if (armored != NULL)
		*armored = 1;
	line_end = start + begin_len;
	if (line_end < end && *line_end != '\n' && *line_end != '\r')
		return -1;
	payload_start = skip_eol(line_end, end);

	scan = payload_start;
	payload_end = NULL;
	while (scan < end) {
		line_end = scan;
		while (line_end < end && *line_end != '\n' && *line_end != '\r')
			line_end++;
		if ((size_t)(line_end - scan) == end_len &&
		    memcmp(scan, end_line, end_len) == 0) {
			payload_end = scan;
			after_end = skip_eol(line_end, end);
			if (!all_space(after_end, (size_t)(end - after_end)))
				return -1;
			break;
		}
		scan = skip_eol(line_end, end);
		if (scan == line_end)
			break;
	}
	if (payload_end == NULL)
		return -1;

	payload_len = (size_t)(payload_end - payload_start);
	if (all_space(payload_start, payload_len))
		return -1;

	buf = (char *)malloc(payload_len + 1);
	if (buf == NULL)
		return -1;
	memcpy(buf, payload_start, payload_len);
	buf[payload_len] = '\0';
	*out = buf;
	*outlen = payload_len;
	return 0;
}

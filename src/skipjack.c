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
 *
 * This file uses the Skipjack block cipher, which was designed by the
 * National Security Agency and declassified by the United States Government
 * in 1998. The algorithm specification is a United States Government work
 * This file contains an independent implementation.
 */

#include "skipjack.h"
#include "sha256.h"
#include "util.h"

#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define SJR13_MAGIC "SJR13"
#define SJR13_MAGIC_LEN 5
#define SJR13_VERSION 0x01
#define SJR13_ENVELOPE_LEN 42

static const uint8_t ftable[256] = {
	0xa3, 0xd7, 0x09, 0x83, 0xf8, 0x48, 0xf6, 0xf4,
	0xb3, 0x21, 0x15, 0x78, 0x99, 0xb1, 0xaf, 0xf9,
	0xe7, 0x2d, 0x4d, 0x8a, 0xce, 0x4c, 0xca, 0x2e,
	0x52, 0x95, 0xd9, 0x1e, 0x4e, 0x38, 0x44, 0x28,
	0x0a, 0xdf, 0x02, 0xa0, 0x17, 0xf1, 0x60, 0x68,
	0x12, 0xb7, 0x7a, 0xc3, 0xe9, 0xfa, 0x3d, 0x53,
	0x96, 0x84, 0x6b, 0xba, 0xf2, 0x63, 0x9a, 0x19,
	0x7c, 0xae, 0xe5, 0xf5, 0xf7, 0x16, 0x6a, 0xa2,
	0x39, 0xb6, 0x7b, 0x0f, 0xc1, 0x93, 0x81, 0x1b,
	0xee, 0xb4, 0x1a, 0xea, 0xd0, 0x91, 0x2f, 0xb8,
	0x55, 0xb9, 0xda, 0x85, 0x3f, 0x41, 0xbf, 0xe0,
	0x5a, 0x58, 0x80, 0x5f, 0x66, 0x0b, 0xd8, 0x90,
	0x35, 0xd5, 0xc0, 0xa7, 0x33, 0x06, 0x65, 0x69,
	0x45, 0x00, 0x94, 0x56, 0x6d, 0x98, 0x9b, 0x76,
	0x97, 0xfc, 0xb2, 0xc2, 0xb0, 0xfe, 0xdb, 0x20,
	0xe1, 0xeb, 0xd6, 0xe4, 0xdd, 0x47, 0x4a, 0x1d,
	0x42, 0xed, 0x9e, 0x6e, 0x49, 0x3c, 0xcd, 0x43,
	0x27, 0xd2, 0x07, 0xd4, 0xde, 0xc7, 0x67, 0x18,
	0x89, 0xcb, 0x30, 0x1f, 0x8d, 0xc6, 0x8f, 0xaa,
	0xc8, 0x74, 0xdc, 0xc9, 0x5d, 0x5c, 0x31, 0xa4,
	0x70, 0x88, 0x61, 0x2c, 0x9f, 0x0d, 0x2b, 0x87,
	0x50, 0x82, 0x54, 0x64, 0x26, 0x7d, 0x03, 0x40,
	0x34, 0x4b, 0x1c, 0x73, 0xd1, 0xc4, 0xfd, 0x3b,
	0xcc, 0xfb, 0x7f, 0xab, 0xe6, 0x3e, 0x5b, 0xa5,
	0xad, 0x04, 0x23, 0x9c, 0x14, 0x51, 0x22, 0xf0,
	0x29, 0x79, 0x71, 0x7e, 0xff, 0x8c, 0x0e, 0xe2,
	0x0c, 0xef, 0xbc, 0x72, 0x75, 0x6f, 0x37, 0xa1,
	0xec, 0xd3, 0x8e, 0x62, 0x8b, 0x86, 0x10, 0xe8,
	0x08, 0x77, 0x11, 0xbe, 0x92, 0x4f, 0x24, 0xc5,
	0x32, 0x36, 0x9d, 0xcf, 0xf3, 0xa6, 0xbb, 0xac,
	0x5e, 0x6c, 0xa9, 0x13, 0x57, 0x25, 0xb5, 0xe3,
	0xbd, 0xa8, 0x3a, 0x01, 0x05, 0x59, 0x2a, 0x46
};

static uint16_t
load_be16(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static void
store_be16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)v;
}

static uint32_t
load_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	    ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void
store_be32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)v;
}

static uint16_t
g_perm(const uint8_t key[SKIPJACK_KEY_LENGTH], uint16_t w, unsigned int step)
{
	uint8_t g1, g2, g3, g4, g5, g6;
	size_t base;

	base = (4U * step) % SKIPJACK_KEY_LENGTH;
	g1 = (uint8_t)(w >> 8);
	g2 = (uint8_t)w;
	g3 = (uint8_t)(ftable[g2 ^ key[base]] ^ g1);
	g4 = (uint8_t)(ftable[g3 ^ key[(base + 1) % SKIPJACK_KEY_LENGTH]] ^ g2);
	g5 = (uint8_t)(ftable[g4 ^ key[(base + 2) % SKIPJACK_KEY_LENGTH]] ^ g3);
	g6 = (uint8_t)(ftable[g5 ^ key[(base + 3) % SKIPJACK_KEY_LENGTH]] ^ g4);

	return (uint16_t)(((uint16_t)g5 << 8) | (uint16_t)g6);
}

static uint16_t
g_inv_perm(const uint8_t key[SKIPJACK_KEY_LENGTH], uint16_t w,
    unsigned int step)
{
	uint8_t g1, g2, g3, g4, g5, g6;
	size_t base;

	base = (4U * step) % SKIPJACK_KEY_LENGTH;
	g5 = (uint8_t)(w >> 8);
	g6 = (uint8_t)w;
	g4 = (uint8_t)(ftable[g5 ^ key[(base + 3) % SKIPJACK_KEY_LENGTH]] ^ g6);
	g3 = (uint8_t)(ftable[g4 ^ key[(base + 2) % SKIPJACK_KEY_LENGTH]] ^ g5);
	g2 = (uint8_t)(ftable[g3 ^ key[(base + 1) % SKIPJACK_KEY_LENGTH]] ^ g4);
	g1 = (uint8_t)(ftable[g2 ^ key[base]] ^ g3);

	return (uint16_t)(((uint16_t)g1 << 8) | (uint16_t)g2);
}

static int
is_rule_a(unsigned int step)
{
	return step < 8U || (step >= 16U && step < 24U);
}

static void
rule_a(uint16_t *w1, uint16_t *w2, uint16_t *w3, uint16_t *w4,
    const uint8_t key[SKIPJACK_KEY_LENGTH], unsigned int step)
{
	uint16_t g, nw1, nw2, nw3, nw4;

	g = g_perm(key, *w1, step);
	nw1 = (uint16_t)(g ^ *w4 ^ (uint16_t)(step + 1U));
	nw2 = g;
	nw3 = *w2;
	nw4 = *w3;
	*w1 = nw1;
	*w2 = nw2;
	*w3 = nw3;
	*w4 = nw4;
}

static void
rule_b(uint16_t *w1, uint16_t *w2, uint16_t *w3, uint16_t *w4,
    const uint8_t key[SKIPJACK_KEY_LENGTH], unsigned int step)
{
	uint16_t g, nw1, nw2, nw3, nw4;

	g = g_perm(key, *w1, step);
	nw1 = *w4;
	nw2 = g;
	nw3 = (uint16_t)(*w1 ^ *w2 ^ (uint16_t)(step + 1U));
	nw4 = *w3;
	*w1 = nw1;
	*w2 = nw2;
	*w3 = nw3;
	*w4 = nw4;
}

static void
rule_a_inv(uint16_t *w1, uint16_t *w2, uint16_t *w3, uint16_t *w4,
    const uint8_t key[SKIPJACK_KEY_LENGTH], unsigned int step)
{
	uint16_t pw1, pw2, pw3, pw4;

	pw1 = g_inv_perm(key, *w2, step);
	pw2 = *w3;
	pw3 = *w4;
	pw4 = (uint16_t)(*w1 ^ *w2 ^ (uint16_t)(step + 1U));
	*w1 = pw1;
	*w2 = pw2;
	*w3 = pw3;
	*w4 = pw4;
}

static void
rule_b_inv(uint16_t *w1, uint16_t *w2, uint16_t *w3, uint16_t *w4,
    const uint8_t key[SKIPJACK_KEY_LENGTH], unsigned int step)
{
	uint16_t pw1, pw2, pw3, pw4;

	pw1 = g_inv_perm(key, *w2, step);
	pw2 = (uint16_t)(pw1 ^ *w3 ^ (uint16_t)(step + 1U));
	pw3 = *w4;
	pw4 = *w1;
	*w1 = pw1;
	*w2 = pw2;
	*w3 = pw3;
	*w4 = pw4;
}

int
skipjack_encrypt_block(const uint8_t key[SKIPJACK_KEY_LENGTH],
    const uint8_t in[SKIPJACK_BLOCK_LENGTH],
    uint8_t out[SKIPJACK_BLOCK_LENGTH])
{
	uint16_t w1, w2, w3, w4;
	unsigned int step;

	if (key == NULL || in == NULL || out == NULL)
		return -1;
	w1 = load_be16(in);
	w2 = load_be16(in + 2);
	w3 = load_be16(in + 4);
	w4 = load_be16(in + 6);

	for (step = 0; step < 32; step++) {
		if (is_rule_a(step))
			rule_a(&w1, &w2, &w3, &w4, key, step);
		else
			rule_b(&w1, &w2, &w3, &w4, key, step);
	}

	store_be16(out, w1);
	store_be16(out + 2, w2);
	store_be16(out + 4, w3);
	store_be16(out + 6, w4);
	return 0;
}

int
skipjack_decrypt_block(const uint8_t key[SKIPJACK_KEY_LENGTH],
    const uint8_t in[SKIPJACK_BLOCK_LENGTH],
    uint8_t out[SKIPJACK_BLOCK_LENGTH])
{
	uint16_t w1, w2, w3, w4;
	int step;

	if (key == NULL || in == NULL || out == NULL)
		return -1;
	w1 = load_be16(in);
	w2 = load_be16(in + 2);
	w3 = load_be16(in + 4);
	w4 = load_be16(in + 6);

	for (step = 31; step >= 0; step--) {
		if (is_rule_a((unsigned int)step))
			rule_a_inv(&w1, &w2, &w3, &w4, key,
			    (unsigned int)step);
		else
			rule_b_inv(&w1, &w2, &w3, &w4, key,
			    (unsigned int)step);
	}

	store_be16(out, w1);
	store_be16(out + 2, w2);
	store_be16(out + 4, w3);
	store_be16(out + 6, w4);
	return 0;
}

static int
build_envelope(const uint8_t *in, size_t inlen, uint8_t **out, size_t *outlen)
{
	uint8_t *env;

	if (inlen > UINT32_MAX || inlen > SIZE_MAX - SJR13_ENVELOPE_LEN)
		return -1;
	env = (uint8_t *)malloc(SJR13_ENVELOPE_LEN + inlen);
	if (env == NULL)
		return -1;

	memcpy(env, SJR13_MAGIC, SJR13_MAGIC_LEN);
	env[5] = SJR13_VERSION;
	store_be32(env + 6, (uint32_t)inlen);
	sha256_digest(in, inlen, env + 10);
	if (inlen != 0)
		memcpy(env + SJR13_ENVELOPE_LEN, in, inlen);

	*out = env;
	*outlen = SJR13_ENVELOPE_LEN + inlen;
	return 0;
}

int
skipjack_encrypt(const uint8_t *key, size_t keylen, const uint8_t *in,
    size_t inlen, uint8_t **out, size_t *outlen)
{
	uint8_t *env, *padded, *cipher;
	size_t envlen, pad, paddedlen, i;

	if (out == NULL || outlen == NULL)
		return -1;
	*out = NULL;
	*outlen = 0;
	if (key == NULL || keylen != SKIPJACK_KEY_LENGTH ||
	    (in == NULL && inlen != 0))
		return -1;
	if (build_envelope(in, inlen, &env, &envlen) != 0)
		return -1;

	pad = SKIPJACK_BLOCK_LENGTH - (envlen % SKIPJACK_BLOCK_LENGTH);
	if (pad == 0)
		pad = SKIPJACK_BLOCK_LENGTH;
	if (envlen > SIZE_MAX - pad) {
		util_memzero(env, envlen);
		free(env);
		return -1;
	}
	paddedlen = envlen + pad;
	padded = (uint8_t *)malloc(paddedlen);
	if (padded == NULL) {
		util_memzero(env, envlen);
		free(env);
		return -1;
	}
	memcpy(padded, env, envlen);
	memset(padded + envlen, (int)pad, pad);
	util_memzero(env, envlen);
	free(env);

	cipher = (uint8_t *)malloc(paddedlen);
	if (cipher == NULL) {
		util_memzero(padded, paddedlen);
		free(padded);
		return -1;
	}
	for (i = 0; i < paddedlen; i += SKIPJACK_BLOCK_LENGTH) {
		if (skipjack_encrypt_block(key, padded + i, cipher + i) != 0) {
			util_memzero(padded, paddedlen);
			util_memzero(cipher, paddedlen);
			free(padded);
			free(cipher);
			return -1;
		}
	}

	util_memzero(padded, paddedlen);
	free(padded);
	*out = cipher;
	*outlen = paddedlen;
	return 0;
}

static int
valid_padding(uint8_t *plain, size_t len, size_t *unpadded_len)
{
	size_t pad, i;

	if (len == 0)
		return -1;
	pad = plain[len - 1];
	if (pad == 0 || pad > SKIPJACK_BLOCK_LENGTH || pad > len)
		return -1;
	for (i = 0; i < pad; i++) {
		if (plain[len - 1 - i] != pad)
			return -1;
	}
	*unpadded_len = len - pad;
	return 0;
}

static int
validate_envelope(uint8_t *plain, size_t len, uint8_t **out, size_t *outlen)
{
	uint8_t digest[SHA256_DIGEST_LENGTH];
	uint8_t *buf;
	uint32_t declared_len;
	size_t body_len;
	int ok;

	if (len < SJR13_ENVELOPE_LEN)
		return -1;
	if (memcmp(plain, SJR13_MAGIC, SJR13_MAGIC_LEN) != 0)
		return -1;
	if (plain[5] != SJR13_VERSION)
		return -1;

	declared_len = load_be32(plain + 6);
	body_len = len - SJR13_ENVELOPE_LEN;
	if (body_len > UINT32_MAX || (uint32_t)body_len != declared_len)
		return -1;

	sha256_digest(plain + SJR13_ENVELOPE_LEN, body_len, digest);
	ok = memcmp(digest, plain + 10, SHA256_DIGEST_LENGTH) == 0;
	util_memzero(digest, sizeof(digest));
	if (!ok)
		return -1;

	buf = (uint8_t *)malloc(body_len == 0 ? 1 : body_len);
	if (buf == NULL)
		return -1;
	if (body_len != 0)
		memcpy(buf, plain + SJR13_ENVELOPE_LEN, body_len);
	*out = buf;
	*outlen = body_len;
	return 0;
}

int
skipjack_decrypt(const uint8_t *key, size_t keylen, const uint8_t *in,
    size_t inlen, uint8_t **out, size_t *outlen)
{
	uint8_t *plain;
	size_t i, unpadded_len;

	if (out == NULL || outlen == NULL)
		return -1;
	*out = NULL;
	*outlen = 0;
	if (key == NULL || keylen != SKIPJACK_KEY_LENGTH ||
	    (in == NULL && inlen != 0) || inlen == 0 ||
	    inlen % SKIPJACK_BLOCK_LENGTH != 0)
		return -1;

	plain = (uint8_t *)malloc(inlen);
	if (plain == NULL)
		return -1;
	for (i = 0; i < inlen; i += SKIPJACK_BLOCK_LENGTH) {
		if (skipjack_decrypt_block(key, in + i, plain + i) != 0) {
			util_memzero(plain, inlen);
			free(plain);
			return -1;
		}
	}

	if (valid_padding(plain, inlen, &unpadded_len) != 0 ||
	    validate_envelope(plain, unpadded_len, out, outlen) != 0) {
		util_memzero(plain, inlen);
		free(plain);
		return -1;
	}

	util_memzero(plain, inlen);
	free(plain);
	return 0;
}

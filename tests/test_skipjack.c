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

#include "skipjack.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { \
	fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #x); \
	return 1; \
} } while (0)

static int
round_trip(const uint8_t *plain, size_t plain_len)
{
	const uint8_t key[SKIPJACK_KEY_LENGTH] = {
		0, 1, 2, 3, 4, 5, 6, 7, 8, 9
	};
	uint8_t *cipher, *decoded;
	size_t cipher_len, decoded_len;

	cipher = NULL;
	decoded = NULL;
	CHECK(skipjack_encrypt(key, sizeof(key), plain, plain_len, &cipher,
	    &cipher_len) == 0);
	CHECK(cipher_len % SKIPJACK_BLOCK_LENGTH == 0);
	CHECK(skipjack_decrypt(key, sizeof(key), cipher, cipher_len, &decoded,
	    &decoded_len) == 0);
	CHECK(decoded_len == plain_len);
	CHECK(memcmp(decoded, plain, plain_len) == 0);
	free(cipher);
	free(decoded);
	return 0;
}

int
main(void)
{
	const uint8_t key[SKIPJACK_KEY_LENGTH] = {
		0x00, 0x99, 0x88, 0x77, 0x66,
		0x55, 0x44, 0x33, 0x22, 0x11
	};
	const uint8_t plain[SKIPJACK_BLOCK_LENGTH] = {
		0x33, 0x22, 0x11, 0x00, 0xdd, 0xcc, 0xbb, 0xaa
	};
	const uint8_t want[SKIPJACK_BLOCK_LENGTH] = {
		0x25, 0x87, 0xca, 0xe2, 0x7a, 0x12, 0xd3, 0x00
	};
	uint8_t got[SKIPJACK_BLOCK_LENGTH], back[SKIPJACK_BLOCK_LENGTH];
	uint8_t *cipher, *decoded;
	size_t cipher_len, decoded_len;
	const char msg[] = "hello world\n";

	CHECK(skipjack_encrypt_block(key, plain, got) == 0);
	CHECK(memcmp(got, want, sizeof(want)) == 0);
	CHECK(skipjack_decrypt_block(key, want, back) == 0);
	CHECK(memcmp(back, plain, sizeof(plain)) == 0);

	CHECK(round_trip((const uint8_t *)"", 0) == 0);
	CHECK(round_trip((const uint8_t *)msg, strlen(msg)) == 0);
	CHECK(round_trip((const uint8_t *)"leading  and trailing  ",
	    strlen("leading  and trailing  ")) == 0);

	cipher = NULL;
	decoded = NULL;
	CHECK(skipjack_encrypt(key, sizeof(key), (const uint8_t *)msg,
	    strlen(msg), &cipher, &cipher_len) == 0);
	cipher[cipher_len - 1] ^= 0x01;
	CHECK(skipjack_decrypt(key, sizeof(key), cipher, cipher_len, &decoded,
	    &decoded_len) != 0);
	free(cipher);
	free(decoded);
	return 0;
}

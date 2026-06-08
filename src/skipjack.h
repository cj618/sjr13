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

#ifndef SJR13_SKIPJACK_H
#define SJR13_SKIPJACK_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SKIPJACK_KEY_LENGTH 10
#define SKIPJACK_BLOCK_LENGTH 8

int skipjack_encrypt(const uint8_t *key, size_t keylen,
    const uint8_t *in, size_t inlen, uint8_t **out, size_t *outlen);
int skipjack_decrypt(const uint8_t *key, size_t keylen,
    const uint8_t *in, size_t inlen, uint8_t **out, size_t *outlen);

int skipjack_encrypt_block(const uint8_t key[SKIPJACK_KEY_LENGTH],
    const uint8_t in[SKIPJACK_BLOCK_LENGTH],
    uint8_t out[SKIPJACK_BLOCK_LENGTH]);
int skipjack_decrypt_block(const uint8_t key[SKIPJACK_KEY_LENGTH],
    const uint8_t in[SKIPJACK_BLOCK_LENGTH],
    uint8_t out[SKIPJACK_BLOCK_LENGTH]);

#ifdef __cplusplus
}
#endif

#endif

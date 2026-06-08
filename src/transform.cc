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

#include "transform.h"

#include "armor.h"
#include "base64.h"
#include "rot13.h"
#include "skipjack.h"
#include "util.h"

#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

int
transform_encode(const uint8_t *key, size_t keylen, const uint8_t *in,
    size_t inlen, bool armor, std::string& out, std::string& err)
{
	uint8_t *cipher;
	char *b64, *armored;
	size_t cipher_len, b64_len, armored_len;

	out.clear();
	err.clear();
	cipher = NULL;
	b64 = NULL;
	armored = NULL;

	if (skipjack_encrypt(key, keylen, in, inlen, &cipher, &cipher_len) != 0) {
		err = "sjr13: transformation failed";
		return -1;
	}
	if (base64_encode(cipher, cipher_len, &b64, &b64_len) != 0) {
		util_memzero(cipher, cipher_len);
		free(cipher);
		err = "sjr13: transformation failed";
		return -1;
	}
	util_memzero(cipher, cipher_len);
	free(cipher);

	rot13_buf(b64, b64_len);
	if (armor) {
		if (armor_wrap(b64, b64_len, &armored, &armored_len) != 0) {
			free(b64);
			err = "sjr13: transformation failed";
			return -1;
		}
		out.assign(armored, armored_len);
		free(armored);
	} else {
		out.assign(b64, b64_len);
		out.push_back('\n');
	}
	free(b64);
	return 0;
}

int
transform_decode(const uint8_t *key, size_t keylen, const char *in,
    size_t inlen, std::vector<uint8_t>& out, std::string& err)
{
	char *payload;
	uint8_t *cipher, *plain;
	size_t payload_len, cipher_len, plain_len;
	std::string rot;

	out.clear();
	err.clear();
	payload = NULL;
	cipher = NULL;
	plain = NULL;

	if (armor_unwrap(in, inlen, &payload, &payload_len, NULL) != 0 ||
	    payload_len == 0) {
		free(payload);
		err = "sjr13: malformed encoded message";
		return -1;
	}

	rot.assign(payload, payload_len);
	free(payload);
	rot13_buf(&rot[0], rot.size());

	if (base64_decode(rot.data(), rot.size(), &cipher, &cipher_len) != 0) {
		err = "sjr13: malformed encoded message";
		return -1;
	}
	if (skipjack_decrypt(key, keylen, cipher, cipher_len, &plain,
	    &plain_len) != 0) {
		util_memzero(cipher, cipher_len);
		free(cipher);
		err = "sjr13: decryption failed: wrong key or corrupted input";
		return -1;
	}

	util_memzero(cipher, cipher_len);
	free(cipher);
	out.assign(plain, plain + plain_len);
	util_memzero(plain, plain_len);
	free(plain);
	return 0;
}

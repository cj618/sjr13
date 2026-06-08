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

#include "key.h"
#include "transform.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#define CHECK(x) do { if (!(x)) { \
	std::fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #x); \
	return 1; \
} } while (0)

static int
round_trip(const std::string& plain, bool armor)
{
	uint8_t key[SJR13_KEY_LENGTH];
	std::string enc, err;
	std::vector<uint8_t> dec;

	CHECK(sjr13_key_from_passphrase("test", 4, key) == 0);
	CHECK(transform_encode(key, sizeof(key),
	    reinterpret_cast<const uint8_t *>(plain.data()), plain.size(),
	    armor, enc, err) == 0);
	CHECK(transform_decode(key, sizeof(key), enc.data(), enc.size(), dec,
	    err) == 0);
	CHECK(dec.size() == plain.size());
	CHECK(std::memcmp(dec.data(), plain.data(), plain.size()) == 0);
	return 0;
}

int
main(void)
{
	uint8_t key[SJR13_KEY_LENGTH], other[SJR13_KEY_LENGTH];
	std::string enc1, enc2, err, copied, bad;
	std::vector<uint8_t> dec;
	std::string plain = " hello world \n\nUTF-8: \xce\xa9 mate\n";

	CHECK(round_trip("", false) == 0);
	CHECK(round_trip("hello world\n", false) == 0);
	CHECK(round_trip(plain, true) == 0);

	CHECK(sjr13_key_from_passphrase("test", 4, key) == 0);
	CHECK(sjr13_key_from_passphrase("other", 5, other) == 0);
	CHECK(transform_encode(key, sizeof(key),
	    reinterpret_cast<const uint8_t *>(plain.data()), plain.size(),
	    false, enc1, err) == 0);
	CHECK(transform_encode(key, sizeof(key),
	    reinterpret_cast<const uint8_t *>(plain.data()), plain.size(),
	    false, enc2, err) == 0);
	CHECK(enc1 == enc2);
	CHECK(transform_decode(other, sizeof(other), enc1.data(), enc1.size(),
	    dec, err) != 0);
	CHECK(err == "sjr13: decryption failed: wrong key or corrupted input");

	copied = "\n \t" + enc1 + "\n";
	CHECK(transform_decode(key, sizeof(key), copied.data(), copied.size(),
	    dec, err) == 0);
	CHECK(std::string(reinterpret_cast<const char *>(dec.data()),
	    dec.size()) == plain);

	bad = enc1;
	bad[3] = '!';
	CHECK(transform_decode(key, sizeof(key), bad.data(), bad.size(), dec,
	    err) != 0);
	CHECK(transform_decode(key, sizeof(key), "!!!!", 4, dec, err) != 0);
	CHECK(err == "sjr13: malformed encoded message");
	return 0;
}

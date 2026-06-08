CC ?= cc
CXX ?= c++

CPPFLAGS += -I../src
CFLAGS += -Wall -Wextra -Werror -std=c99
CXXFLAGS += -Wall -Wextra -Werror -std=c++11
CXXFLAGS += -isystem /Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/include/c++/v1

TESTS = \
	test_rot13 \
	test_base64 \
	test_sha256 \
	test_key \
	test_armor \
	test_skipjack \
	test_transform

all: $(TESTS)

test: all
	@set -e; for t in $(TESTS); do echo "$$t"; ./$$t; done

test_rot13: test_rot13.o rot13.o
	$(CC) $(LDFLAGS) -o $@ test_rot13.o rot13.o

test_base64: test_base64.o base64.o
	$(CC) $(LDFLAGS) -o $@ test_base64.o base64.o

test_sha256: test_sha256.o sha256.o util.o
	$(CC) $(LDFLAGS) -o $@ test_sha256.o sha256.o util.o

test_key: test_key.o key.o sha256.o util.o
	$(CC) $(LDFLAGS) -o $@ test_key.o key.o sha256.o util.o

test_armor: test_armor.o armor.o
	$(CC) $(LDFLAGS) -o $@ test_armor.o armor.o

test_skipjack: test_skipjack.o skipjack.o sha256.o util.o
	$(CC) $(LDFLAGS) -o $@ test_skipjack.o skipjack.o sha256.o util.o

test_transform: test_transform.o transform.o armor.o base64.o rot13.o skipjack.o sha256.o key.o util.o
	$(CXX) $(LDFLAGS) -o $@ test_transform.o transform.o armor.o base64.o rot13.o skipjack.o sha256.o key.o util.o

%.o: %.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

%.o: %.cc
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -c $< -o $@

%.o: ../src/%.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

%.o: ../src/%.cc
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -c $< -o $@

clean:
	rm -f $(TESTS) *.o

.PHONY: all test clean

PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
MANDIR ?= $(PREFIX)/man/man1

PROG = sjr13

CC ?= cc
CXX ?= c++
INSTALL ?= install

CPPFLAGS += -Isrc
CFLAGS += -Wall -Wextra -Werror -std=c99
CXXFLAGS += -Wall -Wextra -Werror -std=c++11
CXXFLAGS += -isystem /Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/include/c++/v1

C_SRCS = \
	src/armor.c \
	src/base64.c \
	src/key.c \
	src/rot13.c \
	src/sha256.c \
	src/skipjack.c \
	src/util.c

CXX_SRCS = \
	src/cli.cc \
	src/main.cc \
	src/transform.cc \
	src/ui.cc

OBJS = $(C_SRCS:.c=.o) $(CXX_SRCS:.cc=.o)

all: $(PROG)

$(PROG): $(OBJS)
	$(CXX) $(LDFLAGS) -o $@ $(OBJS)

.c.o:
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

.cc.o:
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -c $< -o $@

test: all
	$(MAKE) -C tests test

lint:
	sh tools/lint.sh

devtest: clean all test lint

install: all
	mkdir -p "$(DESTDIR)$(BINDIR)" "$(DESTDIR)$(MANDIR)"
	$(INSTALL) -m 755 $(PROG) "$(DESTDIR)$(BINDIR)/$(PROG)"
	$(INSTALL) -m 644 man/sjr13.1 "$(DESTDIR)$(MANDIR)/sjr13.1"

uninstall:
	rm -f "$(DESTDIR)$(BINDIR)/$(PROG)"
	rm -f "$(DESTDIR)$(MANDIR)/sjr13.1"

clean:
	rm -f $(PROG) $(OBJS)
	$(MAKE) -C tests clean

.PHONY: all test lint devtest install uninstall clean

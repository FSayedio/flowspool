# Build flowspool-probe against an nDPI installation.
#
#   make                                 # nDPI in /opt/flowspool/ndpi (setup script)
#   make NDPI_PREFIX=$(brew --prefix ndpi)   # macOS with Homebrew
#
# nDPI is linked dynamically (it is LGPL-3.0); the run-time search path points
# at NDPI_PREFIX/lib so no system library path needs changing.

NDPI_PREFIX ?= /opt/flowspool/ndpi
CC ?= cc
CFLAGS ?= -O2 -g
WARNINGS = -Wall -Wextra -Wshadow -Wformat=2 -Wno-unused-parameter
CPPFLAGS += -I$(NDPI_PREFIX)/include/ndpi
LDFLAGS += -L$(NDPI_PREFIX)/lib -Wl,-rpath,$(NDPI_PREFIX)/lib
LDLIBS += -lndpi -lpcap -lm

PREFIX ?= /opt/flowspool

flowspool-probe: flowspool-probe.c
	$(CC) $(CFLAGS) $(WARNINGS) $(CPPFLAGS) -o $@ $< $(LDFLAGS) $(LDLIBS)

install: flowspool-probe
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 0755 flowspool-probe $(DESTDIR)$(PREFIX)/bin/flowspool-probe

clean:
	rm -rf flowspool-probe flowspool-probe.dSYM

.PHONY: install clean

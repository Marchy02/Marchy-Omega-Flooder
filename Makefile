CC      = gcc
CFLAGS  = -Wall -Wextra -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2
LDFLAGS = -lpthread
TARGET  = omega_flooder
TEST_BIN = tests/test_omega

# The test build includes omega_flooder.c with -DOMEGA_TEST_BUILD, which
# compiles only the pure helper functions (main + hardware/socket/thread code
# is excluded). That deliberately leaves the hardware-only statics unused, so we
# silence the unused-* warnings here only; the main build above stays strict.
TEST_CFLAGS = -Wall -Wextra -O2 -DOMEGA_TEST_BUILD \
              -Wno-unused-function -Wno-unused-variable

.PHONY: all clean install uninstall test

all: $(TARGET)

$(TARGET): omega_flooder.c
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

test: $(TEST_BIN)
	./$(TEST_BIN)

$(TEST_BIN): tests/test_omega.c omega_flooder.c
	$(CC) $(TEST_CFLAGS) tests/test_omega.c -o $(TEST_BIN)

clean:
	rm -f $(TARGET) $(TEST_BIN) *.log

install: $(TARGET)
	install -m 755 $(TARGET) /usr/local/bin/

uninstall:
	rm -f /usr/local/bin/$(TARGET)

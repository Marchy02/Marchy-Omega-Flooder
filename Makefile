CC      = gcc
CFLAGS  = -Wall -Wextra -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2
LDFLAGS = -lpthread
TARGET  = omega_flooder

.PHONY: all clean install uninstall

all: $(TARGET)

$(TARGET): omega_flooder.c
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

clean:
	rm -f $(TARGET) *.log

install: $(TARGET)
	install -m 755 $(TARGET) /usr/local/bin/

uninstall:
	rm -f /usr/local/bin/$(TARGET)

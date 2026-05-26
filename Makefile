CC      = gcc
CFLAGS  = -Wall -Wextra -O2 -Wno-format-overflow -Wno-stringop-truncation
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

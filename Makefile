# Makefile — `make` to build, `make clean` to remove build files
CC     = gcc
CFLAGS = -std=gnu11 -Wall -Wextra -g
LDLIBS = -lpcap -ljson-c
OBJS   = main.o parser.o flow.o alert.o correlate.o

analyzer: $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS) $(LDLIBS)

%.o: %.c parser.h flow.h alert.h correlate.h
	$(CC) $(CFLAGS) -c $<

clean:
	rm -f analyzer $(OBJS)

# 定义编译器和目标程序名
CC      := aarch64-linux-gnu-gcc
TARGET  := logget

CFLAGS  := -Wall -O2 -I./include
LIBS    := ./lib/libzstd.a -lpthread

SRCS    := $(wildcard *.c)
OBJS    := $(SRCS:.c=.o)

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) $^ $(LIBS) -o $@

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJS) $(TARGET)

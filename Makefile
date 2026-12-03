CC=gcc
CFLAGS=-Wall -g
PKG_CONFIG ?= pkg-config

ifeq ($(shell $(PKG_CONFIG) --exists 'libelf >= 0.171' 'libdw >= 0.171' && echo yes),)
  $(error elfutils development libraries are required: install libelf-dev libdw-dev pkg-config)
endif
CPPFLAGS += $(shell $(PKG_CONFIG) --cflags libelf libdw)
LDLIBS += $(shell $(PKG_CONFIG) --libs libdw libelf)

CORE_SRCS=dbg_globals.c util.c memory.c elf_image.c dwarf.c expr.c sym.c exec.c ui.c heap.c

HAVE_BISON:=$(shell command -v bison 2>/dev/null)
HAVE_FLEX:=$(shell command -v flex 2>/dev/null)

ifeq ($(and $(HAVE_BISON),$(HAVE_FLEX)),)
  SRCS=$(CORE_SRCS) cmd.c
else
  SRCS=$(CORE_SRCS) cmd_bison.c cmd_parser.c cmd_lexer.c \
	expr_ast.c expr_parse.c expr_eval_ast.c expr_parser.c expr_lexer.c
  CFLAGS+=-DHAVE_EXPR_BISON
endif

OBJS=$(SRCS:.c=.o)

all: tdb target leak_target thread_target fork_target

$(OBJS): dbg.h heap.h
elf_image.o sym.o dwarf.o: elf_image.h
cmd.o cmd_bison.o cmd_parser.o cmd_lexer.o ui.o: cmd.h
expr_ast.o expr_parse.o expr_eval_ast.o expr_parser.o expr_lexer.o: expr_ast.h expr_bison.h

tdb: $(OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) $(OBJS) $(LDLIBS) -o tdb

target: target.c
	$(CC) -g target.c -o target

leak_target: leak_target.c
	$(CC) -g leak_target.c -o leak_target

thread_target: thread_target.c
	$(CC) -g -pthread thread_target.c -o thread_target

fork_target: fork_target.c
	$(CC) -g fork_target.c -o fork_target

clean:
	rm -f tdb target leak_target thread_target fork_target *.o \
		cmd_parser.c cmd_parser.h cmd_lexer.c \
		expr_parser.c expr_parser.h expr_lexer.c

cmd_parser.c cmd_parser.h: cmd_parser.y
	bison -d -o cmd_parser.c cmd_parser.y

cmd_lexer.c: cmd_lexer.l cmd_parser.h
	flex -o cmd_lexer.c cmd_lexer.l

expr_parser.c expr_parser.h: expr_parser.y
	bison -d -o expr_parser.c expr_parser.y

expr_lexer.c: expr_lexer.l expr_parser.h
	flex -o expr_lexer.c expr_lexer.l

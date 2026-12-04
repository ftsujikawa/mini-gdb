CC=gcc
CFLAGS=-Wall -g
PKG_CONFIG ?= pkg-config

ifeq ($(shell $(PKG_CONFIG) --exists 'libelf >= 0.171' 'libdw >= 0.171' && echo yes),)
  $(error elfutils development libraries are required: install libelf-dev libdw-dev pkg-config)
endif
CPPFLAGS += $(shell $(PKG_CONFIG) --cflags libelf libdw)
LDLIBS += $(shell $(PKG_CONFIG) --libs libdw libelf)

SRC_DIR=src

CORE_SRCS=$(addprefix $(SRC_DIR)/,dbg_globals.c util.c memory.c elf_image.c dwarf.c expr.c sym.c exec.c ui.c heap.c)

HAVE_BISON:=$(shell command -v bison 2>/dev/null)
HAVE_FLEX:=$(shell command -v flex 2>/dev/null)

ifeq ($(and $(HAVE_BISON),$(HAVE_FLEX)),)
  SRCS=$(CORE_SRCS) $(SRC_DIR)/cmd.c
else
  SRCS=$(CORE_SRCS) $(addprefix $(SRC_DIR)/,cmd_bison.c cmd_parser.c cmd_lexer.c \
	expr_ast.c expr_parse.c expr_eval_ast.c expr_parser.c expr_lexer.c)
  CFLAGS+=-DHAVE_EXPR_BISON
endif

OBJS=$(SRCS:.c=.o)

all: tdb target leak_target thread_target fork_target

$(OBJS): $(SRC_DIR)/dbg.h $(SRC_DIR)/heap.h
$(addprefix $(SRC_DIR)/,elf_image.o sym.o dwarf.o): $(SRC_DIR)/elf_image.h
$(addprefix $(SRC_DIR)/,cmd.o cmd_bison.o cmd_parser.o cmd_lexer.o ui.o): $(SRC_DIR)/cmd.h
$(addprefix $(SRC_DIR)/,expr_ast.o expr_parse.o expr_eval_ast.o expr_parser.o expr_lexer.o): $(SRC_DIR)/expr_ast.h $(SRC_DIR)/expr_bison.h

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
	rm -f tdb target leak_target thread_target fork_target $(SRC_DIR)/*.o \
		$(addprefix $(SRC_DIR)/,cmd_parser.c cmd_parser.h cmd_lexer.c \
		expr_parser.c expr_parser.h expr_lexer.c)

$(SRC_DIR)/cmd_parser.c $(SRC_DIR)/cmd_parser.h: $(SRC_DIR)/cmd_parser.y
	bison -d -o $(SRC_DIR)/cmd_parser.c $<

$(SRC_DIR)/cmd_lexer.c: $(SRC_DIR)/cmd_lexer.l $(SRC_DIR)/cmd_parser.h
	flex -o $@ $<

$(SRC_DIR)/expr_parser.c $(SRC_DIR)/expr_parser.h: $(SRC_DIR)/expr_parser.y
	bison -d -o $(SRC_DIR)/expr_parser.c $<

$(SRC_DIR)/expr_lexer.c: $(SRC_DIR)/expr_lexer.l $(SRC_DIR)/expr_parser.h
	flex -o $@ $<

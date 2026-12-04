#include "dbg.h"

int read_target_byte(unsigned long addr, unsigned char *out)
{
    unsigned long aligned = addr & ~(unsigned long)(sizeof(long) - 1);
    long word = read_memory(aligned);

    if (word == -1)
        return -1;

    *out = (unsigned char)(word >> (8 * (addr - aligned)));
    return 0;
}
int poke_word(unsigned long addr, unsigned long value)
{
    errno = 0;

    if (ptrace(PTRACE_POKEDATA, dbg.current_tid, (void *)addr,
               (void *)value) == -1) {
        perror("ptrace poke");
        return -1;
    }

    return 0;
}
/* All threads of the SAME process share one address space, so any of
 * its currently ptrace-stopped tids works equally well for a PEEKDATA;
 * callers that already know a specific stopped tid belonging to a
 * *different* process than dbg.current_tid (e.g. continue_execution's
 * event dispatch, where the selected thread may still be running) must
 * use this instead of read_memory(), which always targets whichever
 * process dbg.current_tid currently belongs to. */
long read_memory_tid(pid_t tid, unsigned long addr)
{
    errno = 0;

    long data =
        ptrace(
            PTRACE_PEEKDATA,
            tid,
            (void*)addr,
            0
        );

    if (errno != 0) {
        perror("ptrace peek");
        return -1;
    }

    return data;
}

long read_memory(unsigned long addr)
{
    return read_memory_tid(dbg.current_tid, addr);
}

int peek_word(unsigned long addr, unsigned long *value)
{
    errno = 0;
    long data = ptrace(PTRACE_PEEKDATA,
                       dbg.current_tid,
                       (void *)addr,
                       0);

    if (errno != 0)
        return -1;

    *value = (unsigned long)data;
    return 0;
}
void examine_memory(unsigned long addr)
{
    if (!dbg.running) {
        printf("no process\n");
        return;
    }

    long data = read_memory(addr);

    printf("0x%lx : 0x%lx\n",
           addr,
           data);
}

void examine_command(const char *args)
{
    const char *p = args;
    unsigned long count = 1;
    int size = 8, format = 'x', explicit_size = 0;
    while (isspace((unsigned char)*p))
        p++;
    if (*p == '/') {
        p++;
        if (isdigit((unsigned char)*p)) {
            char *end;
            errno = 0;
            count = strtoul(p, &end, 10);
            if (errno || count < 1 || count > 1024)
                goto usage;
            p = end;
        }
        int seen_format = 0;
        while (*p && !isspace((unsigned char)*p)) {
            int c = (unsigned char)*p++;
            if (strchr("xduotc", c)) {
                if (seen_format++)
                    goto usage;
                format = c;
            } else {
                if (explicit_size++)
                    goto usage;
                switch (c) {
                case 'b': size = 1; break;
                case 'h': size = 2; break;
                case 'w': size = 4; break;
                case 'g': size = 8; break;
                default: goto usage;
                }
            }
        }
        if (format == 'c' && !explicit_size)
            size = 1;
    }
    while (isspace((unsigned char)*p))
        p++;
    if (!*p)
        goto usage;
    if (!dbg.running) {
        printf("no process\n");
        return;
    }
    struct user_regs_struct regs;
    unsigned long addr;
    if (ptrace(PTRACE_GETREGS, dbg.current_tid, 0, &regs) == -1 ||
        evaluate_scalar(p, regs.rip, &addr) != 0)
        return;
    if (addr > ~0UL - (count * (unsigned long)size - 1)) {
        printf("memory address range overflow\n");
        return;
    }
    for (unsigned long i = 0; i < count; i++, addr += size) {
        unsigned long value = 0;
        for (int byte = 0; byte < size; byte++) {
            unsigned long at = addr + (unsigned long)byte, word;
            if (peek_word(at & ~(unsigned long)(sizeof(long) - 1), &word) != 0) {
                printf("memory read error at 0x%lx\n", at);
                return;
            }
            unsigned long octet = (word >> (8 * (at % sizeof(long)))) & 0xff;
            value |= octet << (8 * byte);
        }
        printf("0x%lx : ", addr);
        switch (format) {
        case 'x': printf("0x%0*lx", size * 2, value); break;
        case 'u': printf("%lu", value); break;
        case 'o': printf("0%lo", value); break;
        case 'd': {
            long signed_value = size == 1 ? (long)(int8_t)value :
                                size == 2 ? (long)(int16_t)value :
                                size == 4 ? (long)(int32_t)value : (long)value;
            printf("%ld", signed_value);
            break;
        }
        case 't':
            printf("0b");
            for (int bit = size * 8 - 1; bit >= 0; bit--)
                putchar((value >> bit) & 1 ? '1' : '0');
            break;
        case 'c':
            if (value >= 32 && value <= 126)
                printf("'%c'", (int)value);
            else
                printf("'\\x%02lx'", value);
            break;
        }
        putchar('\n');
    }
    return;
usage:
    printf("usage: x[/<count><format><size>] <address-expression>\n");
    printf("count=1..1024, format=x/d/u/o/t/c, size=b/h/w/g (1/2/4/8 bytes)\n");
}

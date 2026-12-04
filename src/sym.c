#include "dbg.h"
#include "elf_image.h"
#include <limits.h>

static int map_path_matches_debuggee(const char *path)
{
    if (!path || !path[0])
        return 0;

    if (!strcmp(path, debuggee_realpath))
        return 1;

    if (!strcmp(file_basename(path), file_basename(debuggee_realpath)))
        return 1;

    return 0;
}

int update_load_base(void)
{
    dbg.load_base = 0;

    if (!dbg.is_pie)
        return 0;

    char maps_path[64];

    snprintf(maps_path, sizeof(maps_path),
             "/proc/%d/maps", dbg.pid);

    FILE *fp = fopen(maps_path, "r");

    if (!fp) {
        perror("fopen maps");
        return -1;
    }

    char line[1024];

    while (fgets(line, sizeof(line), fp)) {
        unsigned long start;
        unsigned long end;
        unsigned long offset;
        char perms[5] = {0};
        char path[512] = {0};

        int n = sscanf(line,
                       "%lx-%lx %4s %lx %*s %*s %511[^\n]",
                       &start, &end, perms, &offset, path);

        if (n < 4)
            continue;

        if (n == 5 && strchr(perms, 'x') &&
            map_path_matches_debuggee(path)) {
            dbg.load_base = start - offset;
            fclose(fp);
            return 0;
        }
    }

    fclose(fp);
    return -1;
}
/* libelf performs ELF layout, bounds and endian decoding. */
int load_symbols(char *path)
{
    sym_count = 0;
    dbg.is_pie = 0;
    elf_image_t image;
    if (elf_image_open(path, &image) != 0)
        return -1;
    if (gelf_getclass(image.elf) != ELFCLASS64 ||
        image.header.e_machine != EM_X86_64 ||
        image.header.e_ident[EI_DATA] != ELFDATA2LSB ||
        (image.header.e_type != ET_EXEC && image.header.e_type != ET_DYN)) {
        fprintf(stderr, "unsupported ELF target (requires Linux x86-64 executable)\n");
        elf_image_close(&image);
        return -1;
    }
    dbg.is_pie = image.header.e_type == ET_DYN;

    /* Prefer the full symbol table; stripped executables can still expose
     * public functions and objects through .dynsym. */
    Elf_Scn *table = NULL, *section = NULL;
    GElf_Shdr shdr;
    while ((section = elf_nextscn(image.elf, section))) {
        if (!gelf_getshdr(section, &shdr))
            continue;
        if (shdr.sh_type == SHT_SYMTAB) {
            table = section;
            break;
        }
        if (shdr.sh_type == SHT_DYNSYM)
            table = section;
    }
    if (table && gelf_getshdr(table, &shdr) && shdr.sh_entsize) {
        Elf_Data *data = NULL;
        while ((data = elf_getdata(table, data)) && sym_count < MAX_SYMBOLS) {
            size_t count = data->d_size / shdr.sh_entsize;
            for (size_t i = 0; i < count && i <= INT_MAX &&
                               sym_count < MAX_SYMBOLS; i++) {
                GElf_Sym sym;
                if (!gelf_getsym(data, (int)i, &sym))
                    break;
                unsigned char type = GELF_ST_TYPE(sym.st_info);
                if (type != STT_FUNC && type != STT_OBJECT &&
                    type != STT_GNU_IFUNC)
                    continue;
                if (sym.st_shndx == SHN_UNDEF || !sym.st_value)
                    continue;
                const char *name = elf_strptr(image.elf, shdr.sh_link, sym.st_name);
                if (!name || !*name)
                    continue;
                symbol_t *entry = &symbols[sym_count++];
                snprintf(entry->name, sizeof(entry->name), "%s", name);
                entry->addr = sym.st_value;
                entry->size = sym.st_size;
                entry->type = type == STT_GNU_IFUNC ? STT_FUNC : type;
            }
        }
    }
    elf_image_close(&image);
    return 0;
}

static int sym_name_matches(const char *sym_name, const char *query)
{
    size_t len = strlen(query);
    return !strncmp(sym_name, query, len) &&
           (!sym_name[len] || sym_name[len] == '@');
}

static int get_dynamic_symbol(Elf_Scn *section, const GElf_Shdr *header,
                              size_t index, GElf_Sym *symbol)
{
    if (!header->sh_entsize || index >= header->sh_size / header->sh_entsize)
        return -1;
    Elf_Data *data = NULL;
    while ((data = elf_getdata(section, data))) {
        size_t first = data->d_off / header->sh_entsize;
        size_t count = data->d_size / header->sh_entsize;
        if (index >= first && index - first < count && index - first <= INT_MAX)
            return gelf_getsym(data, (int)(index - first), symbol) ? 0 : -1;
    }
    return -1;
}

int lookup_plt_symbol(const char *name, unsigned long *addr)
{
    const char *path = debuggee_realpath[0] ? debuggee_realpath : debuggee_path;
    if (!*path)
        return -1;
    elf_image_t image;
    if (elf_image_open(path, &image) != 0)
        return -1;

    size_t strings;
    if (elf_getshdrstrndx(image.elf, &strings) != 0) {
        elf_image_close(&image);
        return -1;
    }
    GElf_Shdr plt = {0}, plt_sec = {0}, shdr;
    Elf_Scn *section = NULL;
    while ((section = elf_nextscn(image.elf, section))) {
        if (!gelf_getshdr(section, &shdr))
            continue;
        const char *section_name = elf_strptr(image.elf, strings, shdr.sh_name);
        if (!section_name || shdr.sh_type != SHT_PROGBITS)
            continue;
        if (!strcmp(section_name, ".plt"))
            plt = shdr;
        else if (!strcmp(section_name, ".plt.sec"))
            plt_sec = shdr;
    }
    int found = -1;
    section = NULL;
    while (found != 0 && (section = elf_nextscn(image.elf, section))) {
        if (!gelf_getshdr(section, &shdr) || !shdr.sh_entsize ||
            (shdr.sh_type != SHT_RELA && shdr.sh_type != SHT_REL))
            continue;
        const char *section_name = elf_strptr(image.elf, strings, shdr.sh_name);
        if (!section_name ||
            (strncmp(section_name, ".rela.plt", 9) &&
             strncmp(section_name, ".rel.plt", 8)))
            continue;
        Elf_Scn *symbols_section = elf_getscn(image.elf, shdr.sh_link);
        GElf_Shdr symbols_header;
        if (!symbols_section || !gelf_getshdr(symbols_section, &symbols_header) ||
            symbols_header.sh_type != SHT_DYNSYM)
            continue;
        Elf_Data *data = NULL;
        while (found != 0 && (data = elf_getdata(section, data))) {
            size_t count = data->d_size / shdr.sh_entsize;
            for (size_t i = 0; i < count && i <= INT_MAX; i++) {
                GElf_Xword info;
                if (shdr.sh_type == SHT_RELA) {
                    GElf_Rela relocation;
                    if (!gelf_getrela(data, (int)i, &relocation))
                        break;
                    info = relocation.r_info;
                } else {
                    GElf_Rel relocation;
                    if (!gelf_getrel(data, (int)i, &relocation))
                        break;
                    info = relocation.r_info;
                }
                if (GELF_R_TYPE(info) != R_X86_64_JUMP_SLOT)
                    continue;
                GElf_Sym symbol;
                if (get_dynamic_symbol(symbols_section, &symbols_header,
                                       GELF_R_SYM(info), &symbol) != 0)
                    continue;
                const char *symbol_name = elf_strptr(image.elf,
                                                     symbols_header.sh_link,
                                                     symbol.st_name);
                if (!symbol_name || !sym_name_matches(symbol_name, name))
                    continue;
                /* Entry layout is the x86-64 PLT ABI, not an ELF parser. */
                const GElf_Shdr *selected = plt_sec.sh_size ? &plt_sec : &plt;
                size_t entry_size = selected->sh_entsize ? selected->sh_entsize : 16;
                size_t slot = data->d_off / shdr.sh_entsize + i +
                              (selected == &plt ? 1 : 0);
                if (slot >= selected->sh_size / entry_size)
                    break;
                *addr = selected->sh_addr + slot * entry_size;
                found = 0;
                break;
            }
        }
    }
    elf_image_close(&image);
    return found;
}

void show_symbols(void)
{
    if (sym_count == 0) {
        printf("no symbols loaded (use run first)\n");
        return;
    }

    printf("Num  Address            Size   Type  Name\n");

    for (int i = 0; i < sym_count; i++) {
        const char *kind =
            symbols[i].type == STT_FUNC ? "func" : "obj";
        unsigned long addr = symbols[i].addr;

        if (dbg.running)
            addr = to_runtime_addr(addr);

        printf("%-4d 0x%-16lx ", i + 1, addr);

        if (symbols[i].size)
            printf("%-6lu ", symbols[i].size);
        else
            printf("%-6s ", "-");

        printf("%-5s %s\n", kind, symbols[i].name);
    }

    printf("%d symbol(s)\n", sym_count);
}

const symbol_t *lookup_symbol_entry(const char *name)
{
    for (int i = 0; i < sym_count; i++) {
        if (!strcmp(symbols[i].name, name))
            return &symbols[i];
    }

    return NULL;
}

int lookup_symbol(const char *name, unsigned long *addr)
{
    const symbol_t *sym = lookup_symbol_entry(name);

    if (!sym)
        return -1;

    *addr = sym->addr;
    return 0;
}

int lookup_function_body_addr(const symbol_t *sym,
                                     unsigned long *addr)
{
    if (!sym || sym->type != STT_FUNC)
        return -1;

    unsigned long start = sym->addr;
    unsigned long end = sym->size ? start + sym->size : 0;
    unsigned long best = 0;

    for (int i = 0; i < line_entry_count; i++) {
        unsigned long line_addr = line_entries[i].addr;

        if (line_addr <= start)
            continue;

        if (end != 0 && line_addr >= end)
            continue;

        if (best == 0 || line_addr < best)
            best = line_addr;
    }

    if (best == 0)
        return -1;

    *addr = best;
    return 0;
}
const symbol_t *lookup_function_symbol(unsigned long addr)
{
    const symbol_t *best = NULL;

    addr = to_debug_addr(addr);

    for (int i = 0; i < sym_count; i++) {
        if (symbols[i].type != STT_FUNC)
            continue;

        if (symbols[i].addr > addr)
            continue;

        if (symbols[i].size > 0 &&
            addr >= symbols[i].addr + symbols[i].size)
            continue;

        if (symbols[i].size == 0 &&
            addr != symbols[i].addr)
            continue;

        if (!best || symbols[i].addr > best->addr)
            best = &symbols[i];
    }

    return best;
}

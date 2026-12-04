#include "dbg.h"
#include "elf_image.h"

#include <elfutils/libdw.h>
#include <limits.h>

/* Keep libdw and its ELF/file handles alive while DIE offsets are used by
 * expression evaluation. Reset on every run; release in reverse order. */
static elf_image_t image = {.fd = -1};
static Dwarf *debug;
static char loaded_path[512];
static type_cache_entry_t type_cache[MAX_TYPE_CACHE];
static int type_cache_count;
static Dwarf_Die var_scopes[MAX_VARS];
static int var_depths[MAX_VARS];
int dwarf_addr_size = 8;

static void close_debug_info(void)
{
    if (debug)
        dwarf_end(debug);
    debug = NULL;
    elf_image_close(&image);
    loaded_path[0] = '\0';
    type_cache_count = 0;
    var_count = 0;
}

static int open_debug_info(const char *path)
{
    static int cleanup_registered;
    close_debug_info();
    if (!cleanup_registered) {
        atexit(close_debug_info);
        cleanup_registered = 1;
    }
    if (elf_image_open(path, &image) != 0)
        return -1;
    debug = dwarf_begin_elf(image.elf, DWARF_C_READ, NULL);
    if (!debug) {
        /* An executable without DWARF is still a valid debugging target. */
        elf_image_close(&image);
        return -1;
    }
    snprintf(loaded_path, sizeof(loaded_path), "%s", path);
    dwarf_addr_size = gelf_getclass(image.elf) == ELFCLASS64 ? 8 : 4;
    return 0;
}

static const char *die_name(Dwarf_Die *die)
{
    Dwarf_Attribute attr;
    return dwarf_attr_integrate(die, DW_AT_name, &attr) ?
           dwarf_formstring(&attr) : NULL;
}

static uint32_t type_reference(Dwarf_Die *die)
{
    Dwarf_Attribute attr;
    Dwarf_Die referenced;
    if (!dwarf_attr_integrate(die, DW_AT_type, &attr) ||
        !dwarf_formref_die(&attr, &referenced))
        return 0;
    Dwarf_Off offset = dwarf_dieoffset(&referenced);
    /* The existing value model uses 32-bit IDs; the high range is
     * reserved for synthetic address-of pointer types. */
    if (dwarf_cu_getdwarf(referenced.cu) != debug || offset >= 0xf0000000u)
        return 0;
    /* .debug_types has a separate offset namespace. Do not turn a type
     * unit reference into an unrelated .debug_info DIE with the same ID. */
    Dwarf_Die primary;
    if (!dwarf_offdie(debug, offset, &primary) || primary.addr != referenced.addr)
        return 0;
    return (uint32_t)offset;
}

static int unsigned_attribute(Dwarf_Die *die, unsigned code, Dwarf_Word *value)
{
    Dwarf_Attribute attr;
    return dwarf_attr_integrate(die, code, &attr) ?
           dwarf_formudata(&attr, value) : -1;
}

static int type_cache_lookup(uint32_t off, type_info_t *out)
{
    for (int i = 0; i < type_cache_count; i++) {
        if (type_cache[i].off == off) {
            *out = type_cache[i].info;
            return 0;
        }
    }
    return -1;
}

static void cache_type(uint32_t off, const type_info_t *info)
{
    for (int i = 0; i < type_cache_count; i++)
        if (type_cache[i].off == off)
            return;
    if (type_cache_count < MAX_TYPE_CACHE) {
        type_cache[type_cache_count].off = off;
        type_cache[type_cache_count++].info = *info;
    }
}

static int read_type(uint32_t off, type_info_t *out, int depth)
{
    if (type_cache_lookup(off, out) == 0)
        return 0;
    Dwarf_Die die;
    if (!off || !debug || depth > 32 || off >= 0xf0000000u ||
        !dwarf_offdie(debug, off, &die))
        return -1;

    type_info_t ti = {0};
    Dwarf_Word number;
    int size = dwarf_bytesize(&die);
    if (size >= 0)
        ti.size = (size_t)size;
    uint32_t reference = type_reference(&die);
    switch (dwarf_tag(&die)) {
    case DW_TAG_base_type:
        ti.kind = TYPE_BASE;
        if (unsigned_attribute(&die, DW_AT_encoding, &number) == 0)
            ti.encoding = (int)number;
        break;
    case DW_TAG_pointer_type:
        ti.kind = TYPE_POINTER;
        ti.ref_off = reference;
        if (!ti.size)
            ti.size = (size_t)dwarf_addr_size;
        break;
    case DW_TAG_structure_type: {
        ti.kind = TYPE_STRUCT;
        const char *name = die_name(&die);
        if (name)
            snprintf(ti.struct_name, sizeof(ti.struct_name), "%s", name);
        Dwarf_Die member;
        if (dwarf_child(&die, &member) == 0) {
            do {
                if (dwarf_tag(&member) != DW_TAG_member ||
                    dwarf_hasattr(&member, DW_AT_bit_size))
                    continue;
                const char *member_name = die_name(&member);
                uint32_t member_type = type_reference(&member);
                if (!member_name || !member_type || ti.member_count == 16)
                    continue;
                /* Non-constant member locations require a DWARF evaluator;
                 * never silently report offset zero for them. */
                Dwarf_Word offset = 0;
                if (unsigned_attribute(&member, DW_AT_data_member_location,
                                       &offset) != 0 || offset > LONG_MAX)
                    continue;
                dwarf_member_t *entry = &ti.members[ti.member_count++];
                snprintf(entry->name, sizeof(entry->name), "%s", member_name);
                entry->type_off = member_type;
                entry->offset = (long)offset;
            } while (dwarf_siblingof(&member, &member) == 0);
        }
        break;
    }
    case DW_TAG_array_type: {
        ti.kind = TYPE_ARRAY;
        ti.ref_off = ti.elem_type_off = reference;
        Dwarf_Die range;
        int dimensions = 0;
        if (dwarf_child(&die, &range) == 0) {
            do {
                if (dwarf_tag(&range) != DW_TAG_subrange_type)
                    continue;
                dimensions++;
                Dwarf_Word count;
                if (unsigned_attribute(&range, DW_AT_count, &count) == 0) {
                    if (count <= INT_MAX)
                        ti.array_count = (int)count;
                } else {
                    Dwarf_Attribute attr;
                    Dwarf_Sword upper, lower = 0;
                    if (dwarf_attr(&range, DW_AT_lower_bound, &attr))
                        dwarf_formsdata(&attr, &lower);
                    if (dwarf_attr(&range, DW_AT_upper_bound, &attr) &&
                        dwarf_formsdata(&attr, &upper) == 0 &&
                        lower == 0 && upper >= 0 && upper < INT_MAX)
                        ti.array_count = (int)upper + 1;
                }
            } while (dwarf_siblingof(&range, &range) == 0);
        }
        if (dimensions > 1)
            return -1; /* The existing array value model is one-dimensional. */
        if (dwarf_aggregate_size(&die, &number) == 0)
            ti.size = (size_t)number;
        else if (reference) {
            type_info_t element;
            if (read_type(reference, &element, depth + 1) == 0 &&
                (size_t)ti.array_count <= SIZE_MAX / (element.size ? element.size : 1))
                ti.size = element.size * (size_t)ti.array_count;
        }
        break;
    }
    case DW_TAG_typedef:
    case DW_TAG_const_type:
    case DW_TAG_volatile_type:
    case DW_TAG_restrict_type: {
        type_info_t underlying;
        if (!reference || read_type(reference, &underlying, depth + 1) != 0)
            return -1;
        ti = underlying;
        ti.kind = TYPE_ALIAS;
        ti.ref_off = reference;
        break;
    }
    default:
        return -1;
    }
    cache_type(off, &ti);
    *out = ti;
    return 0;
}

int get_cached_type(uint32_t off, type_info_t *out)
{
    return read_type(off, out, 0);
}

void resolve_type_alias(type_info_t *ti, uint32_t *orig_off)
{
    for (int depth = 0; ti->kind == TYPE_ALIAS && ti->ref_off && depth < 32; depth++) {
        if (orig_off && !*orig_off)
            *orig_off = ti->ref_off;
        type_info_t next;
        if (get_cached_type(ti->ref_off, &next) != 0)
            break;
        *ti = next;
    }
}

uint32_t lookup_pointer_type(uint32_t reference)
{
    for (int i = 0; i < type_cache_count; i++) {
        if (type_cache[i].info.kind == TYPE_POINTER &&
            type_cache[i].info.ref_off == reference)
            return type_cache[i].off;
    }
    if (!reference || type_cache_count == MAX_TYPE_CACHE)
        return 0;
    type_info_t pointer = {
        .kind = TYPE_POINTER,
        .size = (size_t)dwarf_addr_size,
        .ref_off = reference,
    };
    uint32_t synthetic = UINT32_MAX - (uint32_t)type_cache_count;
    cache_type(synthetic, &pointer);
    return synthetic;
}

static void scope_bounds(Dwarf_Die *die, unsigned long *low, unsigned long *high)
{
    Dwarf_Addr lo, hi;
    if (dwarf_lowpc(die, &lo) == 0 && dwarf_highpc(die, &hi) == 0 && hi > lo) {
        *low = lo;
        *high = hi;
        return;
    }
    Dwarf_Addr base = 0;
    ptrdiff_t offset = 0;
    unsigned long first = ~0UL, last = 0;
    while ((offset = dwarf_ranges(die, offset, &base, &lo, &hi)) > 0) {
        if (lo < first)
            first = lo;
        if (hi > last)
            last = hi;
    }
    if (last > first) {
        *low = first;
        *high = last;
    }
}

static void add_variable(Dwarf_Die *die, Dwarf_Die *scope, unsigned long low,
                          unsigned long high, int in_function, int depth)
{
    if (var_count == MAX_VARS)
        return;
    const char *name = die_name(die);
    Dwarf_Attribute attr;
    Dwarf_Op *ops;
    size_t count;
    if (!name || !*name || !dwarf_attr_integrate(die, DW_AT_location, &attr) ||
        dwarf_getlocation(&attr, &ops, &count) != 0 || count != 1 ||
        (ops[0].atom != DW_OP_fbreg && ops[0].atom != DW_OP_addr))
        return;
    var_entry_t *entry = &vars[var_count];
    *entry = (var_entry_t){0};
    snprintf(entry->name, sizeof(entry->name), "%s", name);
    entry->kind = dwarf_tag(die) == DW_TAG_formal_parameter ? VAR_KIND_ARG :
                  in_function ? VAR_KIND_LOCAL : VAR_KIND_GLOBAL;
    entry->scope_low = entry->kind == VAR_KIND_GLOBAL ? 0 : low;
    entry->scope_high = entry->kind == VAR_KIND_GLOBAL ? ~0UL : high;
    entry->type_off = type_reference(die);
    entry->loc = ops[0].atom == DW_OP_fbreg ? VAR_FBREG : VAR_ADDR;
    if (entry->loc == VAR_FBREG)
        entry->fbreg = (long)(Dwarf_Sword)ops[0].number;
    else
        entry->addr = ops[0].number;
    var_scopes[var_count] = *scope;
    var_depths[var_count] = depth;
    var_count++;
}

static void collect_variables(Dwarf_Die *die, Dwarf_Die *scope,
                               unsigned long low, unsigned long high,
                               int in_function, int depth)
{
    if (depth > 64)
        return;
    int tag = dwarf_tag(die);
    Dwarf_Die *child_scope = scope;
    if (tag == DW_TAG_subprogram || tag == DW_TAG_lexical_block ||
        tag == DW_TAG_inlined_subroutine) {
        scope_bounds(die, &low, &high);
        child_scope = die;
        if (tag == DW_TAG_subprogram)
            in_function = 1;
    }
    if (tag == DW_TAG_variable || tag == DW_TAG_formal_parameter)
        add_variable(die, scope, low, high, in_function, depth);

    Dwarf_Die child;
    if (dwarf_child(die, &child) == 0) {
        do {
            collect_variables(&child, child_scope, low, high, in_function, depth + 1);
        } while (dwarf_siblingof(&child, &child) == 0);
    }
}

void load_variables(char *path)
{
    var_count = 0;
    type_cache_count = 0;
    if ((!debug || strcmp(path, loaded_path)) && open_debug_info(path) != 0)
        return;
    Dwarf_CU *unit = NULL, *next;
    Dwarf_Die cu;
    while (dwarf_get_units(debug, unit, &next, NULL, NULL, &cu, NULL) == 0) {
        unit = next;
        if (!dwarf_tag(&cu))
            continue;
        collect_variables(&cu, &cu, 0, ~0UL, 0, 0);
    }
    for (int i = 0; i < var_count; i++) {
        type_info_t ignored;
        get_cached_type(vars[i].type_off, &ignored);
    }
}

int variable_in_scope(const var_entry_t *variable, unsigned long runtime_pc)
{
    unsigned long pc = to_debug_addr(runtime_pc);
    if (pc < variable->scope_low || pc >= variable->scope_high)
        return 0;
    if (variable->kind == VAR_KIND_GLOBAL)
        return 1;
    ptrdiff_t index = variable - vars;
    if (index < 0 || index >= var_count)
        return 0;
    /* libdw checks discontiguous DW_AT_ranges as well as low/high PC. */
    return dwarf_haspc(&var_scopes[index], pc) == 1;
}

var_entry_t *lookup_var(const char *name, unsigned long rip)
{
    var_entry_t *best = NULL;
    int best_depth = -1;
    for (int i = 0; i < var_count; i++) {
        if (!strcmp(vars[i].name, name) && variable_in_scope(&vars[i], rip) &&
            var_depths[i] > best_depth) {
            best = &vars[i];
            best_depth = var_depths[i];
        }
    }
    return best;
}

static int line_entry_cmp(const void *left, const void *right)
{
    const line_entry_t *a = left, *b = right;
    return a->addr < b->addr ? -1 : a->addr > b->addr;
}

void load_line_table(char *path)
{
    line_entry_count = 0;
    line_addr_min = line_addr_max = 0;
    if (open_debug_info(path) != 0)
        return;
    Dwarf_CU *unit = NULL, *next;
    Dwarf_Die cu;
    while (line_entry_count < MAX_LINE_ENTRIES &&
           dwarf_get_units(debug, unit, &next, NULL, NULL, &cu, NULL) == 0) {
        unit = next;
        if (!dwarf_tag(&cu))
            continue;
        uint8_t address_size;
        if (dwarf_cu_info(unit, NULL, NULL, NULL, NULL, NULL, &address_size, NULL) == 0)
            dwarf_addr_size = address_size;
        Dwarf_Lines *lines;
        size_t count;
        if (dwarf_getsrclines(&cu, &lines, &count) != 0)
            continue;
        Dwarf_Attribute attr;
        const char *directory = dwarf_attr(&cu, DW_AT_comp_dir, &attr) ?
                                dwarf_formstring(&attr) : NULL;
        for (size_t i = 0; i < count && line_entry_count < MAX_LINE_ENTRIES; i++) {
            Dwarf_Line *line = dwarf_onesrcline(lines, i);
            Dwarf_Addr address;
            int number;
            bool end;
            if (!line || dwarf_lineendsequence(line, &end) != 0 || end ||
                dwarf_lineaddr(line, &address) != 0 || address == UINT64_MAX ||
                dwarf_lineno(line, &number) != 0 || number <= 0)
                continue;
            const char *file = dwarf_linesrc(line, NULL, NULL);
            if (!file)
                continue;
            Dwarf_Addr limit = address + 1;
            for (size_t j = i + 1; j < count; j++) {
                Dwarf_Line *following = dwarf_onesrcline(lines, j);
                Dwarf_Addr next_address;
                if (!following || dwarf_lineaddr(following, &next_address) != 0)
                    break;
                if (next_address > address) {
                    limit = next_address;
                    break;
                }
                bool sequence_end;
                if (dwarf_lineendsequence(following, &sequence_end) == 0 && sequence_end)
                    break;
            }
            line_entry_t *entry = &line_entries[line_entry_count++];
            entry->addr = address;
            entry->end_addr = limit;
            entry->line = number;
            if (*file != '/' && directory && *directory)
                snprintf(entry->file, sizeof(entry->file), "%s/%s", directory, file);
            else
                snprintf(entry->file, sizeof(entry->file), "%s", file);
        }
    }
    qsort(line_entries, line_entry_count, sizeof(*line_entries), line_entry_cmp);
    if (line_entry_count) {
        line_addr_min = line_entries[0].addr;
        for (int i = 0; i < line_entry_count; i++)
            if (line_entries[i].end_addr - 1 > line_addr_max)
                line_addr_max = line_entries[i].end_addr - 1;
    }
}

int lookup_line(unsigned long addr, const char **file, int *line)
{
    if (line_entry_count == 0)
        return -1;

    addr = to_debug_addr(addr);

    if (addr < line_addr_min || addr > line_addr_max)
        return -1;

    int lo = 0;
    int hi = line_entry_count - 1;
    int best = -1;

    while (lo <= hi) {
        int mid = lo + (hi - lo) / 2;

        if (line_entries[mid].addr <= addr) {
            best = mid;
            lo = mid + 1;
        } else {
            hi = mid - 1;
        }
    }

    if (best < 0)
        return -1;

    if (best + 1 < line_entry_count &&
        addr >= line_entries[best + 1].addr)
        return -1;

    if (addr >= line_entries[best].end_addr)
        return -1;

    *file = line_entries[best].file;
    *line = line_entries[best].line;
    return 0;
}

int lookup_line_addr(const char *file, int line, unsigned long *addr)
{
    unsigned long best = 0;
    int found = 0;

    for (int i = 0; i < line_entry_count; i++) {
        if (line_entries[i].line != line)
            continue;

        if (!file_matches(line_entries[i].file, file))
            continue;

        if (!found || line_entries[i].addr < best) {
            best = line_entries[i].addr;
            found = 1;
        }
    }

    if (!found)
        return -1;

    *addr = best;
    return 0;
}

int lookup_next_line(const char *file,
                     int line,
                     int *next_line,
                     unsigned long *addr)
{
    int found_line = -1;
    unsigned long found_addr = 0;

    for (int i = 0; i < line_entry_count; i++) {
        if (!file_matches(line_entries[i].file, file))
            continue;

        if (line_entries[i].line <= line)
            continue;

        if (found_line < 0 ||
            line_entries[i].line < found_line) {
            found_line = line_entries[i].line;
            found_addr = line_entries[i].addr;
        } else if (line_entries[i].line == found_line &&
                   line_entries[i].addr < found_addr) {
            found_addr = line_entries[i].addr;
        }
    }

    if (found_line < 0)
        return -1;

    *next_line = found_line;
    *addr = found_addr;
    return 0;
}

static unsigned long dbg_current_rip(void)
{
    if (!dbg.running)
        return 0;

    struct user_regs_struct regs;

    if (ptrace(PTRACE_GETREGS, dbg.current_tid, 0, &regs) == -1)
        return 0;

    return regs.rip;
}

static const char *type_kind_name(type_kind_t kind)
{
    switch (kind) {
    case TYPE_BASE:    return "base";
    case TYPE_POINTER: return "pointer";
    case TYPE_STRUCT:  return "struct";
    case TYPE_ARRAY:   return "array";
    case TYPE_ALIAS:   return "alias";
    default:           return "unknown";
    }
}

static void print_type_info(uint32_t type_off, int depth)
{
    type_info_t ti;
    uint32_t orig = type_off;
    char indent[32];

    if (depth > 8) {
        printf("%*stype: ...\n", 16, "");
        return;
    }

    memset(indent, ' ', depth * 2);
    indent[depth * 2] = '\0';

    if (type_off == 0 || get_cached_type(type_off, &ti) != 0) {
        printf("%stype: (unknown)\n", indent);
        return;
    }

    resolve_type_alias(&ti, &orig);

    printf("%stype: %s", indent, type_kind_name(ti.kind));

    if (ti.struct_name[0])
        printf(" '%s'", ti.struct_name);

    printf(" (size=%zu", ti.size);

    if (ti.kind == TYPE_BASE) {
        if (ti.encoding == DW_ATE_signed)
            printf(", signed");
        else if (ti.encoding == DW_ATE_unsigned)
            printf(", unsigned");
    }

    if (ti.kind == TYPE_ARRAY && ti.array_count > 0)
        printf(", count=%d", ti.array_count);

    printf(", die=0x%x", orig);
    printf(")\n");

    if (ti.kind == TYPE_POINTER && ti.ref_off)
        print_type_info(ti.ref_off, depth + 1);

    if (ti.kind == TYPE_ARRAY && ti.elem_type_off)
        print_type_info(ti.elem_type_off, depth + 1);

    if (ti.kind == TYPE_STRUCT) {
        for (int i = 0; i < ti.member_count; i++) {
            printf("%s  %s @+%ld\n",
                   indent,
                   ti.members[i].name,
                   ti.members[i].offset);

            if (ti.members[i].type_off)
                print_type_info(ti.members[i].type_off, depth + 1);
        }
    }
}

static void show_var_detail(const var_entry_t *v)
{
    unsigned long lo = v->scope_low;
    unsigned long hi = v->scope_high;

    if (dbg.running) {
        lo = to_runtime_addr(lo);
        hi = to_runtime_addr(hi);
    }

    printf("Variable: %s\n", v->name);
    printf("Scope:    0x%lx - 0x%lx", lo, hi);

    const symbol_t *sym = lookup_function_symbol(lo);

    if (sym)
        printf(" (%s)", sym->name);

    putchar('\n');

    if (v->loc == VAR_FBREG)
        printf("Location: fbreg %ld (rbp%+ld)\n", v->fbreg, v->fbreg);
    else {
        unsigned long addr = v->addr;

        if (dbg.running)
            addr = to_runtime_addr(addr);

        printf("Location: addr 0x%lx\n", addr);
    }

    print_type_info(v->type_off, 1);
}

static void show_all_vars(void)
{
    if (var_count == 0) {
        printf("no debug variables loaded (use run first)\n");
        return;
    }

    printf("Num  Name                 Scope                         Location\n");

    for (int i = 0; i < var_count; i++) {
        const var_entry_t *v = &vars[i];
        unsigned long lo = v->scope_low;
        unsigned long hi = v->scope_high;

        if (dbg.running) {
            lo = to_runtime_addr(lo);
            hi = to_runtime_addr(hi);
        }

        printf("%-4d %-20s 0x%lx-0x%lx ", i + 1, v->name, lo, hi);

        if (v->loc == VAR_FBREG)
            printf("fbreg %ld", v->fbreg);
        else {
            unsigned long addr = v->addr;

            if (dbg.running)
                addr = to_runtime_addr(addr);

            printf("addr 0x%lx", addr);
        }

        putchar('\n');
    }

    printf("%d variable(s)\n", var_count);
}

void show_line_table(const char *file_filter)
{
    if (line_entry_count == 0) {
        printf("no line info loaded (use run first)\n");
        return;
    }

    int shown = 0;

    printf("Address            Line  File\n");

    for (int i = 0; i < line_entry_count; i++) {
        if (file_filter && file_filter[0] &&
            !file_matches(line_entries[i].file, file_filter))
            continue;

        unsigned long addr = line_entries[i].addr;

        if (dbg.running)
            addr = to_runtime_addr(addr);

        printf("0x%-16lx %-5d %s\n",
               addr,
               line_entries[i].line,
               line_entries[i].file);
        shown++;
    }

    if (shown == 0)
        printf("no matching line entries\n");
    else
        printf("%d line entr%s\n", shown, shown == 1 ? "y" : "ies");
}

static void show_location_info(unsigned long addr)
{
    const char *file;
    int line;
    const symbol_t *sym = lookup_function_symbol(addr);
    unsigned long debug_addr = to_debug_addr(addr);

    printf("Address: 0x%lx\n", addr);

    if (sym) {
        printf("Symbol:  %s", sym->name);

        if (debug_addr >= sym->addr)
            printf("+0x%lx", debug_addr - sym->addr);

        putchar('\n');
    }

    if (lookup_line(addr, &file, &line) == 0)
        printf("Line:    %s:%d\n", file, line);

    int in_scope = 0;

    for (int i = 0; i < var_count; i++) {
        if (debug_addr >= vars[i].scope_low &&
            debug_addr < vars[i].scope_high) {
            if (!in_scope) {
                printf("Variables in scope:\n");
                in_scope = 1;
            }

            printf("  %s\n", vars[i].name);
        }
    }

    if (!in_scope)
        printf("Variables in scope: (none)\n");
}

static void dbg_show_var(const char *name)
{
    if (var_count == 0) {
        printf("no debug variables loaded (use run first)\n");
        return;
    }

    unsigned long rip = dbg_current_rip();
    var_entry_t *v = NULL;

    if (rip != 0)
        v = lookup_var(name, rip);

    if (!v) {
        for (int i = 0; i < var_count; i++) {
            if (!strcmp(vars[i].name, name)) {
                v = &vars[i];
                break;
            }
        }
    }

    if (!v) {
        printf("no debug info for variable: %s\n", name);
        return;
    }

    if (rip != 0 &&
        (to_debug_addr(rip) < v->scope_low ||
         to_debug_addr(rip) >= v->scope_high))
        printf("note: not in scope at current pc\n");

    show_var_detail(v);
}

static void dbg_show_line(const char *loc)
{
    char item[256];
    unsigned long addr;
    char *colon;
    char *end;

    strncpy(item, loc, sizeof(item) - 1);
    item[sizeof(item) - 1] = '\0';

    colon = strrchr(item, ':');

    if (colon && colon[1] != '\0') {
        char file[256];
        size_t file_len = colon - item;
        long line_num;

        if (file_len >= sizeof(file)) {
            printf("invalid location: %s\n", loc);
            return;
        }

        memcpy(file, item, file_len);
        file[file_len] = '\0';

        line_num = strtol(colon + 1, &end, 10);

        if (*end == '\0' && line_num > 0) {
            if (lookup_line_addr(file, (int)line_num, &addr) != 0) {
                printf("no line info for %s\n", loc);
                return;
            }

            if (dbg.running)
                addr = to_runtime_addr(addr);

            show_location_info(addr);
            return;
        }
    }

    addr = strtoul(item, &end, 0);

    if (*end == '\0' && end != item) {
        if (dbg.running)
            addr = to_runtime_addr(to_debug_addr(addr));

        show_location_info(addr);
        return;
    }

    const symbol_t *sym = lookup_symbol_entry(item);

    if (!sym) {
        printf("no debug info for: %s\n", loc);
        return;
    }

    addr = sym->addr;

    if (sym->type == STT_FUNC)
        lookup_function_body_addr(sym, &addr);

    if (dbg.running)
        addr = to_runtime_addr(addr);

    show_location_info(addr);
}

static void dbg_show_usage(void)
{
    printf("usage:\n");
    printf("  dbg vars                 list all debug variables\n");
    printf("  dbg var <name>           show variable debug info\n");
    printf("  dbg lines [file]         list line number table\n");
    printf("  dbg line <loc>           show debug info for location\n");
    printf("                           (addr, symbol, or file:line)\n");
}

void dbg_command(const char *args)
{
    char buf[256];

    strncpy(buf, args, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';
    trim_line(buf);
    args = buf;

    while (*args == ' ' || *args == '\t')
        args++;

    if (*args == '\0') {
        dbg_show_usage();
        return;
    }

    if (!strcmp(args, "vars")) {
        show_all_vars();
        return;
    }

    if (!strncmp(args, "var ", 4)) {
        args += 4;

        while (*args == ' ')
            args++;

        if (*args == '\0') {
            printf("usage: dbg var <name>\n");
            return;
        }

        dbg_show_var(args);
        return;
    }

    if (!strcmp(args, "lines")) {
        show_line_table(NULL);
        return;
    }

    if (!strncmp(args, "lines ", 6)) {
        show_line_table(args + 6);
        return;
    }

    if (!strncmp(args, "line ", 5)) {
        args += 5;

        while (*args == ' ')
            args++;

        if (*args == '\0') {
            printf("usage: dbg line <addr|symbol|file:line>\n");
            return;
        }

        dbg_show_line(args);
        return;
    }

    dbg_show_usage();
}

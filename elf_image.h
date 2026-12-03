#ifndef ELF_IMAGE_H
#define ELF_IMAGE_H

#include <gelf.h>

typedef struct {
    int fd;
    Elf *elf;
    GElf_Ehdr header;
} elf_image_t;

/* Owns both handles. Close is safe after any partially failed open. */
int elf_image_open(const char *path, elf_image_t *image);
void elf_image_close(elf_image_t *image);

#endif

#include "elf_image.h"

#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

void elf_image_close(elf_image_t *image)
{
    if (image->elf)
        elf_end(image->elf);
    if (image->fd >= 0)
        close(image->fd);
    image->elf = NULL;
    image->fd = -1;
}

int elf_image_open(const char *path, elf_image_t *image)
{
    *image = (elf_image_t){.fd = -1};
    if (elf_version(EV_CURRENT) == EV_NONE) {
        fprintf(stderr, "libelf initialization failed\n");
        return -1;
    }
    image->fd = open(path, O_RDONLY | O_CLOEXEC);
    if (image->fd < 0) {
        perror("open ELF");
        return -1;
    }
    image->elf = elf_begin(image->fd, ELF_C_READ, NULL);
    if (!image->elf || elf_kind(image->elf) != ELF_K_ELF ||
        !gelf_getehdr(image->elf, &image->header)) {
        fprintf(stderr, "invalid ELF file: %s\n", path);
        elf_image_close(image);
        return -1;
    }
    return 0;
}

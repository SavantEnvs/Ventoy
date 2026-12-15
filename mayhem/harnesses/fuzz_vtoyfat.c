/*
 * libFuzzer harness for `vtoycli fat <img>` and `vtoycli fat -s <img>` (vtoycli/vtoyfat.c):
 * fat_io_lib mounts the FAT12/16/32 image and reads /grub/grub.cfg (version probe) or looks up
 * /EFI/BOOT/grubx64_real.efi (secure-boot probe). The input is the disk image, passed by path to
 * the tool's own entry point, vtoyfat_main.
 */
#include "tmpfile.h"

int vtoyfat_main(int argc, char **argv);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char path[4096];
    fuzz_write_tmp(data, size, path, sizeof(path));
    {
        char *argv1[] = {"vtoyfat", path, NULL};
        char *argv2[] = {"vtoyfat", "-s", path, NULL};
        vtoyfat_main(2, argv1);
        vtoyfat_main(3, argv2);
    }
    unlink(path);
    return 0;
}

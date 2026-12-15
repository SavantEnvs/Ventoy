/*
 * libFuzzer harness for `vtoycli partresize -s <img> 0` and `vtoycli partresize -t <img>`
 * (vtoycli/partresize.c): -s mounts the FAT partition with fat_io_lib read AND write callbacks and
 * swaps the secure-boot EFI files (fl_fopen/fl_fread/fl_remove/fl_fwrite, i.e. fat_write.c);
 * -t checks the disk's GPT. -s rewrites the image, so it runs on the harness's own temp copy.
 */
#include "tmpfile.h"

int partresize_main(int argc, char **argv);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char path[4096];
    fuzz_write_tmp(data, size, path, sizeof(path));
    {
        char *argv1[] = {"partresize", "-t", path, NULL};
        char *argv2[] = {"partresize", "-s", path, "0", NULL};
        partresize_main(3, argv1);
        partresize_main(4, argv2);
    }
    unlink(path);
    return 0;
}

/*
 * libFuzzer harness for `vtoycli gpt -d <img>` and `vtoycli gpt -f <img>` (vtoycli/vtoygpt.c):
 * MBR + GPT header/partition-table dump, and the -f path that patches the VTOYEFI partition
 * attribute in the primary and backup GPT and recomputes the header CRCs over the header length
 * taken from the image. -f rewrites the file, so it runs on the harness's own temp copy.
 */
#include "tmpfile.h"
#include "vtoycli.h"

int vtoygpt_main(int argc, char **argv);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char path[4096];

    /* vtoygpt runs on a whole GPT disk (/dev/sdX), which is never shorter than one VTOY_GPT_INFO
     * (MBR + GPT header + 128 entries, 17 KB); its unchecked read(fd, pMainGptInfo,
     * sizeof(VTOY_GPT_INFO)) relies on that. The input is the start of such a disk: the file is
     * extended with zero bytes to at least that size (like unwritten sectors of a blank disk), so
     * short inputs, which Mayhem generates most, still reach the MBR/GPT parser. */
    fuzz_write_tmp(data, size, path, sizeof(path));
    if (size < sizeof(VTOY_GPT_INFO) && truncate(path, sizeof(VTOY_GPT_INFO)) != 0)
        abort();
    {
        char *argv1[] = {"vtoygpt", "-d", path, NULL};
        char *argv2[] = {"vtoygpt", "-f", path, NULL};
        vtoygpt_main(3, argv1);
        vtoygpt_main(3, argv2);
    }
    unlink(path);
    return 0;
}

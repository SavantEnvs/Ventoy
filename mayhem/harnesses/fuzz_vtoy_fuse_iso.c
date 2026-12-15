/*
 * libFuzzer harness for FUSEISO/vtoy_fuse_iso.c, the helper Ventoy's initrd hooks run as
 * `vtoy_fuse_iso -f <dmsetup table> -m <mnt> [-s name]`: it parses the dmsetup "linear" table that
 * maps ISO sectors to disk sectors (ventoy_parse_dmtable) and serves the ISO through FUSE.
 *
 * The file is #included with main() renamed so the static parser and FUSE callbacks are reachable.
 * The input is the dmsetup table file. fuse_main() would mount a filesystem, so the harness defines
 * it (fuse.h is a type-only stand-in, mayhem/harnesses/fuse_stub/fuse.h) to do what the kernel does
 * after the mount instead: stat the root and the ISO, list the directory, open the ISO read-only
 * and read from it, which runs the sector-mapping code (ventoy_read_iso_sector) over the parsed
 * table. Read-only throughout: -w is never passed.
 */
#define main vtoy_fuse_iso_main
#include "../../FUSEISO/vtoy_fuse_iso.c"
#undef main

#include "tmpfile.h"

static int fill_dir(void *buf, const char *name, const struct stat *st, off_t off)
{
    (void)buf; (void)name; (void)st; (void)off;
    return 0;
}

int fuse_main(int argc, char *argv[], const struct fuse_operations *op, void *user_data)
{
    static char buf[8192];
    struct stat st;
    struct fuse_file_info fi = {0};
    (void)argc; (void)argv; (void)user_data;

    op->getattr("/", &st);
    op->getattr(g_iso_file_name, &st);
    op->readdir("/", NULL, fill_dir, 0, &fi);
    fi.flags = O_RDONLY;
    if (op->open(g_iso_file_name, &fi) == 0) {
        op->read(g_iso_file_name, buf, sizeof(buf), 0, &fi);
        op->read(g_iso_file_name, buf, 1000, 32768 + 300, &fi);
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char path[4096];
    char a0[] = "vtoy_fuse_iso", a1[] = "-f", a3[] = "-m", a4[] = "/nonexistent/mnt";
    char *argv[] = {a0, a1, path, a3, a4, NULL};

    /* main() keeps its state in file-scope globals; reset them to their initial values. */
    verbose = 0;
    g_disk_rw = 0;
    g_disk_fd = -1;
    g_iso_file_size = 0;
    memset(g_mnt_point, 0, sizeof(g_mnt_point));
    memset(g_iso_file_name, 0, sizeof(g_iso_file_name));
    g_disk_entry_list = NULL;
    g_disk_entry_num = 0;
    optind = 1;

    fuzz_write_tmp(data, size, path, sizeof(path));
    vtoy_fuse_iso_main(5, argv);
    unlink(path);
    return 0;
}

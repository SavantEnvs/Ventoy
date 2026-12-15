/*
 * Minimal stand-in for libfuse's <fuse.h>, enough to compile FUSEISO/vtoy_fuse_iso.c on a host
 * without libfuse. Only the types the file names and fuse_main() are declared; fuse_main() itself
 * is defined by the harness (it would mount a filesystem, which a fuzz run must not do).
 */
#ifndef VTOY_FUZZ_FUSE_STUB_H
#define VTOY_FUZZ_FUSE_STUB_H
#include <sys/types.h>
#include <sys/stat.h>
#include <stdint.h>

struct fuse_file_info { int flags; uint64_t fh; };
typedef int (*fuse_fill_dir_t)(void *buf, const char *name, const struct stat *stbuf, off_t off);
struct fuse_operations {
    int (*getattr)(const char *, struct stat *);
    int (*readdir)(const char *, void *, fuse_fill_dir_t, off_t, struct fuse_file_info *);
    int (*open)(const char *, struct fuse_file_info *);
    int (*read)(const char *, char *, size_t, off_t, struct fuse_file_info *);
    int (*write)(const char *, const char *, size_t, off_t, struct fuse_file_info *);
};
int fuse_main(int argc, char *argv[], const struct fuse_operations *op, void *user_data);
#endif

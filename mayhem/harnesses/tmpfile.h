/* Write the fuzz input to a private temp file under $TMPDIR (the CLI entry points take a path). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int fuzz_write_tmp(const uint8_t *data, size_t size, char *path, size_t pathlen)
{
    const char *dir = getenv("TMPDIR");
    int fd;
    if (dir == NULL || dir[0] == 0)
        dir = "/tmp";
    snprintf(path, pathlen, "%s/vtoyfuzz-XXXXXX", dir);
    fd = mkstemp(path);
    if (fd < 0)
        abort();
    while (size > 0) {
        ssize_t n = write(fd, data, size);
        if (n <= 0)
            abort();
        data += n;
        size -= (size_t)n;
    }
    close(fd);
    return 0;
}

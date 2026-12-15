/*
 * libFuzzer harness for `vtoytool vtoykmod -u <major> <minor> <old.ko> <new.ko>`
 * (VtoyTool/vtoykmod.c, vtoykmod_update): ELF32/ELF64 kernel-module section lookup, vermagic
 * rewrite, __versions CRC update and .gnu.linkonce.this_module relocation patching.
 * The input is used as both modules (each in its own temp file; old.ko is rewritten in place),
 * with kernel version 6.3 so the >= 6.3 this_module resize path is reached too.
 */
#include <elf.h>
#include "tmpfile.h"

int vtoykmod_update(int kvMajor, int kvMinor, char *oldko, char *newko);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char oldko[4096], newko[4096];

    /* Precondition from the tool's contract: vtoykmod is only ever pointed at kernel modules
     * (ELF relocatable objects the Ventoy hook scripts pick from the initrd's /lib/modules), and
     * vtoykmod_update reads the ELF header (e_ident[EI_CLASS], e_shoff, ...) before any check. A
     * file too short to hold even an ELF32 header is not a module. */
    if (size < sizeof(Elf32_Ehdr))
        return -1;
    fuzz_write_tmp(data, size, oldko, sizeof(oldko));
    fuzz_write_tmp(data, size, newko, sizeof(newko));
    vtoykmod_update(6, 3, oldko, newko);
    unlink(oldko);
    unlink(newko);
    return 0;
}

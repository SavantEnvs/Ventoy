/*
 * libFuzzer harness for BabyISO (VtoyTool/BabyISO), the ISO9660/Joliet/RockRidge/El Torito parser
 * that `vtoytool vtoydm -i` runs over an ISO image (vtoydm_dump_iso).
 *
 * BabyISO reads the image only through its platform layer (biso_plat_linux.c forwards to the
 * vtoydm_* file callbacks). vtoydm.c implements those over a disk + chunk map; this harness
 * implements them over the fuzz input instead (environment mock, no upstream code replaced), then
 * drives the same public API vtoydm_dump_iso does: BISO_OpenImage + BISO_DumpFileTree, plus the
 * other public dumpers.
 *
 * The fuzz input is the image from sector 16 (BISO_SYSTEM_AREA_SIZE, the first volume descriptor)
 * on; the 32 KB system area in front of it reads as zeros. BabyISO never reads the system area
 * (BISO_OpenImage seeks straight to sector 16), so all of the input is parser data, and inputs
 * shorter than 32 KB, which Mayhem generates most, still reach the volume descriptors. Extent
 * LBAs in the image stay absolute, as on disk.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "biso.h"
#include "biso_list.h"
#include "biso_util.h"
#include "biso_9660.h"

static const uint8_t *g_data;   /* the input: image bytes from offset ISO_SKIP on */
static size_t g_size;           /* virtual image size: ISO_SKIP + input size */
#define ISO_SKIP ((size_t)BISO_SYSTEM_AREA_SIZE)

UINT64 vtoydm_get_file_size(const char *pcFileName)
{
    (void)pcFileName;
    return g_size;
}

BISO_FILE_S *vtoydm_open_file(const char *pcFileName)
{
    BISO_FILE_S *file = calloc(1, sizeof(BISO_FILE_S));
    (void)pcFileName;
    if (file)
        file->FileSize = g_size;
    return file;
}

void vtoydm_close_file(BISO_FILE_S *pstFile)
{
    free(pstFile);
}

INT64 vtoydm_seek_file(BISO_FILE_S *pstFile, INT64 i64Offset, INT iFromWhere)
{
    if (iFromWhere == SEEK_SET)
        pstFile->CurPos = (UINT64)i64Offset;
    return 0;
}

/* Like vtoydm_read_file: always "reads" the full request; bytes past the image end read as 0. */
UINT64 vtoydm_read_file(BISO_FILE_S *pstFile, UINT uiBlkSize, UINT uiBlkNum, VOID *pBuf)
{
    UINT64 len = (UINT64)uiBlkSize * uiBlkNum;
    UINT64 pos = pstFile->CurPos;
    memset(pBuf, 0, len);
    /* Copy the part of [pos, pos+len) that lies in the input window [ISO_SKIP, g_size). */
    if (pos + len > ISO_SKIP && pos < g_size) {
        UINT64 start = pos < ISO_SKIP ? ISO_SKIP : pos;
        UINT64 end = pos + len < g_size ? pos + len : g_size;
        memcpy((uint8_t *)pBuf + (start - pos), g_data + (start - ISO_SKIP), end - start);
    }
    pstFile->CurPos += len;
    return len;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    BISO_READ_S *iso;
    BISO_PARSER_S *parser;
    ULONG ret;

    g_data = data;
    g_size = ISO_SKIP + size;

    iso = BISO_AllocReadHandle();
    if (iso == NULL)
        return 0;

    ret = BISO_OpenImage("input.iso", iso);
    parser = (BISO_PARSER_S *)iso;
    if (ret == BISO_SUCCESS && parser->pstPVD) {
        char label[64] = {0};
        memcpy(label, parser->pstPVD->szVolumeId, 32);
        BISO_DumpFileTree(iso);
        (void)BISO_GetRockRidgeVer(iso);
        (void)BISO_GetJolietLevel(iso);
        (void)BISO_GetBootEntryNum(iso);
    }

    BISO_FreeReadHandle(iso);
    return 0;
}

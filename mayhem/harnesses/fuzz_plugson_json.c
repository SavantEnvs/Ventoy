/*
 * libFuzzer harness for Plugson's JSON parser (Plugson/src/Core/ventoy_json.c), which parses both
 * the on-disk ventoy/ventoy.json plugin config and every POST /vtoy/json request body. Parses the
 * input with vtoy_json_parse_ex (the length-bounded entry the HTTP handler uses), then walks the
 * tree with the typed getters the config loaders use, and frees it.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <ventoy_define.h>
#include <ventoy_util.h>
#include <ventoy_json.h>

/* Globals Plugson's main_linux.c defines; the log path stays empty, so no log file is written. */
char g_log_file[MAX_PATH];
char g_cur_dir[MAX_PATH];
char g_ventoy_dir[MAX_PATH];

static const char *keys[] = {"method", "token", "control", "theme", "menu_alias", "auto_install",
                             "persistence", "injection", "password", "conf_replace", "dud",
                             "image_list", "menu_class", "auto_memdisk", "file", "dir", "path",
                             "alias", "template", "backend", "VTOY_DEFAULT_MENU_MODE", "index"};

/* Mirrors how ventoy_http.c reads a parsed tree: typed getters on an object's member list
 * (members are named), and iteration over array elements (unnamed values). */
static void walk(VTOY_JSON *value, int depth)
{
    VTOY_JSON *node;
    if (value == NULL || depth >= 64)
        return;
    if (value->enDataType == JSON_TYPE_OBJECT) {
        char buf[256];
        int iv;
        uint32_t uv;
        uint64_t u64;
        uint8_t b;
        size_t i;
        for (i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
            (void)vtoy_json_get_string_ex(value->pstChild, keys[i]);
            (void)vtoy_json_get_string(value->pstChild, keys[i], sizeof(buf), buf);
            (void)vtoy_json_get_int(value->pstChild, keys[i], &iv);
            (void)vtoy_json_get_uint(value->pstChild, keys[i], &uv);
            (void)vtoy_json_get_uint64(value->pstChild, keys[i], &u64);
            (void)vtoy_json_get_bool(value->pstChild, keys[i], &b);
        }
    }
    if (value->enDataType == JSON_TYPE_OBJECT || value->enDataType == JSON_TYPE_ARRAY)
        for (node = value->pstChild; node; node = node->pstNext)
            walk(node, depth + 1);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    VTOY_JSON *json;
    char *buf;
    size_t off = 0;

    /* Both callers hand the parser a NUL-terminated buffer: ventoy_load_old_json (ventoy.json,
     * after skipping a UTF-8 BOM, via vtoy_json_parse_ex) and ventoy_json_handler (the POST body,
     * via vtoy_json_parse). Do the same. */
    buf = malloc(size + 1);
    if (buf == NULL)
        return 0;
    memcpy(buf, data, size);
    buf[size] = 0;
    if (size >= 3 && (uint8_t)buf[0] == 0xef && (uint8_t)buf[1] == 0xbb && (uint8_t)buf[2] == 0xbf)
        off = 3;

    json = vtoy_json_create();
    if (json) {
        if (vtoy_json_parse_ex(json, buf + off, (int)(size - off)) == JSON_SUCCESS)
            walk(json, 0);
        vtoy_json_destroy(json);
    }

    json = vtoy_json_create();
    if (json) {
        if (vtoy_json_parse(json, buf) == JSON_SUCCESS)
            walk(json, 0);
        vtoy_json_destroy(json);
    }

    free(buf);
    return 0;
}

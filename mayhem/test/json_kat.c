/* Known-answer test for Plugson's JSON parser: parse a fixed document, print what was read. */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <ventoy_define.h>
#include <ventoy_util.h>
#include <ventoy_json.h>

/* Globals Plugson's main_linux.c defines; the log path stays empty, so no log file is written. */
char g_log_file[MAX_PATH];
char g_cur_dir[MAX_PATH];
char g_ventoy_dir[MAX_PATH];

int main(int argc, char **argv)
{
    char buf[256] = {0};
    int iv = -1;
    uint8_t b = 9;
    VTOY_JSON *json, *node;
    int n = 0;
    const char *doc = argc > 1 ? argv[1] :
        "{ \"method\" : \"save_control\", \"index\" : 42, \"enable\" : true,"
        "  \"control\" : [ {\"VTOY_DEFAULT_MENU_MODE\":\"1\"}, {\"VTOY_FILT_DOT_UNDERSCORE_FILE\":\"0\"} ],"
        "  \"path\" : \"/ISO/\\u4e2d.iso\" }";

    json = vtoy_json_create();
    if (vtoy_json_parse_ex(json, doc, (int)strlen(doc)) != JSON_SUCCESS) {
        printf("parse=failed\n");
        return 1;
    }
    vtoy_json_get_string(json->pstChild, "method", sizeof(buf), buf);
    printf("method=%s\n", buf);
    vtoy_json_get_int(json->pstChild, "index", &iv);
    printf("index=%d\n", iv);
    vtoy_json_get_bool(json->pstChild, "enable", &b);
    printf("enable=%u\n", b);
    for (node = json->pstChild; node; node = node->pstNext)
        if (node->pcName && strcmp(node->pcName, "control") == 0 && node->enDataType == JSON_TYPE_ARRAY) {
            VTOY_JSON *c;
            for (c = node->pstChild; c; c = c->pstNext)
                n++;
        }
    printf("control_items=%d\n", n);
    printf("path=%s\n", vtoy_json_get_string_ex(json->pstChild, "path"));
    vtoy_json_destroy(json);
    return 0;
}

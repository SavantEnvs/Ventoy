/*
 * libFuzzer harness for Plugson's plugin-config logic (Plugson/src/Web/ventoy_http.c): the
 * ventoy.json loader with its per-plugin parsers (ventoy_load_old_json -> ventoy_parse_*), the ~70
 * POST /vtoy/json API handlers (ventoy_json_handler -> ventoy_api_*), and the serializer the
 * write-back thread runs after every change (ventoy_data_real_save_all).
 *
 * The file is #included so its static functions are reachable. Each input is used both ways:
 *   1. as the ventoy.json file on the Ventoy disk, loaded at startup by ventoy_http_start;
 *   2. as a POST /vtoy/json request body, dispatched the way ventoy_request_handler does
 *      (vtoy_json_parse on the NUL-terminated body, then ventoy_json_handler on its members);
 * then the resulting configuration is serialized, as ventoy_http_writeback does.
 * civetweb is replaced by the five mg_* calls the file makes (network mock): replies are formatted
 * and dropped. The write-back thread is not started; the harness runs the serializer itself.
 */
#include "../../Plugson/src/Web/ventoy_http.c"
#include "tmpfile.h"

/* Globals Plugson's main_linux.c defines; the log path stays empty, so no log file is written. */
char g_log_file[MAX_PATH];
char g_cur_dir[MAX_PATH];
char g_ventoy_dir[MAX_PATH];

/* --- civetweb mock ---------------------------------------------------------------------------- */
int mg_printf(struct mg_connection *conn, const char *fmt, ...)
{
    static char reply[JSON_BUF_MAX + 1024];
    va_list ap;
    int n;
    (void)conn;
    va_start(ap, fmt);
    n = vsnprintf(reply, sizeof(reply), fmt, ap);
    va_end(ap);
    return n;
}
const struct mg_request_info *mg_get_request_info(const struct mg_connection *conn) { (void)conn; return NULL; }
int mg_read(struct mg_connection *conn, void *buf, size_t len) { (void)conn; (void)buf; (void)len; return 0; }
struct mg_context *mg_start(const struct mg_callbacks *cb, void *ud, const char **opts) { (void)cb; (void)ud; (void)opts; return NULL; }
void mg_stop(struct mg_context *ctx) { (void)ctx; }

static SYSINFO g_sysinfo_init;

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc; (void)argv;
    ventoy_http_init();           /* allocates the reply/save buffers, inits the API mutex */
    g_sysinfo_init = g_sysinfo;
    return 0;
}

/* Back to the state ventoy_http_start sets up before it loads ventoy.json. The top-level lists of
 * the previous input are freed (their nested path lists are leaked; LeakSanitizer is off). */
static void reset_config(void)
{
    int i;
    g_sysinfo = g_sysinfo_init;
    for (i = 0; i <= bios_max; i++) {
        vtoy_list_free(path_node, g_data_theme[i].filelist);
        vtoy_list_free(path_node, g_data_theme[i].fontslist);
        vtoy_list_free(data_alias_node, g_data_menu_alias[i].list);
        vtoy_list_free(data_tip_node, g_data_menu_tip[i].list);
        vtoy_list_free(data_class_node, g_data_menu_class[i].list);
        vtoy_list_free(path_node, g_data_auto_memdisk[i].list);
        vtoy_list_free(path_node, g_data_image_list[i].list);
        vtoy_list_free(menu_password, g_data_password[i].list);
        vtoy_list_free(conf_replace_node, g_data_conf_replace[i].list);
        vtoy_list_free(injection_node, g_data_injection[i].list);
        vtoy_list_free(dud_node, g_data_dud[i].list);
        vtoy_list_free(auto_install_node, g_data_auto_install[i].list);
        vtoy_list_free(persistence_node, g_data_persistence[i].list);
        ventoy_data_default_control(g_data_control + i);
        ventoy_data_default_theme(g_data_theme + i);
        ventoy_data_default_menu_alias(g_data_menu_alias + i);
        ventoy_data_default_menu_class(g_data_menu_class + i);
        ventoy_data_default_menu_tip(g_data_menu_tip + i);
        ventoy_data_default_auto_install(g_data_auto_install + i);
        ventoy_data_default_persistence(g_data_persistence + i);
        ventoy_data_default_injection(g_data_injection + i);
        ventoy_data_default_conf_replace(g_data_conf_replace + i);
        ventoy_data_default_password(g_data_password + i);
        ventoy_data_default_image_list(g_data_image_list + i);
        ventoy_data_default_auto_memdisk(g_data_auto_memdisk + i);
        ventoy_data_default_dud(g_data_dud + i);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char path[4096];
    char *body;
    VTOY_JSON *json;

    reset_config();

    /* 1: the input as ventoy.json */
    fuzz_write_tmp(data, size, path, sizeof(path));
    ventoy_load_old_json(path);
    unlink(path);

    /* 2: the input as a POST /vtoy/json body (ventoy_request_handler NUL-terminates it) */
    body = malloc(size + 1);
    if (body == NULL)
        return 0;
    memcpy(body, data, size);
    body[size] = 0;
    json = vtoy_json_create();
    if (json && vtoy_json_parse(json, body) == JSON_SUCCESS)
        ventoy_json_handler(NULL, json->pstChild, body);
    vtoy_json_destroy(json);
    free(body);

    /* 3: the write-back serialization of the resulting config */
    ventoy_data_real_save_all(0);
    return 0;
}

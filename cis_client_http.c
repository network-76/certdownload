/*
 * 中文模块说明：HTTPS 通信、URL 白名单强制校验、Base64 与轻量 JSON 辅助实现。
 * 严格遵循 Fail-Closed：未配置白名单或主机未命中白名单时一律拒绝发起网络请求。
 */
#include "cis_cert_client.h"
#include "cis_client_asn1_wapi.h"
#include <ctype.h>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <io.h>
#include <sys/stat.h>
#define strncasecmp _strnicmp
#define strcasecmp _stricmp
#else
#include <errno.h>
#include <fcntl.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>
#endif
#if (!defined(_WIN32) || defined(CIS_CLI_USE_LIBCURL)) && !defined(CIS_CLI_USE_HOST_HTTP)
#include <curl/curl.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* libcurl 动态响应缓冲区 */
typedef struct {
    char *data;
    size_t len;
    size_t cap;
    int overflow;
} http_buf_t;

/* 安全擦除敏感内存缓冲区。 */
void cis_cli_memzero(void *buf, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)buf;
    size_t i;
    if (buf == NULL) return;
    for (i = 0U; i < len; ++i) p[i] = 0U;
}

/* 将字节数组编码为小写十六进制字符串。 */
void cis_cli_hex_lower(const uint8_t *in, size_t len, char *out)
{
    static const char hex[] = "0123456789abcdef";
    size_t i;
    for (i = 0U; i < len; ++i) {
        out[i * 2U] = hex[(in[i] >> 4U) & 0x0FU];
        out[i * 2U + 1U] = hex[in[i] & 0x0FU];
    }
    out[len * 2U] = '\0';
}

/* 标准 Base64 编码（无换行）。 */
int cis_cli_b64_encode(const uint8_t *in, size_t len, char *out, size_t cap)
{
    static const char tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i = 0U, u = 0U;
    if (in == NULL || out == NULL || cap < ((len + 2U) / 3U) * 4U + 1U) return 0;
    while (i < len) {
        uint32_t v = ((uint32_t)in[i] << 16U) |
                     (i + 1U < len ? ((uint32_t)in[i + 1U] << 8U) : 0U) |
                     (i + 2U < len ? (uint32_t)in[i + 2U] : 0U);
        out[u++] = tbl[(v >> 18U) & 63U];
        out[u++] = tbl[(v >> 12U) & 63U];
        out[u++] = (i + 1U < len) ? tbl[(v >> 6U) & 63U] : '=';
        out[u++] = (i + 2U < len) ? tbl[v & 63U] : '=';
        i += 3U;
    }
    out[u] = '\0';
    return 1;
}

/* 单个 Base64 字符解码映射。 */
static int b64_val(unsigned char c)
{
    if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
    if (c >= 'a' && c <= 'z') return (int)(c - 'a') + 26;
    if (c >= '0' && c <= '9') return (int)(c - '0') + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

/* 标准 Base64 解码（自动跳过空白与换行）。 */
int cis_cli_b64_decode(const char *src, uint8_t *out, size_t cap, size_t *out_len)
{
    int v[4];
    size_t o = 0U, k = 0U;
    const char *p = src;
    if (out_len != NULL) *out_len = 0U;
    if (src == NULL || out == NULL || out_len == NULL) return 0;
    while (*p != '\0') {
        unsigned char c = (unsigned char)*p++;
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        if (c == '=') {
            v[k++] = -2;
        } else {
            int d = b64_val(c);
            if (d < 0) return 0;
            v[k++] = d;
        }
        if (k == 4U) {
            if (v[0] < 0 || v[1] < 0 || o >= cap) return 0;
            out[o++] = (uint8_t)((v[0] << 2) | (v[1] >> 4));
            if (v[2] != -2) {
                if (o >= cap) return 0;
                out[o++] = (uint8_t)(((v[1] & 0x0F) << 4) | (v[2] >> 2));
                if (v[3] != -2) {
                    if (o >= cap) return 0;
                    out[o++] = (uint8_t)(((v[2] & 0x03) << 6) | v[3]);
                }
            }
            k = 0U;
        }
    }
    if (k != 0U) return 0;
    *out_len = o;
    return 1;
}

/* 将 DER 字节编码为标准 64 字符折行 PEM（LF 换行，与 OpenSSL/Tongsuo PEM_write_bio 逐字节一致）。 */
int cis_cli_pem_encode(const char *label, const uint8_t *der, size_t der_len,
                       char *out, size_t cap, size_t *out_len)
{
    size_t b64_len = ((der_len + 2U) / 3U) * 4U;
    size_t lines = (b64_len + 63U) / 64U;
    size_t hdr_len, ftr_len, need, pos = 0U, off = 0U;
    char *raw_b64;
    if (out_len != NULL) *out_len = 0U;
    if (label == NULL || label[0] == '\0' || der == NULL || der_len == 0U || out == NULL)
        return 0;
    if (der_len > (SIZE_MAX / 2U)) return 0;
    hdr_len = strlen("-----BEGIN ") + strlen(label) + strlen("-----\n");
    ftr_len = strlen("-----END ") + strlen(label) + strlen("-----\n");
    if (hdr_len > cap || ftr_len > cap - hdr_len || b64_len + lines + 1U > cap - hdr_len - ftr_len)
        return 0;
    need = hdr_len + b64_len + lines + ftr_len + 1U;
    if (need > cap) return 0;
    raw_b64 = (char *)malloc(b64_len + 1U);
    if (raw_b64 == NULL) return 0;
    if (!cis_cli_b64_encode(der, der_len, raw_b64, b64_len + 1U)) {
        cis_cli_memzero(raw_b64, b64_len + 1U);
        free(raw_b64);
        return 0;
    }
    {
        int w = snprintf(out + pos, cap - pos, "-----BEGIN %s-----\n", label);
        if (w <= 0 || (size_t)w >= cap - pos) {
            cis_cli_memzero(raw_b64, b64_len + 1U);
            free(raw_b64);
            return 0;
        }
        pos += (size_t)w;
    }
    while (off < b64_len) {
        size_t chunk = (b64_len - off > 64U) ? 64U : (b64_len - off);
        if (chunk + 1U >= cap - pos) {
            cis_cli_memzero(raw_b64, b64_len + 1U);
            free(raw_b64);
            return 0;
        }
        memcpy(out + pos, raw_b64 + off, chunk);
        pos += chunk;
        out[pos++] = '\n';
        off += chunk;
    }
    {
        int w = snprintf(out + pos, cap - pos, "-----END %s-----\n", label);
        if (w <= 0 || (size_t)w >= cap - pos) {
            cis_cli_memzero(raw_b64, b64_len + 1U);
            free(raw_b64);
            return 0;
        }
        pos += (size_t)w;
    }
    out[pos] = '\0';
    cis_cli_memzero(raw_b64, b64_len + 1U);
    free(raw_b64);
    if (out_len != NULL) *out_len = pos;
    return 1;
}

/* 在 JSON 中定位某键对应的值起点。 */
static const char *json_find_val(const char *json, const char *key)
{
    char pat[80];
    const char *p = json;
    int n = snprintf(pat, sizeof(pat), "\"%s\"", key);
    if (json == NULL || key == NULL || n <= 0 || (size_t)n >= sizeof(pat)) return NULL;
    while ((p = strstr(p, pat)) != NULL) {
        const char *q = p + n;
        while (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n') ++q;
        if (*q == ':') {
            ++q;
            while (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n') ++q;
            return q;
        }
        p += n;
    }
    return NULL;
}

/* 提取扁平 JSON 字符串值。 */
int cis_cli_json_str(const char *json, const char *key, char *out, size_t cap)
{
    const char *p = json_find_val(json, key);
    size_t u = 0U;
    if (out != NULL && cap > 0U) out[0] = '\0';
    if (p == NULL || out == NULL || cap == 0U) return 0;
    if (*p++ != '"') return -1;
    while (*p != '\0' && *p != '"') {
        if (*p == '\\') {
            ++p;
            if (*p == '\0') return -1;
        }
        if (u + 1U >= cap) return -1;
        out[u++] = *p++;
    }
    if (*p != '"') return -1;
    out[u] = '\0';
    return 1;
}

/* 提取扁平 JSON 布尔值。 */
int cis_cli_json_bool(const char *json, const char *key, int *out)
{
    const char *p = json_find_val(json, key);
    if (p == NULL || out == NULL) return 0;
    if (strncmp(p, "true", 4U) == 0) { *out = 1; return 1; }
    if (strncmp(p, "false", 5U) == 0) { *out = 0; return 1; }
    return 0;
}

/* 写入最近错误信息。 */
static void set_err(cis_cli_config_t *cfg, const char *msg)
{
    if (cfg != NULL) (void)snprintf(cfg->last_error, sizeof(cfg->last_error), "%s", msg);
}

/* 校验目标 URL 主机名是否命中配置白名单（严格拒绝 userinfo/@、反斜杠、#、控制字符与非法端口）。 */
cis_cli_err_t cis_cli_check_url_allowlist(cis_cli_config_t *cfg, const char *url)
{
    const char *p, *auth_start, *auth_end, *host_start, *host_end, *port_start = NULL;
    char host[256];
    size_t hlen, i;
    if (cfg == NULL || url == NULL) return CIS_CLI_ERR_ARG;
    if (cfg->allowed_hosts == NULL || cfg->allowed_host_count == 0U) {
        set_err(cfg, "未配置域名白名单，已按 Fail-Closed 策略拒绝请求");
        return CIS_CLI_ERR_ALLOWLIST;
    }
    if (strncasecmp(url, "https://", 8U) != 0) {
        set_err(cfg, "仅允许使用 HTTPS 协议通信");
        return CIS_CLI_ERR_ALLOWLIST;
    }
    /* 全串禁止控制字符、空白、反斜杠与片段符 #（消除不同 HTTP 栈解析歧义）。 */
    for (p = url; *p != '\0'; ++p) {
        unsigned char c = (unsigned char)*p;
        if (c <= 0x20U || c == 0x7FU || c == '\\' || c == '#') {
            set_err(cfg, "目标 URL 包含非法控制字符或歧义分隔符");
            return CIS_CLI_ERR_ALLOWLIST;
        }
    }
    auth_start = url + 8U;
    auth_end = auth_start;
    while (*auth_end != '\0' && *auth_end != '/' && *auth_end != '?') ++auth_end;
    if (auth_end == auth_start) {
        set_err(cfg, "目标主机名为空");
        return CIS_CLI_ERR_ALLOWLIST;
    }
    /* 严禁 authority 中出现 @（阻断 https://allow.com:443@evil.com 欺骗）。 */
    for (p = auth_start; p < auth_end; ++p) {
        if (*p == '@') {
            set_err(cfg, "目标 URL 禁止包含用户信息片段 (@)");
            return CIS_CLI_ERR_ALLOWLIST;
        }
    }
    if (*auth_start == '[') {
        host_start = auth_start + 1U;
        host_end = (const char *)memchr(host_start, ']', (size_t)(auth_end - host_start));
        if (host_end == NULL) {
            set_err(cfg, "IPv6 主机格式非法");
            return CIS_CLI_ERR_ALLOWLIST;
        }
        if (host_end + 1U < auth_end) {
            if (host_end[1] != ':') {
                set_err(cfg, "IPv6 主机后缀格式非法");
                return CIS_CLI_ERR_ALLOWLIST;
            }
            port_start = host_end + 2U;
        }
    } else {
        host_start = auth_start;
        host_end = auth_start;
        while (host_end < auth_end && *host_end != ':') ++host_end;
        if (host_end < auth_end) port_start = host_end + 1U;
    }
    if (port_start != NULL) {
        unsigned long port_val = 0UL;
        if (port_start >= auth_end) {
            set_err(cfg, "目标端口号为空");
            return CIS_CLI_ERR_ALLOWLIST;
        }
        for (p = port_start; p < auth_end; ++p) {
            if (*p < '0' || *p > '9') {
                set_err(cfg, "目标端口号包含非法字符");
                return CIS_CLI_ERR_ALLOWLIST;
            }
            port_val = port_val * 10UL + (unsigned long)(*p - '0');
            if (port_val > 65535UL) {
                set_err(cfg, "目标端口号超出 1~65535 范围");
                return CIS_CLI_ERR_ALLOWLIST;
            }
        }
        if (port_val == 0UL) {
            set_err(cfg, "目标端口号不能为 0");
            return CIS_CLI_ERR_ALLOWLIST;
        }
    }
    hlen = (size_t)(host_end - host_start);
    if (hlen == 0U || hlen >= sizeof(host)) {
        set_err(cfg, "目标主机名非法");
        return CIS_CLI_ERR_ALLOWLIST;
    }
    memcpy(host, host_start, hlen);
    host[hlen] = '\0';
    for (i = 0U; i < cfg->allowed_host_count; ++i) {
        if (cfg->allowed_hosts[i] != NULL &&
            strcasecmp(host, cfg->allowed_hosts[i]) == 0)
            return CIS_CLI_OK;
    }
    set_err(cfg, "目标主机未在允许的白名单内，已拒绝连接");
    return CIS_CLI_ERR_ALLOWLIST;
}

#if (!defined(_WIN32) || defined(CIS_CLI_USE_LIBCURL)) && !defined(CIS_CLI_USE_HOST_HTTP)
/* libcurl 响应写入回调（强制限制最大响应体积防止内存耗尽）。 */
static size_t curl_write_cb(void *ptr, size_t size, size_t nmemb, void *userdata)
{
    http_buf_t *b = (http_buf_t *)userdata;
    size_t add = size * nmemb;
    if (b->len + add + 1U > CIS_CLI_MAX_RESP_BYTES) {
        b->overflow = 1;
        return 0U;
    }
    if (b->len + add + 1U > b->cap) {
        size_t ncap = b->cap == 0U ? 4096U : b->cap * 2U;
        char *nb;
        while (ncap < b->len + add + 1U) ncap *= 2U;
        nb = (char *)realloc(b->data, ncap);
        if (nb == NULL) { b->overflow = 1; return 0U; }
        b->data = nb;
        b->cap = ncap;
    }
    memcpy(b->data + b->len, ptr, add);
    b->len += add;
    b->data[b->len] = '\0';
    return add;
}

/* 发送 HTTPS JSON 请求并读取响应。 */
cis_cli_err_t cis_cli_http_request(
    cis_cli_config_t *cfg,
    const char *method,
    const char *path,
    const char *extra_header,
    const char *json_body,
    char **out_resp,
    size_t *out_len)
{
    char full_url[CIS_CLI_URL_CAP + 256U];
    char auth_hdr[CIS_CLI_TOKEN_CAP + 32U];
    CURL *curl = NULL;
    struct curl_slist *headers = NULL;
    http_buf_t buf = {NULL, 0U, 0U, 0};
    CURLcode cc;
    long code = 0;
    size_t blen;

    if (out_resp != NULL) *out_resp = NULL;
    if (out_len != NULL) *out_len = 0U;
    if (cfg == NULL || method == NULL || path == NULL || path[0] != '/') return CIS_CLI_ERR_ARG;
    if (cis_cli_header_has_crlf(cfg->bearer_token) || cis_cli_header_has_crlf(extra_header)) {
        set_err(cfg, "请求头或令牌包含非法控制字符");
        return CIS_CLI_ERR_ARG;
    }
    blen = strlen(cfg->base_url);
    while (blen > 0U && cfg->base_url[blen - 1U] == '/') --blen;
    {
        int n = snprintf(full_url, sizeof(full_url), "%.*s%s", (int)blen, cfg->base_url, path);
        if (n <= 0 || (size_t)n >= sizeof(full_url)) {
            set_err(cfg, "目标请求 URL 过长");
            return CIS_CLI_ERR_SIZE;
        }
    }
    if (cis_cli_check_url_allowlist(cfg, full_url) != CIS_CLI_OK)
        return CIS_CLI_ERR_ALLOWLIST;

    curl = curl_easy_init();
    if (curl == NULL) { set_err(cfg, "初始化 libcurl 失败"); return CIS_CLI_ERR_HTTP; }

    headers = curl_slist_append(headers, "Accept: application/json");
    if (json_body != NULL) headers = curl_slist_append(headers, "Content-Type: application/json");
    if (cfg->bearer_token[0] != '\0') {
        (void)snprintf(auth_hdr, sizeof(auth_hdr), "Authorization: Bearer %s", cfg->bearer_token);
        headers = curl_slist_append(headers, auth_hdr);
    }
    if (extra_header != NULL && extra_header[0] != '\0')
        headers = curl_slist_append(headers, extra_header);

    curl_easy_setopt(curl, CURLOPT_URL, full_url);
    curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, method);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curl_write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &buf);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, cfg->timeout_seconds > 0 ? cfg->timeout_seconds : 15L);
    curl_easy_setopt(curl, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
    if (cfg->insecure_skip_verify) {
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);
    } else {
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
    }
    if (json_body != NULL) {
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, json_body);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)strlen(json_body));
    }
    cc = curl_easy_perform(curl);
    (void)curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
    cfg->last_http_status = code;
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    cis_cli_memzero(auth_hdr, sizeof(auth_hdr));

    if (cc != CURLE_OK || buf.overflow) {
        free(buf.data);
        set_err(cfg, buf.overflow ? "服务端响应体积超限" : curl_easy_strerror(cc));
        return CIS_CLI_ERR_HTTP;
    }
    if (out_resp != NULL) *out_resp = buf.data;
    else free(buf.data);
    if (out_len != NULL) *out_len = buf.len;
    if (code < 200L || code >= 300L) {
        (void)snprintf(cfg->last_error, sizeof(cfg->last_error),
                       "HTTP %ld: %.180s", code, buf.data != NULL ? buf.data : "");
        return CIS_CLI_ERR_HTTP;
    }
    return CIS_CLI_OK;
}
#endif /* !defined(_WIN32) || defined(CIS_CLI_USE_LIBCURL) */

#ifdef _WIN32
/* 为 Windows 私钥文件构造仅允许当前登录用户 SID 访问的 NTFS 安全描述符。 */
static int build_current_user_only_sd(PSECURITY_DESCRIPTOR *out_sd)
{
    HANDLE h_tok = NULL;
    DWORD need = 0;
    PTOKEN_USER tu = NULL;
    LPWSTR sid_str = NULL;
    wchar_t sddl[256];
    int ok = 0;
    *out_sd = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &h_tok)) return 0;
    (void)GetTokenInformation(h_tok, TokenUser, NULL, 0, &need);
    if (need > 0 && (tu = (PTOKEN_USER)malloc(need)) != NULL &&
        GetTokenInformation(h_tok, TokenUser, tu, need, &need) &&
        ConvertSidToStringSidW(tu->User.Sid, &sid_str) && sid_str != NULL) {
        if (_snwprintf(sddl, sizeof(sddl) / sizeof(sddl[0]), L"D:P(A;;FA;;;%ls)", sid_str) > 0 &&
            ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, out_sd, NULL)) {
            ok = 1;
        }
    }
    if (sid_str != NULL) LocalFree(sid_str);
    free(tu);
    CloseHandle(h_tok);
    return ok;
}
#endif

#ifdef _WIN32
/* Windows 下将 UTF-8 路径转为宽字符并用 _wfopen 打开文件，避免中文路径失败。 */
static FILE *fopen_utf8_win(const char *path, const wchar_t *mode)
{
    int wn = MultiByteToWideChar(CP_UTF8, 0, path, -1, NULL, 0);
    wchar_t *wpath;
    FILE *fp;
    if (wn <= 0) return NULL;
    wpath = (wchar_t *)malloc((size_t)wn * sizeof(wchar_t));
    if (wpath == NULL) return NULL;
    if (MultiByteToWideChar(CP_UTF8, 0, path, -1, wpath, wn) <= 0) {
        free(wpath);
        return NULL;
    }
    fp = _wfopen(wpath, mode);
    free(wpath);
    return fp;
}
#endif

/* 跨平台递归创建目录（Windows 支持 UTF-8 中文路径及多级目录），成功返回 0，失败返回 -1。 */
int cis_cli_ensure_dir_recursive(const char *path)
{
    if (path == NULL || path[0] == '\0') return -1;
#ifdef _WIN32
    int wn = MultiByteToWideChar(CP_UTF8, 0, path, -1, NULL, 0);
    wchar_t *wpath;
    size_t i = 0U, len;
    DWORD attr;
    if (wn <= 0) return -1;
    wpath = (wchar_t *)malloc((size_t)wn * sizeof(wchar_t));
    if (wpath == NULL) return -1;
    if (MultiByteToWideChar(CP_UTF8, 0, path, -1, wpath, wn) <= 0) {
        free(wpath);
        return -1;
    }
    len = wcslen(wpath);
    while (len > 0U && (wpath[len - 1U] == L'\\' || wpath[len - 1U] == L'/')) {
        if (len == 3U && wpath[1] == L':') break;
        wpath[--len] = L'\0';
    }
    if (len >= 2U && wpath[1] == L':') i = 2U;
    else if (len >= 2U && (wpath[0] == L'\\' || wpath[0] == L'/') &&
             (wpath[1] == L'\\' || wpath[1] == L'/')) {
        /* 跳过 UNC 路径前缀 \\server\share */
        int slashes = 0;
        for (i = 2U; i < len && slashes < 2; ++i) {
            if (wpath[i] == L'\\' || wpath[i] == L'/') ++slashes;
        }
    }
    for (; i < len; ++i) {
        if ((wpath[i] == L'\\' || wpath[i] == L'/') && i > 0U) {
            wchar_t saved = wpath[i];
            wpath[i] = L'\0';
            if (wcslen(wpath) > 0U && !(wcslen(wpath) == 2U && wpath[1] == L':')) {
                if (!CreateDirectoryW(wpath, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) {
                    free(wpath);
                    return -1;
                }
            }
            wpath[i] = saved;
        }
    }
    if (!CreateDirectoryW(wpath, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) {
        free(wpath);
        return -1;
    }
    attr = GetFileAttributesW(wpath);
    free(wpath);
    return (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0) ? 0 : -1;
#else
    char buf[1024];
    size_t len, i, base_end = 0U;
    struct stat st;
    int n = snprintf(buf, sizeof(buf), "%s", path);
    if (n <= 0 || (size_t)n >= sizeof(buf)) return -1;
    len = (size_t)n;
    while (len > 1U && buf[len - 1U] == '/') buf[--len] = '\0';
    /* 若目标目录已存在则直接返回，避免 iOS 沙盒下对 /var 等父目录调用 mkdir 触发 EPERM/EACCES。 */
    if (stat(buf, &st) == 0) return S_ISDIR(st.st_mode) ? 0 : -1;
    /* 从右向左定位首个已存在的祖先目录，仅在其下逐级 mkdir。 */
    for (i = len; i > 1U; --i) {
        if (buf[i - 1U] == '/') {
            buf[i - 1U] = '\0';
            if (stat(buf, &st) == 0) {
                if (!S_ISDIR(st.st_mode)) return -1;
                buf[i - 1U] = '/';
                base_end = i;
                break;
            }
            buf[i - 1U] = '/';
        }
    }
    for (i = (base_end > 0U ? base_end : 1U); i < len; ++i) {
        if (buf[i] == '/') {
            buf[i] = '\0';
            if (mkdir(buf, 0700) != 0 && errno != EEXIST) {
                if (!(stat(buf, &st) == 0 && S_ISDIR(st.st_mode))) return -1;
            }
            buf[i] = '/';
        }
    }
    if (mkdir(buf, 0700) != 0 && errno != EEXIST) {
        if (!(stat(buf, &st) == 0 && S_ISDIR(st.st_mode))) return -1;
    }
    return (stat(buf, &st) == 0 && S_ISDIR(st.st_mode)) ? 0 : -1;
#endif
}

/* 安全写入二进制文件（POSIX 使用 O_NOFOLLOW + 0600 原子创建；Windows 写入仅当前用户 SID 的 NTFS ACL）。 */
cis_cli_err_t cis_cli_write_file(const char *path, const uint8_t *data, size_t len, int secret)
{
    if (path == NULL || data == NULL) return CIS_CLI_ERR_ARG;
#ifdef _WIN32
    if (secret) {
        int wn = MultiByteToWideChar(CP_UTF8, 0, path, -1, NULL, 0);
        wchar_t *wpath;
        PSECURITY_DESCRIPTOR sd = NULL;
        SECURITY_ATTRIBUTES sa;
        HANDLE hf;
        DWORD written = 0;
        if (wn <= 0) return CIS_CLI_ERR_IO;
        wpath = (wchar_t *)malloc((size_t)wn * sizeof(wchar_t));
        if (wpath == NULL) return CIS_CLI_ERR_IO;
        if (MultiByteToWideChar(CP_UTF8, 0, path, -1, wpath, wn) <= 0) {
            free(wpath);
            return CIS_CLI_ERR_IO;
        }
        memset(&sa, 0, sizeof(sa));
        sa.nLength = sizeof(sa);
        if (build_current_user_only_sd(&sd)) sa.lpSecurityDescriptor = sd;
        hf = CreateFileW(wpath, GENERIC_WRITE, 0, sd != NULL ? &sa : NULL,
                         CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE && sd != NULL) {
            PACL dacl = NULL;
            BOOL present = FALSE, defaulted = FALSE;
            if (GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) && present && dacl != NULL) {
                (void)SetSecurityInfo(hf, SE_FILE_OBJECT,
                                      DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                      NULL, NULL, dacl, NULL);
            }
        }
        if (sd != NULL) LocalFree(sd);
        free(wpath);
        if (hf == INVALID_HANDLE_VALUE) return CIS_CLI_ERR_IO;
        if (len > 0U && (!WriteFile(hf, data, (DWORD)len, &written, NULL) || (size_t)written != len)) {
            CloseHandle(hf);
            return CIS_CLI_ERR_IO;
        }
        if (!CloseHandle(hf)) return CIS_CLI_ERR_IO;
        return CIS_CLI_OK;
    }
    {
        FILE *fp = fopen_utf8_win(path, L"wb");
        if (fp == NULL) return CIS_CLI_ERR_IO;
        if (len > 0U && fwrite(data, 1U, len, fp) != len) { (void)fclose(fp); return CIS_CLI_ERR_IO; }
        return fclose(fp) == 0 ? CIS_CLI_OK : CIS_CLI_ERR_IO;
    }
#else
    if (secret) {
        int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
        size_t off = 0U;
        if (fd < 0) return CIS_CLI_ERR_IO;
        (void)fchmod(fd, 0600);
        while (off < len) {
            ssize_t w = write(fd, data + off, len - off);
            if (w <= 0) { (void)close(fd); return CIS_CLI_ERR_IO; }
            off += (size_t)w;
        }
        return close(fd) == 0 ? CIS_CLI_OK : CIS_CLI_ERR_IO;
    }
    {
        FILE *fp = fopen(path, "wb");
        if (fp == NULL) return CIS_CLI_ERR_IO;
        if (len > 0U && fwrite(data, 1U, len, fp) != len) { (void)fclose(fp); return CIS_CLI_ERR_IO; }
        return fclose(fp) == 0 ? CIS_CLI_OK : CIS_CLI_ERR_IO;
    }
#endif
}

/* 读取本地二进制文件。 */
cis_cli_err_t cis_cli_read_file(const char *path, uint8_t *out, size_t cap, size_t *out_len)
{
    FILE *fp;
    size_t n;
    if (out_len != NULL) *out_len = 0U;
    if (path == NULL || out == NULL || cap == 0U || out_len == NULL) return CIS_CLI_ERR_ARG;
#ifdef _WIN32
    fp = fopen_utf8_win(path, L"rb");
#else
    fp = fopen(path, "rb");
#endif
    if (fp == NULL) return CIS_CLI_ERR_IO;
    n = fread(out, 1U, cap, fp);
    if (ferror(fp)) { (void)fclose(fp); return CIS_CLI_ERR_IO; }
    (void)fclose(fp);
    *out_len = n;
    return CIS_CLI_OK;
}

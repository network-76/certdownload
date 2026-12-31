/*
 * 中文模块说明：iOS 平台 HTTPS 传输层适配实现。
 * 严格保留 C SDK 白名单 Fail-Closed 校验，再通过线程局部回调委托 Swift URLSession 执行
 * HTTPS 通信（原生支持 App 私有根 CA 信任评估，零第三方 libcurl 依赖）。
 */
#include "cis_cert_client.h"
#include "cis_http_ios.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* 线程局部回调上下文：每次业务调用前绑定、退出解绑，线程安全无泄漏。 */
static _Thread_local cis_ios_http_callback_t g_tls_http_cb = NULL;
static _Thread_local void *g_tls_http_ctx = NULL;

/* 绑定当前线程的 HTTP 回调函数与宿主上下文。 */
void cis_ios_http_bind(cis_ios_http_callback_t cb, void *ctx)
{
    g_tls_http_cb = cb;
    g_tls_http_ctx = ctx;
}

/* 解绑当前线程的 HTTP 回调函数与宿主上下文。 */
void cis_ios_http_unbind(void)
{
    g_tls_http_cb = NULL;
    g_tls_http_ctx = NULL;
}

/* 写入错误提示到配置对象。 */
static void set_http_err(cis_cli_config_t *cfg, const char *msg)
{
    if (cfg != NULL && msg != NULL) {
        (void)snprintf(cfg->last_error, sizeof(cfg->last_error), "%s", msg);
    }
}

/* 实现 C SDK 约定的 cis_cli_http_request 接口：先做白名单校验再委托 Swift URLSession 执行。 */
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
    size_t blen;
    cis_ios_http_result_t res;
    cis_cli_err_t rc = CIS_CLI_ERR_HTTP;

    if (out_resp != NULL) *out_resp = NULL;
    if (out_len != NULL) *out_len = 0U;
    if (cfg == NULL || method == NULL || path == NULL) return CIS_CLI_ERR_ARG;

    blen = strlen(cfg->base_url);
    while (blen > 0U && cfg->base_url[blen - 1U] == '/') --blen;
    (void)snprintf(full_url, sizeof(full_url), "%.*s%s", (int)blen, cfg->base_url, path);

    /* 强制执行域名/IP 白名单 Fail-Closed 校验，绝不绕过。 */
    if (cis_cli_check_url_allowlist(cfg, full_url) != CIS_CLI_OK) {
        return CIS_CLI_ERR_ALLOWLIST;
    }

    if (g_tls_http_cb == NULL) {
        set_http_err(cfg, "iOS HTTP 回调上下文未绑定");
        return CIS_CLI_ERR_HTTP;
    }

    res = g_tls_http_cb(
        g_tls_http_ctx,
        full_url,
        method,
        cfg->bearer_token[0] != '\0' ? cfg->bearer_token : NULL,
        extra_header,
        json_body,
        cfg->insecure_skip_verify ? 1 : 0,
        cfg->timeout_seconds > 0 ? cfg->timeout_seconds : 15L);

    cfg->last_http_status = (long)res.status;

    if (res.error != NULL && res.error[0] != '\0') {
        set_http_err(cfg, res.error);
        goto cleanup;
    }

    if (res.body != NULL) {
        size_t rlen = strlen(res.body);
        if (rlen + 1U > CIS_CLI_MAX_RESP_BYTES) {
            set_http_err(cfg, "服务端响应体积超限");
            goto cleanup;
        }
        if (res.status < 200 || res.status >= 300) {
            (void)snprintf(cfg->last_error, sizeof(cfg->last_error),
                           "HTTP %d: %.180s", res.status, res.body);
        }
        if (out_resp != NULL) {
            char *copy = (char *)malloc(rlen + 1U);
            if (copy == NULL) {
                set_http_err(cfg, "响应缓冲区内存分配失败");
                goto cleanup;
            }
            memcpy(copy, res.body, rlen + 1U);
            *out_resp = copy;
        }
        if (out_len != NULL) *out_len = rlen;
    }

    if (res.status < 200 || res.status >= 300) {
        if (cfg->last_error[0] == '\0') {
            (void)snprintf(cfg->last_error, sizeof(cfg->last_error), "HTTP %d", res.status);
        }
        rc = CIS_CLI_ERR_HTTP;
    } else {
        rc = CIS_CLI_OK;
    }

cleanup:
    if (res.body != NULL) free(res.body);
    if (res.error != NULL) free(res.error);
    return rc;
}


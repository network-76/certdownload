/*
 * 中文模块说明：移动端自动申领（场景 1）、反向扫码上传 P10（场景 2）与凭证兑换（场景 3）实现。
 * 严格遵循：精简 P10 体积 <= 10 KB、不缓存密码明文、私钥以 0600 落盘、下载证书包后验证公私钥配对。
 */
#include "cis_cert_client.h"
#include "cis_client_asn1_wapi.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* 构造带目录分隔符的文件路径。 */
static void join_path(char *out, size_t cap, const char *dir, const char *name)
{
    size_t dlen = strlen(dir);
    while (dlen > 0U && dir[dlen - 1U] == '/') --dlen;
    (void)snprintf(out, cap, "%.*s/%s", (int)dlen, dir, name);
}

/* 将字符串简单转义后写入 JSON 字符串（防引号破坏）。 */
static void json_esc(char *dst, size_t cap, const char *src)
{
    size_t u = 0U;
    if (cap == 0U) return;
    dst[0] = '\0';
    if (src == NULL) return;
    for (; *src != '\0' && u + 3U < cap; ++src) {
        if (*src == '"' || *src == '\\') { dst[u++] = '\\'; dst[u++] = *src; }
        else if ((unsigned char)*src >= 0x20U) { dst[u++] = *src; }
    }
    dst[u] = '\0';
}

/* 初始化客户端默认配置（默认 HTTPS 15 秒超时）。 */
void cis_cli_config_init(cis_cli_config_t *cfg, const char *base_url,
                         const char *const *allowed_hosts, size_t host_count)
{
    if (cfg == NULL) return;
    memset(cfg, 0, sizeof(*cfg));
    if (base_url != NULL)
        (void)snprintf(cfg->base_url, sizeof(cfg->base_url), "%s", base_url);
    cfg->allowed_hosts = allowed_hosts;
    cfg->allowed_host_count = host_count;
    cfg->timeout_seconds = 15L;
}

/* 目录账号密码登录换取短期受限 Bearer 令牌（绝不保存密码或 Cookie）。 */
cis_cli_err_t cis_cli_auth_directory(cis_cli_config_t *cfg, const char *login_name,
                                     const char *password)
{
    char u_esc[256], p_esc[512], body[1024];
    char *resp = NULL;
    cis_cli_err_t rc;
    if (cfg == NULL || login_name == NULL || password == NULL) return CIS_CLI_ERR_ARG;
    json_esc(u_esc, sizeof(u_esc), login_name);
    json_esc(p_esc, sizeof(p_esc), password);
    (void)snprintf(body, sizeof(body), "{\"login_name\":\"%s\",\"password\":\"%s\"}", u_esc, p_esc);
    cis_cli_memzero(p_esc, sizeof(p_esc));
    rc = cis_cli_http_request(cfg, "POST", "/api/v1/auto-enroll/auth", NULL, body, &resp, NULL);
    cis_cli_memzero(body, sizeof(body));
    if (rc != CIS_CLI_OK) { free(resp); return rc; }
    if (cis_cli_json_str(resp, "enroll_token", cfg->bearer_token, sizeof(cfg->bearer_token)) != 1) {
        free(resp);
        (void)snprintf(cfg->last_error, sizeof(cfg->last_error), "响应缺少 enroll_token");
        return CIS_CLI_ERR_PARSE;
    }
    free(resp);
    return CIS_CLI_OK;
}

/* 拉取服务端智能预选清单（原始 JSON 由调用方 free）。 */
cis_cli_err_t cis_cli_fetch_profile(cis_cli_config_t *cfg, char **out_json)
{
    if (cfg == NULL || out_json == NULL) return CIS_CLI_ERR_ARG;
    return cis_cli_http_request(cfg, "GET", "/api/v1/auto-enroll/profile", NULL, NULL, out_json, NULL);
}

/* 在本地生成密钥对、短指纹及精简 P10 DER，并将私钥以 0600 写入目标目录。 */
static cis_cli_err_t prepare_key_and_p10(
    cis_cli_config_t *cfg, cis_cli_suite_t suite, const char *out_dir,
    const char *key_filename, uint8_t *csr_der, size_t csr_cap, size_t *csr_len,
    char out_fp[CIS_CLI_FP_CAP])
{
    uint8_t priv[1024], pub[1024];
    size_t priv_len = 0U, pub_len = 0U;
    char key_path[512];
    cis_cli_err_t rc;
    if (cis_cli_ensure_dir_recursive(out_dir) != 0) {
        int saved_errno = errno;
        (void)snprintf(cfg->last_error, sizeof(cfg->last_error),
                       "创建本地输出目录失败 (errno=%d)", saved_errno);
        return CIS_CLI_ERR_IO;
    }
    rc = cis_cli_gen_keypair(suite, priv, sizeof(priv), &priv_len, pub, sizeof(pub), &pub_len,
                             cfg->last_error, sizeof(cfg->last_error));
    if (rc != CIS_CLI_OK) return rc;
    rc = cis_cli_short_fp_sm3(pub, pub_len, out_fp);
    if (rc == CIS_CLI_OK)
        rc = cis_cli_build_minimal_p10(suite, priv, priv_len, csr_der, csr_cap, csr_len,
                                       cfg->last_error, sizeof(cfg->last_error));
    if (rc == CIS_CLI_OK && *csr_len > CIS_CLI_MAX_P10_BYTES) rc = CIS_CLI_ERR_SIZE;
    if (rc == CIS_CLI_OK) {
        join_path(key_path, sizeof(key_path), out_dir, key_filename);
        rc = cis_cli_write_file(key_path, priv, priv_len, 1);
        if (rc != CIS_CLI_OK) {
            (void)snprintf(cfg->last_error, sizeof(cfg->last_error), "写入本地私钥文件失败");
        }
    }
    cis_cli_memzero(priv, sizeof(priv));
    return rc;
}

/* 场景 1：一键提交自动申领请求（携带 Idempotency-Key）。 */
cis_cli_err_t cis_cli_enroll(cis_cli_config_t *cfg, const cis_cli_enroll_req_t *req,
                             cis_cli_enroll_res_t *out)
{
    uint8_t csr[CIS_CLI_MAX_P10_BYTES];
    size_t csr_len = 0U;
    char csr_b64[14000], idem_hdr[128], tpl_e[128], dev_e[256], cn_e[256], org_e[128], net_e[128];
    char *body = NULL, *resp = NULL;
    cis_cli_err_t rc;
    if (cfg == NULL || req == NULL || out == NULL || req->template_code == NULL ||
        req->idempotency_key == NULL || req->idempotency_key[0] == '\0' || req->out_dir == NULL)
        return CIS_CLI_ERR_ARG;
    if (cis_cli_header_has_crlf(req->idempotency_key) || strlen(req->idempotency_key) > 96U) {
        (void)snprintf(cfg->last_error, sizeof(cfg->last_error), "Idempotency-Key 包含非法字符或过长");
        return CIS_CLI_ERR_ARG;
    }
    memset(out, 0, sizeof(*out));
    rc = prepare_key_and_p10(cfg, req->suite, req->out_dir, "client_key.der",
                             csr, sizeof(csr), &csr_len, out->pubkey_fp);
    if (rc != CIS_CLI_OK) return rc;
    if (!cis_cli_b64_encode(csr, csr_len, csr_b64, sizeof(csr_b64))) return CIS_CLI_ERR_CRYPTO;
    body = (char *)malloc(16384U);
    if (body == NULL) return CIS_CLI_ERR_IO;
    json_esc(tpl_e, sizeof(tpl_e), req->template_code);
    json_esc(dev_e, sizeof(dev_e), req->device_uuid ? req->device_uuid : "");
    json_esc(cn_e, sizeof(cn_e), req->cn ? req->cn : "");
    json_esc(org_e, sizeof(org_e), req->org ? req->org : "");
    json_esc(net_e, sizeof(net_e), req->network_code ? req->network_code : "");
    {
        size_t pos = 0U;
        char extra[512];
        char did_e[140], dname_e[280], dplat_e[64];
        int bn = snprintf(body, 16384U,
            "{\"template_code\":\"%s\",\"protocol_role\":\"%s\",\"certificate_type\":\"%s\","
            "\"device_uuid\":\"%s\",\"network_code\":\"%s\",\"cn\":\"%s\",\"o\":\"%s\","
            "\"validity_days\":%u,\"csr_b64\":\"%s\"",
            tpl_e, req->protocol_role ? req->protocol_role : "REQ",
            req->certificate_type ? req->certificate_type : "PERSONAL",
            dev_e, net_e, cn_e, org_e,
            req->validity_days > 0U ? req->validity_days : 365U, csr_b64);
        int hn = snprintf(idem_hdr, sizeof(idem_hdr), "Idempotency-Key: %s", req->idempotency_key);
        if (bn <= 0 || (size_t)bn >= 16384U - 520U || hn <= 0 || (size_t)hn >= sizeof(idem_hdr)) {
            free(body);
            (void)snprintf(cfg->last_error, sizeof(cfg->last_error), "申领请求体或幂等键过长");
            return CIS_CLI_ERR_SIZE;
        }
        pos = (size_t)bn;
        extra[0] = '\0';
        if (req->client_device_id != NULL && req->client_device_id[0] != '\0') {
            json_esc(did_e, sizeof(did_e), req->client_device_id);
            bn = snprintf(extra, sizeof(extra), ",\"client_device_id\":\"%s\"", did_e);
            if (bn > 0 && (size_t)bn < sizeof(extra) && pos + (size_t)bn < 16383U) {
                memcpy(body + pos, extra, (size_t)bn); pos += (size_t)bn;
            }
        }
        if (req->client_device_name != NULL && req->client_device_name[0] != '\0') {
            json_esc(dname_e, sizeof(dname_e), req->client_device_name);
            bn = snprintf(extra, sizeof(extra), ",\"client_device_name\":\"%s\"", dname_e);
            if (bn > 0 && (size_t)bn < sizeof(extra) && pos + (size_t)bn < 16383U) {
                memcpy(body + pos, extra, (size_t)bn); pos += (size_t)bn;
            }
        }
        if (req->client_platform != NULL && req->client_platform[0] != '\0') {
            json_esc(dplat_e, sizeof(dplat_e), req->client_platform);
            bn = snprintf(extra, sizeof(extra), ",\"client_platform\":\"%s\"", dplat_e);
            if (bn > 0 && (size_t)bn < sizeof(extra) && pos + (size_t)bn < 16383U) {
                memcpy(body + pos, extra, (size_t)bn); pos += (size_t)bn;
            }
        }
        body[pos++] = '}';
        body[pos] = '\0';
    }
    rc = cis_cli_http_request(cfg, "POST", "/api/v1/auto-enroll/apply", idem_hdr, body, &resp, NULL);
    free(body);
    if (rc != CIS_CLI_OK) { free(resp); return rc; }
    (void)cis_cli_json_str(resp, "application_id", out->application_id, sizeof(out->application_id));
    (void)cis_cli_json_str(resp, "state", out->state, sizeof(out->state));
    (void)cis_cli_json_str(resp, "reason_code", out->reason_code, sizeof(out->reason_code));
    (void)cis_cli_json_bool(resp, "replayed", &out->replayed);
    free(resp);
    return out->application_id[0] != '\0' ? CIS_CLI_OK : CIS_CLI_ERR_PARSE;
}

/* 清理本次解包前残留的旧版固定命名证书文件（绝不触碰私钥文件或其他用户文件）。 */
static void cleanup_old_bundle_certs(const char *out_dir, int clear_user)
{
    static const char *const k_single[] = { "as_cert.cer", "as_cert.der" };
    static const char *const k_user[] = { "user_cert.cer", "user_cert.der" };
    static const char *const k_indexed[] = {
        "as_cert_%d.cer", "as_sign_%d.cer", "as_sign_%d.der",
        "as_enc_%d.cer", "as_enc_%d.der",
        "ca_root_%d.cer", "ca_root_%d.der", "ca_int_%d.cer", "ca_int_%d.der"
    };
    char fpath[512], fname[64];
    size_t i;
    int idx;
    if (out_dir == NULL || out_dir[0] == '\0') return;
    if (clear_user) {
        for (i = 0U; i < sizeof(k_user) / sizeof(k_user[0]); ++i) {
            join_path(fpath, sizeof(fpath), out_dir, k_user[i]);
            (void)remove(fpath);
        }
    }
    for (i = 0U; i < sizeof(k_single) / sizeof(k_single[0]); ++i) {
        join_path(fpath, sizeof(fpath), out_dir, k_single[i]);
        (void)remove(fpath);
    }
    for (i = 0U; i < sizeof(k_indexed) / sizeof(k_indexed[0]); ++i) {
        for (idx = 1; idx <= 8; ++idx) {
            (void)snprintf(fname, sizeof(fname), k_indexed[i], idx);
            join_path(fpath, sizeof(fpath), out_dir, fname);
            (void)remove(fpath);
        }
    }
}

/* 遍历 Bundle JSON 的 certificates 数组并将 USER/AS/CA 证书统一以 PEM (.cer) 落盘。
 * 规则：
 *   1. 不论协议，全部输出标准 PEM 格式并存为 .cer 后缀（与 CIS Web 下载一致）；
 *   2. WAPI 1.0 USER 证书且存在匹配本地私钥时，将 SEC1 EC PRIVATE KEY PEM 拼装至末尾。 */
static cis_cli_err_t unpack_bundle_certs(
    cis_cli_config_t *cfg, const char *json, const char *priv_key_path,
    const char *out_dir, int clear_user)
{
    const char *p = strstr(json, "\"certificates\"");
    uint8_t priv[1024], der[16384];
    char *pem_buf = NULL;
    size_t priv_len = 0U, der_len = 0U;
    int user_checked = 0, ca_idx = 0, as_idx = 0, as_single_idx = 0;
    if (p == NULL) return CIS_CLI_ERR_PARSE;
    p = strchr(p, '[');
    if (p == NULL) return CIS_CLI_ERR_PARSE;
    pem_buf = (char *)malloc(32768U);
    if (pem_buf == NULL) return CIS_CLI_ERR_IO;
    cleanup_old_bundle_certs(out_dir, clear_user);
    if (priv_key_path != NULL && priv_key_path[0] != '\0') {
        if (cis_cli_read_file(priv_key_path, priv, sizeof(priv), &priv_len) != CIS_CLI_OK)
            priv_len = 0U;
    }
    while ((p = strchr(p, '{')) != NULL) {
        const char *end = strchr(p, '}');
        char role[24], usage[16], b64[24576], fname[64], fpath[512];
        size_t olen = (end != NULL) ? (size_t)(end - p + 1) : 0U;
        size_t pem_len = 0U;
        int is_secret = 0;
        char *obj;
        if (end == NULL || olen == 0U) break;
        obj = (char *)malloc(olen + 1U);
        if (obj == NULL) {
            cis_cli_memzero(pem_buf, 32768U); free(pem_buf);
            cis_cli_memzero(priv, sizeof(priv));
            return CIS_CLI_ERR_IO;
        }
        memcpy(obj, p, olen);
        obj[olen] = '\0';
        p = end + 1;
        if (cis_cli_json_str(obj, "role", role, sizeof(role)) == 1 &&
            cis_cli_json_str(obj, "cert_der_b64", b64, sizeof(b64)) == 1 &&
            cis_cli_b64_decode(b64, der, sizeof(der), &der_len) &&
            cis_cli_pem_encode("CERTIFICATE", der, der_len, pem_buf, 28672U, &pem_len)) {
            (void)cis_cli_json_str(obj, "usage", usage, sizeof(usage));
            if (strcmp(role, "USER") == 0) {
                if (priv_len > 0U &&
                    cis_cli_verify_cert_matches_key(der, der_len, priv, priv_len) != CIS_CLI_OK) {
                    free(obj);
                    cis_cli_memzero(pem_buf, 32768U); free(pem_buf);
                    cis_cli_memzero(priv, sizeof(priv));
                    (void)snprintf(cfg->last_error, sizeof(cfg->last_error), "业务证书公钥与本地私钥不匹配");
                    return CIS_CLI_ERR_VERIFY;
                }
                user_checked = 1;
                (void)snprintf(fname, sizeof(fname), "user_cert.cer");
                /* WAPI 1.0 用户证书：将 SEC1 EC PRIVATE KEY PEM 拼装至末尾，与 Web「PEM凭证」一致。 */
                if (priv_len > 0U && cis_cli_has_wapi1_oid(der, der_len)) {
                    uint8_t ec_der[128];
                    size_t ec_len = 0U, key_pem_len = 0U;
                    if (cis_cli_build_wapi1_rfc5915_ec_private_der(priv, priv_len, ec_der, sizeof(ec_der), &ec_len) &&
                        cis_cli_pem_encode("EC PRIVATE KEY", ec_der, ec_len,
                                           pem_buf + pem_len, 32768U - pem_len, &key_pem_len)) {
                        pem_len += key_pem_len;
                        is_secret = 1;
                    }
                    cis_cli_memzero(ec_der, sizeof(ec_der));
                }
            } else if (strcmp(role, "AS") == 0) {
                ++as_single_idx;
                if (as_single_idx == 1) (void)snprintf(fname, sizeof(fname), "as_cert.cer");
                else (void)snprintf(fname, sizeof(fname), "as_cert_%d.cer", as_single_idx);
            } else if (strcmp(role, "AS_SIGN") == 0 || strcmp(role, "AS_ENC") == 0) {
                (void)snprintf(fname, sizeof(fname), "as_%s_%d.cer",
                               strcmp(role, "AS_ENC") == 0 ? "enc" : "sign", ++as_idx);
            } else {
                (void)snprintf(fname, sizeof(fname), "ca_%s_%d.cer",
                               strcmp(role, "CA_ROOT") == 0 ? "root" : "int", ++ca_idx);
            }
            join_path(fpath, sizeof(fpath), out_dir, fname);
            (void)cis_cli_write_file(fpath, (const uint8_t *)pem_buf, pem_len, is_secret);
            if (is_secret) cis_cli_memzero(pem_buf, 32768U);
        }
        free(obj);
    }
    cis_cli_memzero(pem_buf, 32768U);
    free(pem_buf);
    cis_cli_memzero(priv, sizeof(priv));
    return user_checked ? CIS_CLI_OK : CIS_CLI_ERR_PARSE;
}

/* 下载证书包 JSON 并落盘解包（bundle_mode 支持 USER_AS/FULL，默认 USER_AS）。 */
cis_cli_err_t cis_cli_download_bundle_ex(
    cis_cli_config_t *cfg, const char *application_id, const char *ticket,
    const char *bundle_mode, const char *priv_key_path, const char *out_dir)
{
    char path[512], bpath[512];
    const char *bmode = (bundle_mode != NULL && bundle_mode[0] != '\0') ? bundle_mode : "USER_AS";
    char *resp = NULL;
    size_t rlen = 0U;
    cis_cli_err_t rc;
    if (cfg == NULL || application_id == NULL || out_dir == NULL) return CIS_CLI_ERR_ARG;
    if (!cis_cli_is_safe_token_param(application_id, 64U) || !cis_cli_is_safe_token_param(bmode, 32U) ||
        (ticket != NULL && ticket[0] != '\0' && !cis_cli_is_safe_token_param(ticket, 256U))) {
        (void)snprintf(cfg->last_error, sizeof(cfg->last_error), "下载证书包参数包含非法字符");
        return CIS_CLI_ERR_ARG;
    }
    if (cis_cli_ensure_dir_recursive(out_dir) != 0) {
        (void)snprintf(cfg->last_error, sizeof(cfg->last_error), "创建证书包输出目录失败");
        return CIS_CLI_ERR_IO;
    }
    {
        int pn = (ticket != NULL && ticket[0] != '\0')
            ? snprintf(path, sizeof(path),
                       "/api/v1/auto-enroll/applications/%s/bundle?bundle_mode=%s&ticket=%s",
                       application_id, bmode, ticket)
            : snprintf(path, sizeof(path),
                       "/api/v1/auto-enroll/applications/%s/bundle?bundle_mode=%s",
                       application_id, bmode);
        if (pn <= 0 || (size_t)pn >= sizeof(path)) {
            (void)snprintf(cfg->last_error, sizeof(cfg->last_error), "下载证书包路径过长");
            return CIS_CLI_ERR_SIZE;
        }
    }
    rc = cis_cli_http_request(cfg, "GET", path, NULL, NULL, &resp, &rlen);
    if (rc != CIS_CLI_OK) { free(resp); return rc; }
    join_path(bpath, sizeof(bpath), out_dir, "bundle.json");
    (void)cis_cli_write_file(bpath, (const uint8_t *)resp, rlen, 0);
    rc = unpack_bundle_certs(cfg, resp, priv_key_path, out_dir, 1);
    free(resp);
    return rc;
}

/* 下载一站式证书包 JSON 并落盘解包（默认 bundle_mode=USER_AS）。 */
cis_cli_err_t cis_cli_download_bundle(
    cis_cli_config_t *cfg, const char *application_id, const char *ticket,
    const char *priv_key_path, const char *out_dir)
{
    return cis_cli_download_bundle_ex(cfg, application_id, ticket, "USER_AS", priv_key_path, out_dir);
}

/* 查询本人已签发证书列表（原始 JSON，由调用方 free）。 */
cis_cli_err_t cis_cli_list_certificates(
    cis_cli_config_t *cfg, const char *state, const char *network_code,
    uint32_t limit, char **out_json)
{
    char path[256];
    const char *st = (state != NULL && state[0] != '\0') ? state : "ACTIVE";
    const char *nc = (network_code != NULL) ? network_code : "";
    uint32_t lim = limit == 0U ? 20U : limit;
    if (cfg == NULL || out_json == NULL) return CIS_CLI_ERR_ARG;
    if (!cis_cli_is_safe_token_param(st, 32U) ||
        (nc[0] != '\0' && !cis_cli_is_safe_token_param(nc, 96U))) {
        (void)snprintf(cfg->last_error, sizeof(cfg->last_error), "查询证书列表参数包含非法字符");
        return CIS_CLI_ERR_ARG;
    }
    {
        int pn = (nc[0] != '\0')
            ? snprintf(path, sizeof(path),
                       "/api/v1/auto-enroll/certificates?state=%s&network_code=%s&limit=%u",
                       st, nc, (unsigned int)lim)
            : snprintf(path, sizeof(path),
                       "/api/v1/auto-enroll/certificates?state=%s&limit=%u",
                       st, (unsigned int)lim);
        if (pn <= 0 || (size_t)pn >= sizeof(path)) return CIS_CLI_ERR_SIZE;
    }
    return cis_cli_http_request(cfg, "GET", path, NULL, NULL, out_json, NULL);
}

/* 单独获取所属授权网络 AS 证书 JSON 并按 role 落盘为 PEM (.cer)（支持指定 protocol_family）。 */
cis_cli_err_t cis_cli_fetch_as_certs_ex(
    cis_cli_config_t *cfg, const char *network_code, const char *protocol_family,
    const char *as_mode, int include_ca, const char *out_dir, char **out_json)
{
    char path[320], jpath[512];
    char *resp = NULL;
    size_t rlen = 0U, used = 0U;
    int wn;
    cis_cli_err_t rc;
    if (cfg == NULL || out_dir == NULL) return CIS_CLI_ERR_ARG;
    if ((network_code != NULL && network_code[0] != '\0' && !cis_cli_is_safe_token_param(network_code, 96U)) ||
        (protocol_family != NULL && protocol_family[0] != '\0' && !cis_cli_is_safe_token_param(protocol_family, 48U)) ||
        (as_mode != NULL && as_mode[0] != '\0' && !cis_cli_is_safe_token_param(as_mode, 32U))) {
        (void)snprintf(cfg->last_error, sizeof(cfg->last_error), "AS 证书查询参数包含非法字符或过长");
        return CIS_CLI_ERR_ARG;
    }
    wn = snprintf(path, sizeof(path),
                  "/api/v1/auto-enroll/as-certificates?include_ca_chain=%s",
                  include_ca ? "true" : "false");
    if (wn <= 0 || (size_t)wn >= sizeof(path)) return CIS_CLI_ERR_SIZE;
    used = (size_t)wn;
    if (network_code != NULL && network_code[0] != '\0') {
        wn = snprintf(path + used, sizeof(path) - used, "&network_code=%s", network_code);
        if (wn <= 0 || (size_t)wn >= sizeof(path) - used) return CIS_CLI_ERR_SIZE;
        used += (size_t)wn;
    }
    if (protocol_family != NULL && protocol_family[0] != '\0') {
        wn = snprintf(path + used, sizeof(path) - used, "&protocol_family=%s", protocol_family);
        if (wn <= 0 || (size_t)wn >= sizeof(path) - used) return CIS_CLI_ERR_SIZE;
        used += (size_t)wn;
    }
    if (as_mode != NULL && as_mode[0] != '\0') {
        wn = snprintf(path + used, sizeof(path) - used, "&as_mode=%s", as_mode);
        if (wn <= 0 || (size_t)wn >= sizeof(path) - used) return CIS_CLI_ERR_SIZE;
    }
    rc = cis_cli_http_request(cfg, "GET", path, NULL, NULL, &resp, &rlen);
    if (rc != CIS_CLI_OK) { free(resp); return rc; }
    if (cis_cli_ensure_dir_recursive(out_dir) != 0) {
        free(resp);
        (void)snprintf(cfg->last_error, sizeof(cfg->last_error), "创建 AS 证书输出目录失败");
        return CIS_CLI_ERR_IO;
    }
    join_path(jpath, sizeof(jpath), out_dir, "as_certs.json");
    (void)cis_cli_write_file(jpath, (const uint8_t *)resp, rlen, 0);
    /* 复用解包逻辑提取 AS/CA 证书（不强制要求存在 USER 证书，且不清理 USER 证书）。 */
    (void)unpack_bundle_certs(cfg, resp, NULL, out_dir, 0);
    if (out_json != NULL) *out_json = resp;
    else free(resp);
    return CIS_CLI_OK;
}

/* 单独获取所属授权网络 AS 证书 JSON 并按 role 落盘（兼容旧签名，默认 protocol_family）。 */
cis_cli_err_t cis_cli_fetch_as_certs(
    cis_cli_config_t *cfg, const char *network_code, const char *as_mode,
    int include_ca, const char *out_dir, char **out_json)
{
    return cis_cli_fetch_as_certs_ex(cfg, network_code, NULL, as_mode, include_ca, out_dir, out_json);
}

/* 场景 2：查询扫码上传会话元信息（原始 JSON 由调用方 free）。 */
cis_cli_err_t cis_cli_get_scan_meta(
    cis_cli_config_t *cfg, const char *upload_token, char **out_json)
{
    char path[256];
    int pn;
    if (cfg == NULL || upload_token == NULL || upload_token[0] == '\0' || out_json == NULL)
        return CIS_CLI_ERR_ARG;
    if (!cis_cli_is_safe_token_param(upload_token, 128U)) return CIS_CLI_ERR_ARG;
    pn = snprintf(path, sizeof(path), "/api/v1/public/p10-upload/%s", upload_token);
    if (pn <= 0 || (size_t)pn >= sizeof(path)) return CIS_CLI_ERR_SIZE;
    return cis_cli_http_request(cfg, "GET", path, NULL, NULL, out_json, NULL);
}

/* 场景 2：PC 扫码上传精简 P10（返回 8 位短指纹与 download_ticket）。 */
cis_cli_err_t cis_cli_scan_p10_upload(
    cis_cli_config_t *cfg, const char *upload_token, cis_cli_suite_t suite,
    const char *out_dir, cis_cli_scan_p10_res_t *out)
{
    uint8_t csr[CIS_CLI_MAX_P10_BYTES];
    size_t csr_len = 0U;
    char csr_b64[14000], path[256];
    char *body = NULL, *resp = NULL;
    int pn, bn;
    cis_cli_err_t rc;
    if (cfg == NULL || upload_token == NULL || out_dir == NULL || out == NULL)
        return CIS_CLI_ERR_ARG;
    if (!cis_cli_is_safe_token_param(upload_token, 128U)) return CIS_CLI_ERR_ARG;
    memset(out, 0, sizeof(*out));
    rc = prepare_key_and_p10(cfg, suite, out_dir, "scan_p10_key.der",
                             csr, sizeof(csr), &csr_len, out->pubkey_fp);
    if (rc != CIS_CLI_OK) return rc;
    if (!cis_cli_b64_encode(csr, csr_len, csr_b64, sizeof(csr_b64))) return CIS_CLI_ERR_CRYPTO;
    body = (char *)malloc(16384U);
    if (body == NULL) return CIS_CLI_ERR_IO;
    bn = snprintf(body, 16384U, "{\"p10_b64\":\"%s\"}", csr_b64);
    pn = snprintf(path, sizeof(path), "/api/v1/public/p10-upload/%s", upload_token);
    if (bn <= 0 || (size_t)bn >= 16384U || pn <= 0 || (size_t)pn >= sizeof(path)) {
        free(body);
        return CIS_CLI_ERR_SIZE;
    }
    rc = cis_cli_http_request(cfg, "POST", path, NULL, body, &resp, NULL);
    free(body);
    if (rc != CIS_CLI_OK) { free(resp); return rc; }
    (void)cis_cli_json_str(resp, "voucher_id", out->voucher_id, sizeof(out->voucher_id));
    (void)cis_cli_json_str(resp, "state", out->state, sizeof(out->state));
    (void)cis_cli_json_str(resp, "pubkey_fingerprint", out->pubkey_fp, sizeof(out->pubkey_fp));
    (void)cis_cli_json_str(resp, "download_ticket", out->download_ticket, sizeof(out->download_ticket));
    free(resp);
    return CIS_CLI_OK;
}

/* 场景 2：凭 download_ticket 轮询扫码上传 P10 签发状态（原始 JSON 由调用方 free）。 */
cis_cli_err_t cis_cli_poll_scan_result(
    cis_cli_config_t *cfg, const char *upload_token, const char *ticket, char **out_json)
{
    char path[512];
    int pn;
    if (cfg == NULL || upload_token == NULL || ticket == NULL || out_json == NULL)
        return CIS_CLI_ERR_ARG;
    if (!cis_cli_is_safe_token_param(upload_token, 128U) || !cis_cli_is_safe_token_param(ticket, 256U))
        return CIS_CLI_ERR_ARG;
    pn = snprintf(path, sizeof(path), "/api/v1/public/p10-upload/%s/result?ticket=%s",
                  upload_token, ticket);
    if (pn <= 0 || (size_t)pn >= sizeof(path)) return CIS_CLI_ERR_SIZE;
    return cis_cli_http_request(cfg, "GET", path, NULL, NULL, out_json, NULL);
}

/* 场景 3：查询访客/测试凭证元信息（原始 JSON 由调用方 free）。 */
cis_cli_err_t cis_cli_get_voucher_meta(
    cis_cli_config_t *cfg, const char *voucher_token, char **out_json)
{
    char path[256];
    int pn;
    if (cfg == NULL || voucher_token == NULL || voucher_token[0] == '\0' || out_json == NULL)
        return CIS_CLI_ERR_ARG;
    if (!cis_cli_is_safe_token_param(voucher_token, 128U)) return CIS_CLI_ERR_ARG;
    pn = snprintf(path, sizeof(path), "/api/v1/public/vouchers/%s", voucher_token);
    if (pn <= 0 || (size_t)pn >= sizeof(path)) return CIS_CLI_ERR_SIZE;
    return cis_cli_http_request(cfg, "GET", path, NULL, NULL, out_json, NULL);
}

/* 场景 3：访客领证凭证或测试设备配网码兑换（支持 redeem-csr 与 redeem-p12 双模式）。 */
cis_cli_err_t cis_cli_redeem_voucher(
    cis_cli_config_t *cfg, const cis_cli_redeem_req_t *req, cis_cli_redeem_res_t *out)
{
    uint8_t csr[CIS_CLI_MAX_P10_BYTES];
    size_t csr_len = 0U;
    char csr_b64[14000], path[256], code_e[64], l4_e[16], pw_e[256];
    char *body = NULL, *resp = NULL;
    int pn, bn;
    cis_cli_err_t rc;
    if (cfg == NULL || req == NULL || out == NULL || req->voucher_token == NULL ||
        req->verify_code == NULL || req->out_dir == NULL)
        return CIS_CLI_ERR_ARG;
    if (!cis_cli_is_safe_token_param(req->voucher_token, 128U)) return CIS_CLI_ERR_ARG;
    memset(out, 0, sizeof(*out));
    body = (char *)malloc(16384U);
    if (body == NULL) return CIS_CLI_ERR_IO;
    json_esc(code_e, sizeof(code_e), req->verify_code);
    json_esc(l4_e, sizeof(l4_e), req->phone_last4 ? req->phone_last4 : "");
    if (req->use_p12_mode) {
        if (req->p12_passphrase == NULL || req->p12_passphrase[0] == '\0') {
            free(body); return CIS_CLI_ERR_ARG;
        }
        json_esc(pw_e, sizeof(pw_e), req->p12_passphrase);
        bn = snprintf(body, 16384U,
            "{\"verify_code\":\"%s\",\"phone_last4\":\"%s\",\"p12_passphrase\":\"%s\"}",
            code_e, l4_e, pw_e);
        cis_cli_memzero(pw_e, sizeof(pw_e));
        pn = snprintf(path, sizeof(path), "/api/v1/public/vouchers/%s/redeem-p12", req->voucher_token);
    } else {
        rc = prepare_key_and_p10(cfg, req->suite, req->out_dir, "voucher_key.der",
                                 csr, sizeof(csr), &csr_len, out->pubkey_fp);
        if (rc != CIS_CLI_OK) { free(body); return rc; }
        if (!cis_cli_b64_encode(csr, csr_len, csr_b64, sizeof(csr_b64))) {
            free(body); return CIS_CLI_ERR_CRYPTO;
        }
        bn = snprintf(body, 16384U,
            "{\"verify_code\":\"%s\",\"phone_last4\":\"%s\",\"p10_b64\":\"%s\"}",
            code_e, l4_e, csr_b64);
        pn = snprintf(path, sizeof(path), "/api/v1/public/vouchers/%s/redeem-csr", req->voucher_token);
    }
    if (bn <= 0 || (size_t)bn >= 16384U || pn <= 0 || (size_t)pn >= sizeof(path)) {
        cis_cli_memzero(body, 16384U);
        free(body);
        return CIS_CLI_ERR_SIZE;
    }
    rc = cis_cli_http_request(cfg, "POST", path, NULL, body, &resp, NULL);
    cis_cli_memzero(body, 16384U);
    free(body);
    if (rc != CIS_CLI_OK) { free(resp); return rc; }
    (void)cis_cli_json_str(resp, "voucher_id", out->voucher_id, sizeof(out->voucher_id));
    (void)cis_cli_json_str(resp, "application_id", out->application_id, sizeof(out->application_id));
    (void)cis_cli_json_str(resp, "state", out->state, sizeof(out->state));
    (void)cis_cli_json_str(resp, "delivery_mode", out->delivery_mode, sizeof(out->delivery_mode));
    (void)cis_cli_json_str(resp, "download_ticket", out->download_ticket, sizeof(out->download_ticket));
    /* 若托管 P12 响应内嵌 p12_b64，解码后以受控权限落盘为 voucher_cert.p12。 */
    if (req->use_p12_mode) {
        char *p12_b64 = (char *)malloc(65536U);
        uint8_t *p12_raw = (uint8_t *)malloc(49152U);
        size_t p12_len = 0U;
        if (p12_b64 != NULL && p12_raw != NULL &&
            cis_cli_json_str(resp, "p12_b64", p12_b64, 65536U) == 1 &&
            cis_cli_b64_decode(p12_b64, p12_raw, 49152U, &p12_len) && p12_len > 0U) {
            char p12_path[512];
            (void)cis_cli_ensure_dir_recursive(req->out_dir);
            join_path(p12_path, sizeof(p12_path), req->out_dir, "voucher_cert.p12");
            (void)cis_cli_write_file(p12_path, p12_raw, p12_len, 1);
        }
        if (p12_raw != NULL) { cis_cli_memzero(p12_raw, 49152U); free(p12_raw); }
        if (p12_b64 != NULL) { cis_cli_memzero(p12_b64, 65536U); free(p12_b64); }
    }
    free(resp);
    return out->application_id[0] != '\0' ? CIS_CLI_OK : CIS_CLI_ERR_PARSE;
}

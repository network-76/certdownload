/*
 * 中文模块说明：证书更新（REKEY）与续期（RENEW）Challenge-Response 协议客户端实现。
 * 严格按字节级格式拼接签名原文：
 *   REKEY: "CIS-REKEY-V1|<old_cert_id>|<nonce>|<sm3_hex(p10_der)>"
 *   RENEW: "CIS-RENEW-V1|<old_cert_id>|<nonce>"
 *   ACK:   "CIS-ACK-V1|<old_cert_id>|<new_cert_id>|<challenge_id>"
 * REKEY 阶段在临时槽位生成新密钥并在 ack 成功后可选安全擦除旧签名私钥（绝不误删加密私钥）。
 */
#include "cis_cert_client.h"
#include "cis_client_asn1_wapi.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* 由服务端下发的 algorithm_suite 字符串解析客户端密码套件枚举。 */
static cis_cli_suite_t parse_suite(const char *alg_suite)
{
    if (alg_suite != NULL && strcmp(alg_suite, "WAPI_ECDSA192_SHA256") == 0)
        return CIS_CLI_SUITE_WAPI192;
    return CIS_CLI_SUITE_SM2;
}

/* 拼接目录与文件名（带截断校验）。 */
static int join_p(char *out, size_t cap, const char *dir, const char *name)
{
    size_t dlen = strlen(dir);
    int n;
    while (dlen > 0U && dir[dlen - 1U] == '/') --dlen;
    n = snprintf(out, cap, "%.*s/%s", (int)dlen, dir, name);
    return n > 0 && (size_t)n < cap;
}

/* 将字符串简单转义后写入 JSON 字符串（防引号破坏与控制字符注入）。 */
static void rn_json_esc(char *dst, size_t cap, const char *src)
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

/* 拼接换证 Challenge JSON 请求体，仅当终端来源字段非空时追加。 */
static void rn_build_challenge_json(
    char *body, size_t cap, const cis_cli_renew_req_t *req)
{
    size_t pos = 0U;
    int n = snprintf(body, cap, "{\"certificate_id\":\"%s\"", req->certificate_id);
    char esc[280], seg[340];
    if (n <= 0 || (size_t)n >= cap) return;
    pos = (size_t)n;
    if (req->client_device_id != NULL && req->client_device_id[0] != '\0') {
        rn_json_esc(esc, sizeof(esc), req->client_device_id);
        n = snprintf(seg, sizeof(seg), ",\"client_device_id\":\"%s\"", esc);
        if (n > 0 && (size_t)n < sizeof(seg) && pos + (size_t)n + 2U < cap) {
            memcpy(body + pos, seg, (size_t)n); pos += (size_t)n;
        }
    }
    if (req->client_device_name != NULL && req->client_device_name[0] != '\0') {
        rn_json_esc(esc, sizeof(esc), req->client_device_name);
        n = snprintf(seg, sizeof(seg), ",\"client_device_name\":\"%s\"", esc);
        if (n > 0 && (size_t)n < sizeof(seg) && pos + (size_t)n + 2U < cap) {
            memcpy(body + pos, seg, (size_t)n); pos += (size_t)n;
        }
    }
    if (req->client_platform != NULL && req->client_platform[0] != '\0') {
        rn_json_esc(esc, sizeof(esc), req->client_platform);
        n = snprintf(seg, sizeof(seg), ",\"client_platform\":\"%s\"", esc);
        if (n > 0 && (size_t)n < sizeof(seg) && pos + (size_t)n + 2U < cap) {
            memcpy(body + pos, seg, (size_t)n); pos += (size_t)n;
        }
    }
    if (pos + 2U <= cap) { body[pos++] = '}'; body[pos] = '\0'; }
}

/* 执行完整 Challenge -> Submit -> Ack 三步换证/续期协议。 */
cis_cli_err_t cis_cli_renew_certificate(
    cis_cli_config_t *cfg,
    const cis_cli_renew_req_t *req,
    cis_cli_renew_res_t *out)
{
    uint8_t old_priv[1024], new_priv[1024], new_pub[1024], p10[CIS_CLI_MAX_P10_BYTES];
    uint8_t sig[256], p10_dig[32];
    size_t old_priv_len = 0U, new_priv_len = 0U, new_pub_len = 0U, p10_len = 0U, sig_len = 0U;
    char nonce[128], alg_suite[CIS_CLI_SUITE_CAP], p10_hex[65];
    char sign_msg[512], sig_b64[512], p10_b64[14000], new_key_path[512];
    char *body = NULL, *resp = NULL;
    cis_cli_suite_t suite;
    int is_rekey = 0;
    cis_cli_err_t rc;

    if (cfg == NULL || req == NULL || out == NULL ||
        req->certificate_id == NULL || req->old_key_path == NULL || req->out_dir == NULL)
        return CIS_CLI_ERR_ARG;
    if (!cis_cli_is_safe_token_param(req->certificate_id, 64U)) {
        (void)snprintf(cfg->last_error, sizeof(cfg->last_error), "证书编号包含非法字符");
        return CIS_CLI_ERR_ARG;
    }
    memset(out, 0, sizeof(*out));
    memset(new_priv, 0, sizeof(new_priv));
    if (cis_cli_ensure_dir_recursive(req->out_dir) != 0) {
        (void)snprintf(cfg->last_error, sizeof(cfg->last_error), "创建换证工作目录失败");
        return CIS_CLI_ERR_IO;
    }

    rc = cis_cli_read_file(req->old_key_path, old_priv, sizeof(old_priv), &old_priv_len);
    if (rc != CIS_CLI_OK || old_priv_len == 0U) {
        (void)snprintf(cfg->last_error, sizeof(cfg->last_error), "读取旧私钥文件失败");
        return CIS_CLI_ERR_IO;
    }

    /* 步骤 1：向服务端申请换证 Challenge（由服务端策略决定 REKEY 或 RENEW） */
    body = (char *)malloc(16384U);
    if (body == NULL) { cis_cli_memzero(old_priv, sizeof(old_priv)); return CIS_CLI_ERR_IO; }
    rn_build_challenge_json(body, 16384U, req);
    rc = cis_cli_http_request(cfg, "POST", "/api/v1/auto-enroll/renewal/challenge",
                              NULL, body, &resp, NULL);
    if (rc != CIS_CLI_OK) goto cleanup;
    if (cis_cli_json_str(resp, "challenge_id", out->challenge_id, sizeof(out->challenge_id)) != 1 ||
        cis_cli_json_str(resp, "old_certificate_id", out->old_certificate_id, sizeof(out->old_certificate_id)) != 1 ||
        cis_cli_json_str(resp, "action", out->action, sizeof(out->action)) != 1 ||
        cis_cli_json_str(resp, "nonce", nonce, sizeof(nonce)) != 1) {
        rc = CIS_CLI_ERR_PARSE;
        goto cleanup;
    }
    (void)cis_cli_json_str(resp, "algorithm_suite", alg_suite, sizeof(alg_suite));
    free(resp); resp = NULL;
    suite = parse_suite(alg_suite);
    is_rekey = (strcmp(out->action, "REKEY") == 0);

    /* 步骤 2：按服务端决策分支准备签名原文并调用旧私钥签章 */
    if (is_rekey) {
        rc = cis_cli_gen_keypair(suite, new_priv, sizeof(new_priv), &new_priv_len,
                                 new_pub, sizeof(new_pub), &new_pub_len,
                                 cfg->last_error, sizeof(cfg->last_error));
        if (rc == CIS_CLI_OK)
            rc = cis_cli_build_minimal_p10(suite, new_priv, new_priv_len, p10, sizeof(p10),
                                           &p10_len, cfg->last_error, sizeof(cfg->last_error));
        if (rc == CIS_CLI_OK) rc = cis_cli_digest_sm3(p10, p10_len, p10_dig);
        if (rc != CIS_CLI_OK) goto cleanup;
        cis_cli_hex_lower(p10_dig, 32U, p10_hex);
        (void)snprintf(sign_msg, sizeof(sign_msg), "CIS-REKEY-V1|%s|%s|%s",
                       out->old_certificate_id, nonce, p10_hex);
        if (!cis_cli_b64_encode(p10, p10_len, p10_b64, sizeof(p10_b64))) {
            rc = CIS_CLI_ERR_CRYPTO; goto cleanup;
        }
    } else {
        (void)snprintf(sign_msg, sizeof(sign_msg), "CIS-RENEW-V1|%s|%s",
                       out->old_certificate_id, nonce);
        p10_b64[0] = '\0';
    }

    rc = cis_cli_sign_message(suite, old_priv, old_priv_len,
                              (const uint8_t *)sign_msg, strlen(sign_msg),
                              sig, sizeof(sig), &sig_len,
                              cfg->last_error, sizeof(cfg->last_error));
    if (rc != CIS_CLI_OK) goto cleanup;
    if (!cis_cli_b64_encode(sig, sig_len, sig_b64, sizeof(sig_b64))) {
        rc = CIS_CLI_ERR_CRYPTO; goto cleanup;
    }

    if (is_rekey) {
        (void)snprintf(body, 16384U,
            "{\"challenge_id\":\"%s\",\"nonce\":\"%s\",\"p10_b64\":\"%s\",\"signature_b64\":\"%s\"}",
            out->challenge_id, nonce, p10_b64, sig_b64);
    } else {
        (void)snprintf(body, 16384U,
            "{\"challenge_id\":\"%s\",\"nonce\":\"%s\",\"signature_b64\":\"%s\"}",
            out->challenge_id, nonce, sig_b64);
    }
    rc = cis_cli_http_request(cfg, "POST", "/api/v1/auto-enroll/renewal/submit",
                              NULL, body, &resp, NULL);
    if (rc != CIS_CLI_OK) goto cleanup;
    if (cis_cli_json_str(resp, "new_certificate_id", out->new_certificate_id,
                         sizeof(out->new_certificate_id)) != 1) {
        rc = CIS_CLI_ERR_PARSE;
        goto cleanup;
    }
    free(resp); resp = NULL;

    /* 步骤 3：REKEY 时先将新私钥落盘至临时槽位，并用新私钥签署 CIS-ACK-V1 回执 */
    if (is_rekey) {
        if (!join_p(new_key_path, sizeof(new_key_path), req->out_dir, "renewed_key.der")) {
            rc = CIS_CLI_ERR_SIZE; goto cleanup;
        }
        rc = cis_cli_write_file(new_key_path, new_priv, new_priv_len, 1);
        if (rc != CIS_CLI_OK) goto cleanup;
    }
    (void)snprintf(sign_msg, sizeof(sign_msg), "CIS-ACK-V1|%s|%s|%s",
                   out->old_certificate_id, out->new_certificate_id, out->challenge_id);
    rc = cis_cli_sign_message(suite, is_rekey ? new_priv : old_priv,
                              is_rekey ? new_priv_len : old_priv_len,
                              (const uint8_t *)sign_msg, strlen(sign_msg),
                              sig, sizeof(sig), &sig_len,
                              cfg->last_error, sizeof(cfg->last_error));
    if (rc != CIS_CLI_OK) goto cleanup;
    if (!cis_cli_b64_encode(sig, sig_len, sig_b64, sizeof(sig_b64))) {
        rc = CIS_CLI_ERR_CRYPTO; goto cleanup;
    }
    (void)snprintf(body, 16384U,
        "{\"challenge_id\":\"%s\",\"new_certificate_id\":\"%s\",\"signature_b64\":\"%s\"}",
        out->challenge_id, out->new_certificate_id, sig_b64);
    rc = cis_cli_http_request(cfg, "POST", "/api/v1/auto-enroll/renewal/ack",
                              NULL, body, &resp, NULL);
    if (rc != CIS_CLI_OK) goto cleanup;
    (void)cis_cli_json_str(resp, "old_cert_disposition", out->old_cert_disposition,
                           sizeof(out->old_cert_disposition));
    (void)cis_cli_json_bool(resp, "old_cert_revoked", &out->old_cert_revoked);

    /* 仅在 REKEY 且 ack 成功后按需安全擦除旧签名私钥（保留加密私钥由调用方控制） */
    if (is_rekey && req->wipe_old_sign_key)
        cis_cli_secure_wipe_file(req->old_key_path);

cleanup:
    free(resp);
    free(body);
    cis_cli_memzero(old_priv, sizeof(old_priv));
    cis_cli_memzero(new_priv, sizeof(new_priv));
    return rc;
}

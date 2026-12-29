/*
 * 中文模块说明：CIS 客户端共享 ASN.1 DER / WAPI 1.0 解析、SM3 短指纹与安全校验实现。
 */
#include "cis_client_asn1_wapi.h"
#include <stdio.h>
#include <string.h>

const char cis_cli_wapi1_p[] = "BDB6F4FE3E8B1D9E0DA8C0D46F4C318CEFE4AFE3B6B8551F";
const char cis_cli_wapi1_a[] = "BB8E5E8FBC115E139FE6A814FE48AAA6F0ADA1AA5DF91985";
const char cis_cli_wapi1_b[] = "1854BEBDC31B21B7AEFC80AB0ECD10D5B1B3308E6DBF11C1";
const char cis_cli_wapi1_n[] = "BDB6F4FE3E8B1D9E0DA8C0D40FC962195DFAE76F56564677";
const char cis_cli_wapi1_curve_oid[] = "1.2.156.11235.1.1.2.1";
const char cis_cli_wapi1_sig_oid[] = "1.2.156.11235.1.1.1";

const uint8_t cis_cli_wapi1_g[49] = {
    0x04,
    0x4A, 0xD5, 0xF7, 0x04, 0x8D, 0xE7, 0x09, 0xAD,
    0x51, 0x23, 0x6D, 0xE6, 0x5E, 0x4D, 0x4B, 0x48,
    0x2C, 0x83, 0x6D, 0xC6, 0xE4, 0x10, 0x66, 0x40,
    0x02, 0xBB, 0x3A, 0x02, 0xD4, 0xAA, 0xAD, 0xAC,
    0xAE, 0x24, 0x81, 0x7A, 0x4C, 0xA3, 0xA1, 0xB0,
    0x14, 0xB5, 0x27, 0x04, 0x32, 0xDB, 0x27, 0xD2
};

const uint8_t cis_cli_wapi1_oid_der[9] = {
    0x2A, 0x81, 0x1C, 0xD7, 0x63, 0x01, 0x01, 0x02, 0x01
};

const uint8_t cis_cli_sm2_oid_der[8] = {
    0x2A, 0x81, 0x1C, 0xCF, 0x55, 0x01, 0x82, 0x2D
};

/* 严格读取单个 ASN.1 DER TLV 元素。 */
int cis_cli_der_read_tlv(const uint8_t *buf, size_t end, size_t *pos,
                         uint8_t *out_tag, const uint8_t **out_val, size_t *out_vlen)
{
    size_t p, vlen = 0U;
    uint8_t lb;
    if (buf == NULL || pos == NULL || out_tag == NULL || out_val == NULL || out_vlen == NULL)
        return 0;
    p = *pos;
    if (p + 2U > end) return 0;
    *out_tag = buf[p++];
    lb = buf[p++];
    if ((lb & 0x80U) == 0U) {
        vlen = (size_t)lb;
    } else {
        size_t nb = (size_t)(lb & 0x7FU), i;
        if (nb == 0U || nb > 4U || p + nb > end) return 0;
        for (i = 0U; i < nb; ++i) vlen = (vlen << 8) | (size_t)buf[p + i];
        p += nb;
    }
    if (vlen > end - p) return 0;
    *out_val = buf + p;
    *out_vlen = vlen;
    *pos = p + vlen;
    return 1;
}

/* 严格校验 DER 数据为单个完整 SEQUENCE 且无尾随垃圾字节。 */
int cis_cli_der_is_exact_sequence(const uint8_t *buf, size_t len)
{
    size_t pos = 0U, vlen = 0U;
    uint8_t tag = 0U;
    const uint8_t *val = NULL;
    if (!cis_cli_der_read_tlv(buf, len, &pos, &tag, &val, &vlen)) return 0;
    return (tag == 0x30U && pos == len) ? 1 : 0;
}

/* 在缓冲区中搜索指定字节子串。 */
static int contains_bytes(const uint8_t *buf, size_t len, const uint8_t *needle, size_t nlen)
{
    size_t i;
    if (buf == NULL || needle == NULL || len < nlen) return 0;
    for (i = 0U; i + nlen <= len; ++i) {
        if (memcmp(buf + i, needle, nlen) == 0) return 1;
    }
    return 0;
}

/* 检查字节流是否包含 WAPI 1.0 曲线 OID。 */
int cis_cli_has_wapi1_oid(const uint8_t *buf, size_t len)
{
    return contains_bytes(buf, len, cis_cli_wapi1_oid_der, sizeof(cis_cli_wapi1_oid_der));
}

/* 检查字节流是否包含 SM2 曲线 OID。 */
int cis_cli_has_sm2_oid(const uint8_t *buf, size_t len)
{
    return contains_bytes(buf, len, cis_cli_sm2_oid_der, sizeof(cis_cli_sm2_oid_der));
}

/* 从命名 OID 编码的 WAPI 1.0 PKCS#8 DER 解析 24 字节私钥与 49 字节未压缩公钥。 */
int cis_cli_parse_wapi1_pkcs8(const uint8_t *der, size_t len,
                              uint8_t priv24[24], uint8_t pub49[49])
{
    size_t pos = 0U, sp = 0U, ep = 0U, slen = 0U, vlen = 0U, olen = 0U, elen = 0U;
    uint8_t tag = 0U;
    const uint8_t *sval = NULL, *val = NULL, *oval = NULL, *eval = NULL;
    int has_priv = 0, has_pub = 0;

    if (der == NULL || len == 0U || priv24 == NULL || pub49 == NULL) return 0;
    if (!cis_cli_der_read_tlv(der, len, &pos, &tag, &sval, &slen) || tag != 0x30U || pos != len)
        return 0;
    if (!cis_cli_der_read_tlv(sval, slen, &sp, &tag, &val, &vlen) || tag != 0x02U)
        return 0;
    if (!cis_cli_der_read_tlv(sval, slen, &sp, &tag, &val, &vlen) || tag != 0x30U ||
        !cis_cli_has_wapi1_oid(val, vlen))
        return 0;
    if (!cis_cli_der_read_tlv(sval, slen, &sp, &tag, &oval, &olen) || tag != 0x04U)
        return 0;

    pos = 0U;
    if (!cis_cli_der_read_tlv(oval, olen, &pos, &tag, &eval, &elen) || tag != 0x30U || pos != olen)
        return 0;
    while (ep < elen) {
        if (!cis_cli_der_read_tlv(eval, elen, &ep, &tag, &val, &vlen)) {
            cis_cli_memzero(priv24, 24U);
            return 0;
        }
        if (tag == 0x04U && !has_priv && vlen <= 24U) {
            memset(priv24, 0, 24U);
            memcpy(priv24 + (24U - vlen), val, vlen);
            has_priv = 1;
        } else if (tag == 0xA1U && !has_pub) {
            size_t bp = 0U, blen = 0U;
            uint8_t btag = 0U;
            const uint8_t *bval = NULL;
            if (cis_cli_der_read_tlv(val, vlen, &bp, &btag, &bval, &blen) &&
                btag == 0x03U && blen == 50U && bval[0] == 0x00U && bval[1] == 0x04U) {
                memcpy(pub49, bval + 1U, 49U);
                has_pub = 1;
            }
        }
    }
    if (!has_priv || !has_pub) {
        cis_cli_memzero(priv24, 24U);
        return 0;
    }
    return 1;
}

/* 从 PKCS#8 WAPI 1.0 私钥 DER 构造 98 字节四字段 RFC 5915 ECPrivateKey DER。 */
int cis_cli_build_wapi1_rfc5915_ec_private_der(
    const uint8_t *pkcs8_der, size_t pkcs8_len,
    uint8_t *out_der, size_t out_cap, size_t *out_len)
{
    static const uint8_t k_tag0_wapi_oid[13] = {
        0xA0, 0x0B, 0x06, 0x09,
        0x2A, 0x81, 0x1C, 0xD7, 0x63, 0x01, 0x01, 0x02, 0x01
    };
    uint8_t priv24[24], pub49[49];
    if (out_len != NULL) *out_len = 0U;
    if (out_der == NULL || out_cap < 98U) return 0;
    memset(priv24, 0, sizeof(priv24));
    memset(pub49, 0, sizeof(pub49));
    if (!cis_cli_parse_wapi1_pkcs8(pkcs8_der, pkcs8_len, priv24, pub49)) {
        cis_cli_memzero(priv24, sizeof(priv24));
        cis_cli_memzero(pub49, sizeof(pub49));
        return 0;
    }
    out_der[0] = 0x30U; out_der[1] = 0x60U;
    out_der[2] = 0x02U; out_der[3] = 0x01U; out_der[4] = 0x01U;
    out_der[5] = 0x04U; out_der[6] = 0x18U;
    memcpy(out_der + 7U, priv24, 24U);
    memcpy(out_der + 31U, k_tag0_wapi_oid, sizeof(k_tag0_wapi_oid));
    out_der[44] = 0xA1U; out_der[45] = 0x34U;
    out_der[46] = 0x03U; out_der[47] = 0x32U; out_der[48] = 0x00U;
    memcpy(out_der + 49U, pub49, 49U);
    if (out_len != NULL) *out_len = 98U;
    cis_cli_memzero(priv24, sizeof(priv24));
    cis_cli_memzero(pub49, sizeof(pub49));
    return 1;
}

/* 计算 SPKI 公钥 DER 的 8 位大写连字符短指纹（SM3 前 4 字节，统一实现供双密码后端复用）。 */
cis_cli_err_t cis_cli_short_fp_sm3(const uint8_t *pub_der, size_t pub_len,
                                   char out_fp[CIS_CLI_FP_CAP])
{
    uint8_t dig[32];
    cis_cli_err_t rc;
    if (pub_der == NULL || pub_len == 0U || out_fp == NULL) return CIS_CLI_ERR_ARG;
    rc = cis_cli_digest_sm3(pub_der, pub_len, dig);
    if (rc != CIS_CLI_OK) return rc;
    (void)snprintf(out_fp, CIS_CLI_FP_CAP, "%02X%02X-%02X%02X",
                   (unsigned int)dig[0], (unsigned int)dig[1],
                   (unsigned int)dig[2], (unsigned int)dig[3]);
    return CIS_CLI_OK;
}

/* 校验 URL 路径段/查询参数值，仅允许安全字符集，防止路径穿越、查询注入或 CRLF。 */
int cis_cli_is_safe_token_param(const char *s, size_t max_len)
{
    size_t n = 0U;
    if (s == NULL || s[0] == '\0') return 0;
    for (; s[n] != '\0'; ++n) {
        unsigned char c = (unsigned char)s[n];
        int ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                 (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == ':';
        if (!ok) return 0;
        if (n + 1U > max_len) return 0;
    }
    /* 禁止含 ".." 防止路径穿越 */
    if (strstr(s, "..") != NULL) return 0;
    return 1;
}

/* 校验私钥归档 ID（仅允许标准 UUID 36 字符，严格杜绝路径穿越）。 */
int cis_cli_is_safe_archive_id(const char *s)
{
    size_t i;
    if (s == NULL || strlen(s) != 36U) return 0;
    for (i = 0U; i < 36U; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (i == 8U || i == 13U || i == 18U || i == 23U) {
            if (c != '-') return 0;
        } else {
            int hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!hex) return 0;
        }
    }
    return 1;
}

/* 检查 HTTP 头值中是否包含 CR/LF 控制字符。 */
int cis_cli_header_has_crlf(const char *s)
{
    if (s == NULL) return 0;
    for (; *s != '\0'; ++s) {
        unsigned char c = (unsigned char)*s;
        if (c == '\r' || c == '\n' || c < 0x20U || c == 0x7FU) return 1;
    }
    return 0;
}

/* 安全零填充覆写并删除本地敏感文件。 */
void cis_cli_secure_wipe_file(const char *path)
{
    uint8_t zeros[1024];
    FILE *fp;
    if (path == NULL || path[0] == '\0') return;
    fp = fopen(path, "r+b");
    if (fp != NULL) {
        long sz;
        memset(zeros, 0, sizeof(zeros));
        if (fseek(fp, 0, SEEK_END) == 0 && (sz = ftell(fp)) > 0 && fseek(fp, 0, SEEK_SET) == 0) {
            long rem = sz;
            while (rem > 0) {
                size_t chunk = rem > (long)sizeof(zeros) ? sizeof(zeros) : (size_t)rem;
                (void)fwrite(zeros, 1U, chunk, fp);
                rem -= (long)chunk;
            }
            (void)fflush(fp);
        }
        (void)fclose(fp);
    }
    (void)remove(path);
}


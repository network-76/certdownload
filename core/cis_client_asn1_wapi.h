/*
 * 中文头文件说明：CIS 客户端共享 ASN.1 DER / WAPI 1.0 常量解析与安全输入校验公共组件。
 * 供 cis_client_enroll.c、cis_client_crypto_spcs.c、cis_client_crypto_tongsuo.c、
 * cis_client_http.c、cis_client_renewal.c 与 Android cis_p12_export.c 复用，零第三方密码库依赖。
 */
#ifndef CIS_CLIENT_ASN1_WAPI_H
#define CIS_CLIENT_ASN1_WAPI_H

#include "cis_cert_client.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* WAPI 1.0 权威曲线参数（GB 15629.11，与服务端 config/curves/wapi1-ecdsa192.conf 一致） */
extern const char cis_cli_wapi1_p[];
extern const char cis_cli_wapi1_a[];
extern const char cis_cli_wapi1_b[];
extern const char cis_cli_wapi1_n[];
extern const char cis_cli_wapi1_curve_oid[];
extern const char cis_cli_wapi1_sig_oid[];
extern const uint8_t cis_cli_wapi1_g[49];
extern const uint8_t cis_cli_wapi1_oid_der[9];
extern const uint8_t cis_cli_sm2_oid_der[8];

/* 严格读取单个 ASN.1 DER TLV 元素（返回 1 表示成功，0 表示格式非法或截断）。 */
int cis_cli_der_read_tlv(const uint8_t *buf, size_t end, size_t *pos,
                         uint8_t *out_tag, const uint8_t **out_val, size_t *out_vlen);

/* 严格校验 DER 数据为单个完整 SEQUENCE 且无尾随垃圾字节。 */
int cis_cli_der_is_exact_sequence(const uint8_t *buf, size_t len);

/* 检查字节流中是否包含 WAPI 1.0 曲线 OID（1.2.156.11235.1.1.2.1）。 */
int cis_cli_has_wapi1_oid(const uint8_t *buf, size_t len);

/* 检查字节流中是否包含 SM2 曲线 OID（1.2.156.10197.1.301）。 */
int cis_cli_has_sm2_oid(const uint8_t *buf, size_t len);

/* 从命名 OID 编码的 WAPI 1.0 PKCS#8 DER 解析 24 字节私钥与 49 字节未压缩公钥点。 */
int cis_cli_parse_wapi1_pkcs8(const uint8_t *der, size_t len,
                              uint8_t priv24[24], uint8_t pub49[49]);

/* 从 PKCS#8 WAPI 1.0 私钥 DER 构造 98 字节四字段 RFC 5915 ECPrivateKey DER。 */
int cis_cli_build_wapi1_rfc5915_ec_private_der(
    const uint8_t *pkcs8_der, size_t pkcs8_len,
    uint8_t *out_der, size_t out_cap, size_t *out_len);

/* 检查字符串是否为合法路径段/查询参数值（仅允许 [A-Za-z0-9._:-]，拒绝穿越与注入字符）。 */
int cis_cli_is_safe_token_param(const char *s, size_t max_len);

/* 检查字符串是否为合法 UUID（36 字符十六进制与连字符）或受控短 ID（防止私钥归档路径穿越）。 */
int cis_cli_is_safe_archive_id(const char *s);

/* 检查 HTTP 头值是否包含 CR/LF/NUL 注入字符（包含返回 1，安全返回 0）。 */
int cis_cli_header_has_crlf(const char *s);

/* 安全零填充覆写并删除本地敏感文件。 */
void cis_cli_secure_wipe_file(const char *path);

/* 跨平台递归创建目录（Windows 下按 UTF-8 转宽字符），成功返回 0，失败返回 -1。 */
int cis_cli_ensure_dir_recursive(const char *path);

#ifdef __cplusplus
}
#endif

#endif


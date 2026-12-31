/*
 * 中文头文件说明：CIS 移动端 App 证书自动申领、下载与更新续期纯 C 参考客户端 SDK。
 * 本模块面向 Android NDK、iOS C-Interop 及嵌入式终端独立编译（依赖 Tongsuo/OpenSSL 与 libcurl），
 * 不链接进主 cis 服务端；单文件均严格控制在 450 行以内以兼容主工程行数门禁。
 */
#ifndef CIS_REF_CERT_CLIENT_H
#define CIS_REF_CERT_CLIENT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* 协议硬性上限与缓冲区常量 */
#define CIS_CLI_MAX_P10_BYTES       10240U
#define CIS_CLI_MAX_RESP_BYTES      (512U * 1024U)
#define CIS_CLI_URL_CAP             512U
#define CIS_CLI_TOKEN_CAP           512U
#define CIS_CLI_FP_CAP              16U
#define CIS_CLI_ID_CAP              64U
#define CIS_CLI_SUITE_CAP           48U

/* 客户端算法套件枚举 */
typedef enum {
    CIS_CLI_SUITE_SM2 = 0,
    CIS_CLI_SUITE_WAPI192 = 1
} cis_cli_suite_t;

/* 错误码定义 */
typedef enum {
    CIS_CLI_OK = 0,
    CIS_CLI_ERR_ARG = -1,
    CIS_CLI_ERR_ALLOWLIST = -2,
    CIS_CLI_ERR_HTTP = -3,
    CIS_CLI_ERR_CRYPTO = -4,
    CIS_CLI_ERR_IO = -5,
    CIS_CLI_ERR_SIZE = -6,
    CIS_CLI_ERR_PARSE = -7,
    CIS_CLI_ERR_VERIFY = -8
} cis_cli_err_t;

/* 客户端全局配置结构 */
typedef struct {
    char base_url[CIS_CLI_URL_CAP];         /* 默认如 https://cis.example.com:9111 */
    const char *const *allowed_hosts;       /* 强制域名/IP 白名单数组（NULL 终止可省，配合数量） */
    size_t allowed_host_count;              /* 为 0 时拒绝所有请求（Fail-Closed） */
    int insecure_skip_verify;               /* 仅限本地测试自签证书场景显式开启 */
    long timeout_seconds;                   /* HTTPS 超时秒数，默认 15 */
    char bearer_token[CIS_CLI_TOKEN_CAP];   /* 短期受限 Bearer 令牌（绝不落盘明文） */
    char last_error[256];                   /* 最近一次人类可读错误描述 */
    long last_http_status;                  /* 最近一次 HTTP 状态码 */
} cis_cli_config_t;

/* 一键申领请求参数 */
typedef struct {
    const char *template_code;
    const char *protocol_role;              /* 默认 REQ */
    const char *certificate_type;           /* 默认 PERSONAL */
    const char *device_uuid;                /* 可选 */
    const char *network_code;               /* 可选：界面配置的 AS 网络编码（如 AS001） */
    const char *cn;                         /* 可选（服务端以权威身份为准） */
    const char *org;                        /* 可选 */
    uint32_t validity_days;                 /* 0 表示默认 365 */
    const char *idempotency_key;            /* 必填：防重放幂等键 */
    cis_cli_suite_t suite;                  /* SM2 或 WAPI192 */
    const char *out_dir;                    /* 私钥与证书包落盘目录 */
    const char *client_device_id;           /* 可选：客户端安装实例 ID（仅溯源展示） */
    const char *client_device_name;         /* 可选：客户端可读设备名（仅溯源展示） */
    const char *client_platform;            /* 可选：WINDOWS/ANDROID/IOS/WEB/CLI */
} cis_cli_enroll_req_t;

/* 申领结果 */
typedef struct {
    char application_id[CIS_CLI_ID_CAP];
    char state[32];
    char reason_code[64];
    char pubkey_fp[CIS_CLI_FP_CAP];
    int replayed;
} cis_cli_enroll_res_t;

/* 反向扫码上传 P10 结果 */
typedef struct {
    char voucher_id[CIS_CLI_ID_CAP];
    char state[32];
    char pubkey_fp[CIS_CLI_FP_CAP];
    char download_ticket[CIS_CLI_TOKEN_CAP];
} cis_cli_scan_p10_res_t;

/* 凭证兑换请求（访客 / 测试设备共用） */
typedef struct {
    const char *voucher_token;
    const char *verify_code;                /* 6 位核验码或 12 位测试配网码 */
    const char *phone_last4;                /* 访客必填，测试设备传空 */
    int use_p12_mode;                       /* 1=托管单次 P12，0=终端自生 P10 */
    const char *p12_passphrase;             /* use_p12_mode=1 时必填，用后立即擦零 */
    cis_cli_suite_t suite;
    const char *out_dir;
} cis_cli_redeem_req_t;

/* 凭证兑换结果 */
typedef struct {
    char voucher_id[CIS_CLI_ID_CAP];
    char application_id[CIS_CLI_ID_CAP];
    char state[32];
    char delivery_mode[32];
    char download_ticket[CIS_CLI_TOKEN_CAP];
    char pubkey_fp[CIS_CLI_FP_CAP];
} cis_cli_redeem_res_t;

/* 换证/续期参数 */
typedef struct {
    const char *certificate_id;
    const char *old_key_path;               /* 旧私钥 PKCS#8 DER 文件路径 */
    const char *old_cert_path;              /* 可选：旧证书 DER 文件路径（用于算法识别） */
    const char *out_dir;                    /* 临时槽位与新私钥落盘目录 */
    int wipe_old_sign_key;                  /* 1=ack 成功后安全覆写并删除旧签名私钥 */
    const char *client_device_id;           /* 可选：客户端安装实例 ID（仅溯源展示） */
    const char *client_device_name;         /* 可选：客户端可读设备名（仅溯源展示） */
    const char *client_platform;            /* 可选：WINDOWS/ANDROID/IOS/WEB/CLI */
} cis_cli_renew_req_t;

/* 换证/续期结果 */
typedef struct {
    char challenge_id[CIS_CLI_ID_CAP];
    char action[16];                        /* REKEY 或 RENEW */
    char old_certificate_id[CIS_CLI_ID_CAP];
    char new_certificate_id[CIS_CLI_ID_CAP];
    char old_cert_disposition[32];
    int old_cert_revoked;
} cis_cli_renew_res_t;

/* ---------------- 公共内存与编码工具（cis_client_http.c） ---------------- */

/* 安全擦除敏感内存缓冲区，防止编译器优化掉清零操作。 */
void cis_cli_memzero(void *buf, size_t len);

/* 将二进制字节编码为小写十六进制字符串。 */
void cis_cli_hex_lower(const uint8_t *in, size_t len, char *out);

/* 标准 Base64 编码（无换行）。 */
int cis_cli_b64_encode(const uint8_t *in, size_t len, char *out, size_t cap);

/* 标准 Base64 解码（自动跳过空白换行）。 */
int cis_cli_b64_decode(const char *src, uint8_t *out, size_t cap, size_t *out_len);

/* 将 DER 字节编码为标准 64 字符折行 PEM（LF 换行，与 OpenSSL/Tongsuo 输出逐字节一致）。 */
int cis_cli_pem_encode(const char *label, const uint8_t *der, size_t der_len,
                       char *out, size_t cap, size_t *out_len);

/* 从扁平 JSON 提取字符串字段（找到返回 1，未找到返回 0，格式错返回 -1）。 */
int cis_cli_json_str(const char *json, const char *key, char *out, size_t cap);

/* 从扁平 JSON 提取布尔字段（找到返回 1，未找到返回 0）。 */
int cis_cli_json_bool(const char *json, const char *key, int *out);

/* 校验目标 URL 主机是否命中配置白名单（严格 Fail-Closed）。 */
cis_cli_err_t cis_cli_check_url_allowlist(cis_cli_config_t *cfg, const char *url);

/* 发送 HTTPS JSON 请求并读取响应体至动态缓冲区（调用方负责 free）。 */
cis_cli_err_t cis_cli_http_request(
    cis_cli_config_t *cfg,
    const char *method,
    const char *path,
    const char *extra_header,
    const char *json_body,
    char **out_resp,
    size_t *out_len);

/* 安全写入二进制文件（私钥文件使用 0600 权限）。 */
cis_cli_err_t cis_cli_write_file(const char *path, const uint8_t *data, size_t len, int secret);

/* 读取本地二进制文件至缓冲区（返回长度 <= max_len）。 */
cis_cli_err_t cis_cli_read_file(const char *path, uint8_t *out, size_t cap, size_t *out_len);

/* ---------------- 密码与密钥模块（cis_client_crypto.c） ---------------- */

/* 生成 SM2 或 WAPI 1.0 ECDSA-192 密钥对并导出 PKCS#8 私钥 DER 与 SPKI 公钥 DER。 */
cis_cli_err_t cis_cli_gen_keypair(
    cis_cli_suite_t suite,
    uint8_t *priv_der, size_t priv_cap, size_t *priv_len,
    uint8_t *pub_der, size_t pub_cap, size_t *pub_len,
    char *err_buf, size_t err_cap);

/* 基于私钥 DER 构造精简 P10/CSR（固定最小 CN=cis-client-csr，服务端将自动覆写）。 */
cis_cli_err_t cis_cli_build_minimal_p10(
    cis_cli_suite_t suite,
    const uint8_t *priv_der, size_t priv_len,
    uint8_t *out_csr, size_t csr_cap, size_t *out_len,
    char *err_buf, size_t err_cap);

/* 计算 SPKI DER 公钥的 SM3 与 SHA-256 摘要。 */
cis_cli_err_t cis_cli_digest_sm3(const uint8_t *data, size_t len, uint8_t out[32]);

/* 计算 SPKI DER 公钥的 8 位大写连字符短指纹（SM3 前 4 字节，与服务端一致）。 */
cis_cli_err_t cis_cli_short_fp_sm3(const uint8_t *pub_der, size_t pub_len, char out_fp[CIS_CLI_FP_CAP]);

/* 使用 PKCS#8 私钥 DER 按指定套件对任意原文签名。 */
cis_cli_err_t cis_cli_sign_message(
    cis_cli_suite_t suite,
    const uint8_t *priv_der, size_t priv_len,
    const uint8_t *msg, size_t msg_len,
    uint8_t *out_sig, size_t sig_cap, size_t *out_sig_len,
    char *err_buf, size_t err_cap);

/* 验证 X.509 证书 DER 内嵌公钥与本地 PKCS#8 私钥 DER 是否严格匹配。 */
cis_cli_err_t cis_cli_verify_cert_matches_key(
    const uint8_t *cert_der, size_t cert_len,
    const uint8_t *priv_der, size_t priv_len);

/* ---------------- 业务接口（cis_client_enroll.c / cis_client_renewal.c） ---------------- */

/* 初始化客户端配置默认参数。 */
void cis_cli_config_init(cis_cli_config_t *cfg, const char *base_url,
                         const char *const *allowed_hosts, size_t host_count);

/* 目录账号登录换取短期 Bearer 令牌（保存在 cfg->bearer_token 中，绝不写入 Cookie）。 */
cis_cli_err_t cis_cli_auth_directory(cis_cli_config_t *cfg, const char *login_name, const char *password);

/* 拉取服务端智能预选清单（原始 JSON 文本，由调用方 free）。 */
cis_cli_err_t cis_cli_fetch_profile(cis_cli_config_t *cfg, char **out_json);

/* 场景 1：生成密钥与精简 P10 并提交一键申领。 */
cis_cli_err_t cis_cli_enroll(cis_cli_config_t *cfg, const cis_cli_enroll_req_t *req, cis_cli_enroll_res_t *out);

/* 下载一站式证书包 JSON 并落盘（bundle_mode 为 USER_AS 或 FULL，默认 USER_AS）。 */
cis_cli_err_t cis_cli_download_bundle_ex(
    cis_cli_config_t *cfg, const char *application_id, const char *ticket,
    const char *bundle_mode, const char *priv_key_path, const char *out_dir);

/* 下载一站式证书包 JSON 并落盘（默认 bundle_mode=USER_AS，同时校验公私钥匹配）。 */
cis_cli_err_t cis_cli_download_bundle(
    cis_cli_config_t *cfg, const char *application_id, const char *ticket,
    const char *priv_key_path, const char *out_dir);

/* 查询本人已签发证书列表（原始 JSON，由调用方 free）。 */
cis_cli_err_t cis_cli_list_certificates(
    cis_cli_config_t *cfg, const char *state, const char *network_code,
    uint32_t limit, char **out_json);

/* 单独获取所属授权网络 AS 证书 JSON 并按 role 落盘为 PEM (.cer)（支持指定 protocol_family）。 */
cis_cli_err_t cis_cli_fetch_as_certs_ex(
    cis_cli_config_t *cfg, const char *network_code, const char *protocol_family,
    const char *as_mode, int include_ca, const char *out_dir, char **out_json);

/* 单独获取所属授权网络 AS 证书 JSON 并按 role 落盘（include_ca=1 附带 CA 链）。 */
cis_cli_err_t cis_cli_fetch_as_certs(
    cis_cli_config_t *cfg, const char *network_code, const char *as_mode,
    int include_ca, const char *out_dir, char **out_json);

/* 场景 2：查询扫码上传会话元信息（获取 algorithm_suite 等，调用方负责 free）。 */
cis_cli_err_t cis_cli_get_scan_meta(
    cis_cli_config_t *cfg, const char *upload_token, char **out_json);

/* 场景 2：反向扫码上传 P10（返回 8 位短指纹与后续 download_ticket）。 */
cis_cli_err_t cis_cli_scan_p10_upload(
    cis_cli_config_t *cfg, const char *upload_token, cis_cli_suite_t suite,
    const char *out_dir, cis_cli_scan_p10_res_t *out);

/* 场景 2：凭 download_ticket 轮询扫码上传 P10 的签发结果（调用方负责 free）。 */
cis_cli_err_t cis_cli_poll_scan_result(
    cis_cli_config_t *cfg, const char *upload_token, const char *ticket, char **out_json);

/* 场景 3：查询访客/测试凭证元信息（获取 algorithm_suite 等，调用方负责 free）。 */
cis_cli_err_t cis_cli_get_voucher_meta(
    cis_cli_config_t *cfg, const char *voucher_token, char **out_json);

/* 场景 3：访客领证凭证 / 测试设备配网码兑换（支持 CSR_PEM 与单次受控 P12 双模式）。 */
cis_cli_err_t cis_cli_redeem_voucher(
    cis_cli_config_t *cfg, const cis_cli_redeem_req_t *req, cis_cli_redeem_res_t *out);

/* 场景 4：执行完整 Challenge-Response 更新（REKEY）或续期（RENEW）与回执（ack）。 */
cis_cli_err_t cis_cli_renew_certificate(
    cis_cli_config_t *cfg, const cis_cli_renew_req_t *req, cis_cli_renew_res_t *out);

#ifdef __cplusplus
}
#endif
#endif

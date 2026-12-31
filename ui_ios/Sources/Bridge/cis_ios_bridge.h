/*
 * 中文模块说明：iOS 原生 C 桥接函数声明，向 Swift 层提供与 Android JNI 完全等价的 JSON 信封接口。
 * 所有返回 char* 的函数均由堆内存分配，Swift 调用方使用完毕后必须调用 cis_ios_free() 释放。
 */
#ifndef CIS_IOS_BRIDGE_H
#define CIS_IOS_BRIDGE_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* 释放桥接层返回的 JSON 字符串缓冲区。 */
void cis_ios_free(char *ptr);

/* 返回当前编译的密码后端名称（"tongsuo" 或 "spcs"）。 */
const char *cis_ios_backend_name(void);

char *cis_ios_auth_directory(
    const char *base_url,
    const char *allow_host,
    int insecure,
    const char *login_name,
    const char *password);

char *cis_ios_fetch_profile(
    const char *base_url,
    const char *allow_host,
    int insecure,
    const char *token);

char *cis_ios_enroll(
    const char *base_url,
    const char *allow_host,
    int insecure,
    const char *token,
    const char *template_code,
    const char *protocol_role,
    const char *cert_type,
    const char *device_uuid,
    const char *network_code,
    int validity_days,
    const char *idempotency_key,
    int is_wapi1,
    const char *out_dir,
    const char *client_device_id,
    const char *client_device_name,
    const char *client_platform);

char *cis_ios_download_bundle(
    const char *base_url,
    const char *allow_host,
    int insecure,
    const char *token,
    const char *application_id,
    const char *ticket,
    const char *bundle_mode,
    const char *key_path,
    const char *out_dir);

char *cis_ios_list_certs(
    const char *base_url,
    const char *allow_host,
    int insecure,
    const char *token,
    const char *state,
    const char *network_code,
    int limit);

char *cis_ios_fetch_as_certs(
    const char *base_url,
    const char *allow_host,
    int insecure,
    const char *token,
    const char *network_code,
    const char *protocol_family,
    const char *as_mode,
    int include_ca,
    const char *out_dir);

char *cis_ios_get_scan_meta(
    const char *base_url,
    const char *allow_host,
    int insecure,
    const char *upload_token);

char *cis_ios_scan_p10_upload(
    const char *base_url,
    const char *allow_host,
    int insecure,
    const char *upload_token,
    int is_wapi1,
    const char *out_dir);

char *cis_ios_poll_scan_result(
    const char *base_url,
    const char *allow_host,
    int insecure,
    const char *upload_token,
    const char *ticket);

char *cis_ios_get_voucher_meta(
    const char *base_url,
    const char *allow_host,
    int insecure,
    const char *voucher_token);

char *cis_ios_redeem_voucher(
    const char *base_url,
    const char *allow_host,
    int insecure,
    const char *voucher_token,
    const char *verify_code,
    const char *phone_last4,
    int use_p12,
    const char *p12_passphrase,
    int is_wapi1,
    const char *out_dir);

char *cis_ios_renew_certificate(
    const char *base_url,
    const char *allow_host,
    int insecure,
    const char *token,
    const char *certificate_id,
    const char *old_key_path,
    const char *out_dir,
    int wipe_old_sign_key,
    const char *client_device_id,
    const char *client_device_name,
    const char *client_platform);

char *cis_ios_export_p12(
    const char *profile,
    const char *priv_key_path,
    const char *user_cert_path,
    const char *const *extra_cert_paths,
    size_t extra_cert_count,
    const char *passphrase,
    const char *friendly_name,
    const char *out_p12_path);

#ifdef __cplusplus
}
#endif

#endif /* CIS_IOS_BRIDGE_H */


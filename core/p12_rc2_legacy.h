/* 中文模块说明：基于 RFC 2268 / RFC 7292 的纯 C RC2-40-CBC 与 PKCS#12 KDF 证书包适配头文件。 */
#ifndef CIS_TONGSUO_P12_RC2_LEGACY_H
#define CIS_TONGSUO_P12_RC2_LEGACY_H

#include <openssl/pkcs12.h>
#include <openssl/pkcs7.h>

#ifdef __cplusplus
extern "C" {
#endif

/* 使用 PKCS#12 KDF (SHA-1) + RC2-40-CBC 将 SafeBag 栈封装为加密 PKCS#7 ContentInfo。 */
PKCS7 *cis_p12_rc2_pack_cert_p7(
    const char *pass, int passlen, int iter, STACK_OF(PKCS12_SAFEBAG) *bags);

/* 判断 PKCS#7 是否为 pbeWithSHA1And40BitRC2-CBC 加密的证书包。 */
int cis_p12_is_rc2_40_encrypted_p7(const PKCS7 *p7);

/* 使用口令解包并解密 pbeWithSHA1And40BitRC2-CBC 加密的 PKCS#7 证书包。 */
STACK_OF(PKCS12_SAFEBAG) *cis_p12_rc2_unpack_cert_p7(
    const PKCS7 *p7, const char *pass, int passlen);

#ifdef __cplusplus
}
#endif

#endif


/*
 * 中文模块说明：Android 端 PKCS#12 打包实现（支持 SM2 与 WAPI 1.0 ECDSA-192，4 档加密方式与服务端对齐）。
 * 4 档加密套件：
 *   - GM         : SM4-CBC + HMAC-SM3（默认国密）
 *   - COMPAT     : AES-256-CBC + HMAC-SHA256
 *   - LEGACY     : 3DES-CBC + HMAC-SHA1
 *   - LEGACY_RC2 : 3DES(私钥) + RC2-40-CBC(证书) + HMAC-SHA1
 */
#include "cis_cert_client.h"
#include "cis_client_asn1_wapi.h"
#include "p12_rc2_legacy.h"

#include <fcntl.h>
#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/x509.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CIS_ANDROID_P12_MODERN_ITER 100000

/* 写入错误信息到输出缓冲区。 */
static void set_err(char *buf, size_t cap, const char *msg)
{
    if (buf != NULL && cap > 0U) (void)snprintf(buf, cap, "%s", msg);
}

/* 从命名 OID 编码的 WAPI 1.0 PKCS#8 DER 构造 Tongsuo EVP_PKEY（复用公共解析器）。 */
static EVP_PKEY *load_wapi_pkey_from_pkcs8(const uint8_t *der, size_t len)
{
    uint8_t priv24[24], pub49[49];
    if (!cis_cli_parse_wapi1_pkcs8(der, len, priv24, pub49)) {
        OPENSSL_cleanse(priv24, sizeof(priv24));
        return NULL;
    }

    OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
    OSSL_PARAM *params = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *pkey = NULL;
    BIGNUM *p = NULL, *a = NULL, *b = NULL, *n = NULL, *h = BN_new(), *d = BN_bin2bn(priv24, 24, NULL);

    if (bld != NULL && h != NULL && d != NULL && BN_set_word(h, 1) == 1 &&
        BN_hex2bn(&p, cis_cli_wapi1_p) != 0 && BN_hex2bn(&a, cis_cli_wapi1_a) != 0 &&
        BN_hex2bn(&b, cis_cli_wapi1_b) != 0 && BN_hex2bn(&n, cis_cli_wapi1_n) != 0 &&
        OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_EC_FIELD_TYPE, SN_X9_62_prime_field, 0) == 1 &&
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_EC_P, p) == 1 &&
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_EC_A, a) == 1 &&
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_EC_B, b) == 1 &&
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_EC_ORDER, n) == 1 &&
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_EC_COFACTOR, h) == 1 &&
        OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_EC_GENERATOR, cis_cli_wapi1_g, sizeof(cis_cli_wapi1_g)) == 1 &&
        OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, pub49, 49U) == 1 &&
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, d) == 1) {
        params = OSSL_PARAM_BLD_to_param(bld);
        ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
        if (params != NULL && ctx != NULL &&
            EVP_PKEY_fromdata_init(ctx) > 0 &&
            EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_KEYPAIR, params) > 0) {
            /* 成功 */
        } else {
            EVP_PKEY_free(pkey);
            pkey = NULL;
        }
    }
    EVP_PKEY_CTX_free(ctx);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    BN_clear_free(d);
    BN_free(p); BN_free(a); BN_free(b); BN_free(n); BN_free(h);
    OPENSSL_cleanse(priv24, sizeof(priv24));
    return pkey;
}

/* 加载任意支持的私钥 DER（SM2 或 WAPI 1.0）。 */
static EVP_PKEY *load_priv_any(const uint8_t *der, size_t len)
{
    const unsigned char *p = der;
    if (der == NULL || len == 0U) return NULL;
    if (cis_cli_has_wapi1_oid(der, len)) return load_wapi_pkey_from_pkcs8(der, len);
    EVP_PKEY *pk = d2i_AutoPrivateKey(NULL, &p, (long)len);
    if (pk == NULL || p != der + len) {
        EVP_PKEY_free(pk);
        return NULL;
    }
    return pk;
}

/* 读取单个 X.509 证书文件（兼容 PEM 或 DER；若 PEM 末尾含私钥块仅取首张证书）。 */
static X509 *load_x509_file(const char *path)
{
    uint8_t buf[32768];
    size_t len = 0U;
    if (path == NULL || path[0] == '\0') return NULL;
    if (cis_cli_read_file(path, buf, sizeof(buf), &len) != CIS_CLI_OK || len == 0U) return NULL;
    BIO *bio = BIO_new_mem_buf(buf, (int)len);
    if (bio == NULL) return NULL;
    X509 *cert = PEM_read_bio_X509(bio, NULL, NULL, NULL);
    if (cert == NULL) {
        const unsigned char *p = buf;
        cert = d2i_X509(NULL, &p, (long)len);
    }
    BIO_free(bio);
    OPENSSL_cleanse(buf, len);
    return cert;
}

/* 校验用户证书与私钥是否匹配（兼容 WAPI 1.0 命名 OID 与 SM2）。 */
static int verify_key_matches_cert(X509 *cert, EVP_PKEY *pkey)
{
    unsigned char *der = NULL;
    int der_len = i2d_X509(cert, &der);
    int ok = 0;
    if (der_len > 0 && der != NULL && cis_cli_has_wapi1_oid(der, (size_t)der_len)) {
        ASN1_OBJECT *alg_oid = NULL;
        const unsigned char *pt = NULL;
        int pt_len = 0;
        uint8_t priv_pub[49];
        size_t priv_pub_len = 0U;
        if (X509_PUBKEY_get0_param(&alg_oid, &pt, &pt_len, NULL, X509_get_X509_PUBKEY(cert)) == 1 &&
            pt != NULL && pt_len == 49 &&
            EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY,
                                            priv_pub, sizeof(priv_pub), &priv_pub_len) == 1 &&
            priv_pub_len == 49U && memcmp(pt, priv_pub, 49U) == 0) {
            ok = 1;
        }
    } else {
        ok = (X509_check_private_key(cert, pkey) == 1) ? 1 : 0;
    }
    OPENSSL_free(der);
    return ok;
}

/* 按 WAPI 1.0 命名曲线 OID 构造 RFC 5958 PKCS8_PRIV_KEY_INFO（与服务端 wapi_pkcs12_export 对齐）。 */
static PKCS8_PRIV_KEY_INFO *build_wapi1_pkcs8_info(const uint8_t *priv_der, size_t priv_len)
{
    uint8_t ec_der[128];
    size_t ec_len = 0U;
    unsigned char *ec_copy = NULL;
    ASN1_OBJECT *alg_oid = NULL;
    ASN1_OBJECT *curve_oid = NULL;
    PKCS8_PRIV_KEY_INFO *p8 = NULL;

    if (!cis_cli_build_wapi1_rfc5915_ec_private_der(priv_der, priv_len, ec_der, sizeof(ec_der), &ec_len)) {
        OPENSSL_cleanse(ec_der, sizeof(ec_der));
        return NULL;
    }
    p8 = PKCS8_PRIV_KEY_INFO_new();
    alg_oid = OBJ_nid2obj(EVP_PKEY_EC);
    curve_oid = OBJ_txt2obj(cis_cli_wapi1_curve_oid, 1);
    ec_copy = (unsigned char *)OPENSSL_malloc(ec_len);
    if (p8 == NULL || alg_oid == NULL || curve_oid == NULL || ec_copy == NULL) {
        OPENSSL_free(ec_copy);
        ASN1_OBJECT_free(curve_oid);
        PKCS8_PRIV_KEY_INFO_free(p8);
        OPENSSL_cleanse(ec_der, sizeof(ec_der));
        return NULL;
    }
    memcpy(ec_copy, ec_der, ec_len);
    OPENSSL_cleanse(ec_der, sizeof(ec_der));
    if (PKCS8_pkey_set0(p8, alg_oid, 0, V_ASN1_OBJECT, curve_oid, ec_copy, (int)ec_len) != 1) {
        OPENSSL_clear_free(ec_copy, ec_len);
        ASN1_OBJECT_free(curve_oid);
        PKCS8_PRIV_KEY_INFO_free(p8);
        return NULL;
    }
    return p8;
}

/* 打包 PKCS#12 文件（供 JNI 调用）。 */
cis_cli_err_t cis_android_export_p12_file(
    const char *profile,
    const char *priv_key_path,
    const char *user_cert_path,
    const char *const *extra_cert_paths,
    size_t extra_cert_count,
    const char *passphrase,
    const char *friendly_name,
    const char *out_p12_path,
    char *err_buf,
    size_t err_cap)
{
    uint8_t priv_der[2048];
    size_t priv_len = 0U, i;
    EVP_PKEY *pkey = NULL;
    X509 *user_cert = NULL;
    STACK_OF(X509) *ca_stack = NULL;
    PKCS12 *p12 = NULL;
    BIO *out_bio = NULL;
    char pass_buf[257];
    char name_buf[129];
    int enc_nid = NID_sm4_cbc;
    int is_rc2 = 0;
    int is_legacy = 0;
    int is_wapi1 = 0;
    int kdf_iter = CIS_ANDROID_P12_MODERN_ITER;
    int out_fd = -1;
    const EVP_CIPHER *enc_cipher = EVP_sm4_cbc();
    const EVP_MD *mac_md = EVP_sm3();
    cis_cli_err_t rc = CIS_CLI_ERR_CRYPTO;

    if (priv_key_path == NULL || user_cert_path == NULL || out_p12_path == NULL ||
        passphrase == NULL || passphrase[0] == '\0' || strlen(passphrase) > 256U ||
        (friendly_name != NULL && strlen(friendly_name) > 128U)) {
        set_err(err_buf, err_cap, "P12 打包参数不完整或口令/名称超长");
        return CIS_CLI_ERR_ARG;
    }

    memset(pass_buf, 0, sizeof(pass_buf));
    memset(name_buf, 0, sizeof(name_buf));
    (void)snprintf(pass_buf, sizeof(pass_buf), "%s", passphrase);
    if (friendly_name != NULL && friendly_name[0] != '\0') {
        (void)snprintf(name_buf, sizeof(name_buf), "%s", friendly_name);
    }

    if (profile == NULL || profile[0] == '\0' || strcmp(profile, "GM") == 0) {
        enc_nid = NID_sm4_cbc;
        enc_cipher = EVP_sm4_cbc();
        mac_md = EVP_sm3();
        kdf_iter = CIS_ANDROID_P12_MODERN_ITER;
    } else if (strcmp(profile, "COMPAT") == 0) {
        enc_nid = NID_aes_256_cbc;
        enc_cipher = EVP_aes_256_cbc();
        mac_md = EVP_sha256();
        kdf_iter = CIS_ANDROID_P12_MODERN_ITER;
    } else if (strcmp(profile, "LEGACY") == 0) {
        enc_nid = NID_pbe_WithSHA1And3_Key_TripleDES_CBC;
        enc_cipher = EVP_des_ede3_cbc();
        mac_md = EVP_sha1();
        kdf_iter = PKCS12_DEFAULT_ITER;
        is_legacy = 1;
    } else if (strcmp(profile, "LEGACY_RC2") == 0) {
        enc_nid = NID_pbe_WithSHA1And3_Key_TripleDES_CBC;
        enc_cipher = EVP_des_ede3_cbc();
        mac_md = EVP_sha1();
        kdf_iter = PKCS12_DEFAULT_ITER;
        is_legacy = 1;
        is_rc2 = 1;
    } else {
        set_err(err_buf, err_cap, "不支持的 P12 加密方式");
        rc = CIS_CLI_ERR_ARG;
        goto cleanup;
    }

    if (cis_cli_read_file(priv_key_path, priv_der, sizeof(priv_der), &priv_len) != CIS_CLI_OK || priv_len == 0U) {
        set_err(err_buf, err_cap, "读取本地私钥失败，请先下载或选择匹配私钥");
        rc = CIS_CLI_ERR_IO;
        goto cleanup;
    }
    is_wapi1 = cis_cli_has_wapi1_oid(priv_der, priv_len);
    pkey = load_priv_any(priv_der, priv_len);
    user_cert = load_x509_file(user_cert_path);
    if (pkey == NULL || user_cert == NULL) {
        set_err(err_buf, err_cap, "解析私钥或用户证书失败");
        goto cleanup;
    }
    if (!verify_key_matches_cert(user_cert, pkey)) {
        set_err(err_buf, err_cap, "用户证书与本地私钥不匹配，拒绝打包 P12");
        rc = CIS_CLI_ERR_VERIFY;
        goto cleanup;
    }

    if (extra_cert_count > 0U && extra_cert_paths != NULL) {
        ca_stack = sk_X509_new_null();
        if (ca_stack == NULL) {
            set_err(err_buf, err_cap, "分配证书链栈失败");
            goto cleanup;
        }
        for (i = 0U; i < extra_cert_count; ++i) {
            X509 *c = load_x509_file(extra_cert_paths[i]);
            if (c != NULL) {
                if (sk_X509_push(ca_stack, c) <= 0) {
                    X509_free(c);
                }
            }
        }
    }

    if (is_rc2 || is_wapi1) {
        /* WAPI 1.0 显式参数曲线不可直接经 PKCS12_create 导出，统一走 SafeBag 封装并写入命名 OID。 */
        uint8_t keyid[EVP_MAX_MD_SIZE];
        unsigned int keyid_len = 0U;
        PKCS8_PRIV_KEY_INFO *p8 = NULL;
        X509_SIG *p8sig = NULL;
        PKCS12_SAFEBAG *key_bag = NULL, *cert_bag = NULL;
        STACK_OF(PKCS12_SAFEBAG) *key_bags = NULL, *cert_bags = NULL;
        PKCS7 *key_safe = NULL, *cert_safe = NULL;
        STACK_OF(PKCS7) *safes = NULL;
        const char *fname = name_buf[0] != '\0' ? name_buf : NULL;
        int fname_len = fname != NULL ? (int)strlen(fname) : 0;
        int pass_len = (int)strlen(pass_buf);

        if (X509_digest(user_cert, EVP_sha1(), keyid, &keyid_len) == 1) {
            key_bags = sk_PKCS12_SAFEBAG_new_null();
            cert_bags = sk_PKCS12_SAFEBAG_new_null();
            if (is_wapi1) {
                p8 = build_wapi1_pkcs8_info(priv_der, priv_len);
                if (p8 != NULL) {
                    p8sig = is_legacy
                        ? PKCS8_encrypt(NID_pbe_WithSHA1And3_Key_TripleDES_CBC, NULL,
                                        pass_buf, pass_len, NULL, 0, kdf_iter, p8)
                        : PKCS8_encrypt(-1, enc_cipher, pass_buf, pass_len,
                                        NULL, 0, kdf_iter, p8);
                    if (p8sig != NULL) {
                        key_bag = PKCS12_SAFEBAG_create0_pkcs8(p8sig);
                        if (key_bag != NULL && key_bags != NULL) {
                            p8sig = NULL; /* 所有权已移交 key_bag */
                            (void)PKCS12_add_localkeyid(key_bag, keyid, (int)keyid_len);
                            if (fname != NULL) (void)PKCS12_add_friendlyname(key_bag, fname, fname_len);
                            if (sk_PKCS12_SAFEBAG_push(key_bags, key_bag) > 0) {
                                key_bag = NULL;
                            } else {
                                PKCS12_SAFEBAG_free(key_bag);
                                key_bag = NULL;
                            }
                        }
                    }
                }
            } else {
                key_bag = PKCS12_add_key(&key_bags, pkey, 0, PKCS12_DEFAULT_ITER,
                                         NID_pbe_WithSHA1And3_Key_TripleDES_CBC, pass_buf);
                if (key_bag != NULL) {
                    (void)PKCS12_add_localkeyid(key_bag, keyid, (int)keyid_len);
                    if (fname != NULL) (void)PKCS12_add_friendlyname(key_bag, fname, fname_len);
                    key_bag = NULL; /* 已由 PKCS12_add_key 放入 key_bags */
                }
            }

            cert_bag = (cert_bags != NULL) ? PKCS12_SAFEBAG_create_cert(user_cert) : NULL;
            if (cert_bag != NULL) {
                (void)PKCS12_add_localkeyid(cert_bag, keyid, (int)keyid_len);
                if (fname != NULL) (void)PKCS12_add_friendlyname(cert_bag, fname, fname_len);
                if (sk_PKCS12_SAFEBAG_push(cert_bags, cert_bag) > 0) {
                    cert_bag = NULL;
                } else {
                    PKCS12_SAFEBAG_free(cert_bag);
                    cert_bag = NULL;
                }
            }
            for (i = 0U; cert_bags != NULL && ca_stack != NULL && i < (size_t)sk_X509_num(ca_stack); ++i) {
                if (PKCS12_add_cert(&cert_bags, sk_X509_value(ca_stack, (int)i)) == NULL) {
                    sk_PKCS12_SAFEBAG_pop_free(cert_bags, PKCS12_SAFEBAG_free);
                    cert_bags = NULL;
                    break;
                }
            }
            if (key_bags != NULL && sk_PKCS12_SAFEBAG_num(key_bags) > 0 &&
                cert_bags != NULL && sk_PKCS12_SAFEBAG_num(cert_bags) > 0) {
                key_safe = PKCS12_pack_p7data(key_bags);
                cert_safe = is_rc2
                    ? cis_p12_rc2_pack_cert_p7(pass_buf, pass_len, kdf_iter, cert_bags)
                    : PKCS12_pack_p7encdata(enc_nid, pass_buf, pass_len,
                                              NULL, 0, kdf_iter, cert_bags);
                safes = sk_PKCS7_new_null();
                if (key_safe != NULL && cert_safe != NULL && safes != NULL) {
                    if (sk_PKCS7_push(safes, cert_safe) > 0) {
                        cert_safe = NULL;
                        if (sk_PKCS7_push(safes, key_safe) > 0) {
                            key_safe = NULL;
                            p12 = PKCS12_add_safes(safes, 0);
                        }
                    }
                }
            }
            PKCS12_SAFEBAG_free(key_bag);
            PKCS12_SAFEBAG_free(cert_bag);
            X509_SIG_free(p8sig);
            PKCS8_PRIV_KEY_INFO_free(p8);
            PKCS7_free(key_safe);
            PKCS7_free(cert_safe);
            sk_PKCS7_pop_free(safes, PKCS7_free);
            sk_PKCS12_SAFEBAG_pop_free(key_bags, PKCS12_SAFEBAG_free);
            sk_PKCS12_SAFEBAG_pop_free(cert_bags, PKCS12_SAFEBAG_free);
        }
    } else {
        /* mac_iter 传 -1 跳过默认 SHA-1 MAC，再显式写入对应算法的 MAC */
        p12 = PKCS12_create(pass_buf, name_buf[0] != '\0' ? name_buf : NULL,
                            pkey, user_cert, ca_stack, enc_nid, enc_nid,
                            kdf_iter, -1, 0);
    }

    if (p12 == NULL ||
        PKCS12_set_mac(p12, pass_buf, (int)strlen(pass_buf), NULL, 0,
                       kdf_iter, mac_md) != 1) {
        set_err(err_buf, err_cap, "生成 PKCS#12 归档包失败");
        goto cleanup;
    }

    out_fd = open(out_p12_path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (out_fd < 0) {
        set_err(err_buf, err_cap, "安全创建 PKCS#12 文件失败");
        rc = CIS_CLI_ERR_IO;
        goto cleanup;
    }
    (void)fchmod(out_fd, 0600);
    out_bio = BIO_new_fd(out_fd, BIO_CLOSE);
    if (out_bio == NULL) {
        (void)close(out_fd);
        set_err(err_buf, err_cap, "创建 PKCS#12 写入流失败");
        rc = CIS_CLI_ERR_IO;
        goto cleanup;
    }
    if (i2d_PKCS12_bio(out_bio, p12) != 1) {
        set_err(err_buf, err_cap, "写入 PKCS#12 文件失败");
        rc = CIS_CLI_ERR_IO;
        goto cleanup;
    }
    rc = CIS_CLI_OK;

cleanup:
    BIO_free(out_bio);
    PKCS12_free(p12);
    sk_X509_pop_free(ca_stack, X509_free);
    X509_free(user_cert);
    EVP_PKEY_free(pkey);
    OPENSSL_cleanse(priv_der, sizeof(priv_der));
    OPENSSL_cleanse(pass_buf, sizeof(pass_buf));
    ERR_clear_error();
    return rc;
}


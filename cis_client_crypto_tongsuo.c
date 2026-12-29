/*
 * 中文模块说明：Tongsuo/OpenSSL 客户端密码学实现（SM2 与真实 WAPI 1.0 ECDSA-192）。
 * 包含密钥生成、精简 P10（固定 CN=cis-client-csr）、SM3 摘要与 8 位短指纹、
 * Challenge 原文签名（含 WAPI 1.0 e = SHA256(msg) mod n）及证书/私钥公钥配对校验。
 * WAPI 1.0 曲线与 OID 参数严格对齐 config/curves/wapi1-ecdsa192.conf 与服务端实现。
 */
#include "cis_cert_client.h"
#include "cis_client_asn1_wapi.h"
#include <openssl/asn1.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/objects.h>
#include <openssl/param_build.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include <stdio.h>
#include <string.h>

/* 写入错误描述。 */
static void set_crypto_err(char *buf, size_t cap, const char *msg)
{
    if (buf != NULL && cap > 0U) (void)snprintf(buf, cap, "%s", msg);
}

/* 使用真实 WAPI 1.0 显式曲线参数构造 EVP_PKEY（支持仅参数/仅公钥/完整密钥对）。 */
static EVP_PKEY *wapi_make_pkey(const uint8_t *priv24, const uint8_t *pub49)
{
    OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
    OSSL_PARAM *params = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *pkey = NULL;
    BIGNUM *p = NULL, *a = NULL, *b = NULL, *n = NULL, *h = BN_new(), *d = NULL;
    int sel = EVP_PKEY_KEY_PARAMETERS;

    if (bld == NULL || h == NULL || BN_set_word(h, 1) != 1 ||
        BN_hex2bn(&p, cis_cli_wapi1_p) == 0 || BN_hex2bn(&a, cis_cli_wapi1_a) == 0 ||
        BN_hex2bn(&b, cis_cli_wapi1_b) == 0 || BN_hex2bn(&n, cis_cli_wapi1_n) == 0) {
        goto cleanup;
    }
    if (OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_EC_FIELD_TYPE,
                                        SN_X9_62_prime_field, 0) != 1 ||
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_EC_P, p) != 1 ||
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_EC_A, a) != 1 ||
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_EC_B, b) != 1 ||
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_EC_ORDER, n) != 1 ||
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_EC_COFACTOR, h) != 1 ||
        OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_EC_GENERATOR,
                                         cis_cli_wapi1_g, sizeof(cis_cli_wapi1_g)) != 1) {
        goto cleanup;
    }
    if (pub49 != NULL) {
        if (OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, pub49, 49U) != 1)
            goto cleanup;
        sel = EVP_PKEY_PUBLIC_KEY;
    }
    if (priv24 != NULL) {
        d = BN_bin2bn(priv24, 24, NULL);
        if (d == NULL || OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, d) != 1)
            goto cleanup;
        sel = EVP_PKEY_KEYPAIR;
    }
    params = OSSL_PARAM_BLD_to_param(bld);
    ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    if (params == NULL || ctx == NULL ||
        EVP_PKEY_fromdata_init(ctx) <= 0 ||
        EVP_PKEY_fromdata(ctx, &pkey, sel, params) <= 0) {
        EVP_PKEY_free(pkey);
        pkey = NULL;
    }

cleanup:
    EVP_PKEY_CTX_free(ctx);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    BN_clear_free(d);
    BN_free(p); BN_free(a); BN_free(b); BN_free(n); BN_free(h);
    return pkey;
}

/* 编码命名 OID 形式的 WAPI 1.0 PKCS#8（114B）与 SPKI 公钥（76B），与 SPCS 格式完全互通。 */
static int encode_wapi_keypair_der(
    const uint8_t priv24[24], const uint8_t pub49[49],
    uint8_t *priv_der, size_t priv_cap, size_t *priv_len,
    uint8_t *pub_der, size_t pub_cap, size_t *pub_len)
{
    static const uint8_t k_alg_id[22] = {
        0x30, 0x14,
        0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
        0x06, 0x09, 0x2A, 0x81, 0x1C, 0xD7, 0x63, 0x01, 0x01, 0x02, 0x01
    };
    if (priv_cap < 114U || pub_cap < 76U) return 0;

    /* SPKI (76B): 30 4A | AlgId(22B) | 03 32 00 <pub49> */
    pub_der[0] = 0x30U; pub_der[1] = 0x4AU;
    memcpy(pub_der + 2U, k_alg_id, sizeof(k_alg_id));
    pub_der[24] = 0x03U; pub_der[25] = 0x32U; pub_der[26] = 0x00U;
    memcpy(pub_der + 27U, pub49, 49U);
    *pub_len = 76U;

    /* PKCS#8 (114B): 30 70 | 02 01 00 | AlgId(22B) | 04 55 | 30 53 02 01 01 04 18 <priv24> A1 34 03 32 00 <pub49> */
    priv_der[0] = 0x30U; priv_der[1] = 0x70U;
    priv_der[2] = 0x02U; priv_der[3] = 0x01U; priv_der[4] = 0x00U;
    memcpy(priv_der + 5U, k_alg_id, sizeof(k_alg_id));
    priv_der[27] = 0x04U; priv_der[28] = 0x55U;
    priv_der[29] = 0x30U; priv_der[30] = 0x53U;
    priv_der[31] = 0x02U; priv_der[32] = 0x01U; priv_der[33] = 0x01U;
    priv_der[34] = 0x04U; priv_der[35] = 0x18U;
    memcpy(priv_der + 36U, priv24, 24U);
    priv_der[60] = 0xA1U; priv_der[61] = 0x34U;
    priv_der[62] = 0x03U; priv_der[63] = 0x32U; priv_der[64] = 0x00U;
    memcpy(priv_der + 65U, pub49, 49U);
    *priv_len = 114U;
    return 1;
}

/* 严格解析 PKCS#8 私钥 DER（兼容标准 SM2 与命名 OID WAPI 1.0）。 */
static EVP_PKEY *load_priv_der(const uint8_t *der, size_t len)
{
    const unsigned char *p = der;
    EVP_PKEY *pk;
    if (der == NULL || len == 0U) return NULL;
    if (cis_cli_has_wapi1_oid(der, len)) {
        uint8_t priv24[24], pub49[49];
        int ok = cis_cli_parse_wapi1_pkcs8(der, len, priv24, pub49);
        pk = ok ? wapi_make_pkey(priv24, pub49) : NULL;
        cis_cli_memzero(priv24, sizeof(priv24));
        return pk;
    }
    pk = d2i_AutoPrivateKey(NULL, &p, (long)len);
    if (pk == NULL || p != der + len) {
        EVP_PKEY_free(pk);
        return NULL;
    }
    return pk;
}

/* 对 WAPI 1.0 计算 e = SHA-256(msg) mod n 并执行 ECDSA 签名。 */
static cis_cli_err_t wapi_sign_raw(
    EVP_PKEY *pk, const uint8_t *msg, size_t msg_len,
    uint8_t *out_sig, size_t sig_cap, size_t *out_sig_len)
{
    uint8_t hash[SHA256_DIGEST_LENGTH], e24[24];
    BIGNUM *bh = NULL, *bn = NULL, *rem = NULL;
    BN_CTX *bctx = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    size_t slen = sig_cap;
    int ok = 0;

    if (SHA256(msg, msg_len, hash) == NULL) return CIS_CLI_ERR_CRYPTO;
    bh = BN_bin2bn(hash, SHA256_DIGEST_LENGTH, NULL);
    rem = BN_new();
    bctx = BN_CTX_new();
    if (bh != NULL && BN_hex2bn(&bn, cis_cli_wapi1_n) != 0 && rem != NULL && bctx != NULL &&
        BN_mod(rem, bh, bn, bctx) == 1 && BN_bn2binpad(rem, e24, 24) == 24) {
        ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pk, NULL);
        if (ctx != NULL && EVP_PKEY_sign_init(ctx) == 1 &&
            EVP_PKEY_sign(ctx, out_sig, &slen, e24, sizeof(e24)) == 1) {
            *out_sig_len = slen;
            ok = 1;
        }
    }
    EVP_PKEY_CTX_free(ctx);
    BN_free(bh); BN_free(bn); BN_free(rem); BN_CTX_free(bctx);
    ERR_clear_error();
    return ok ? CIS_CLI_OK : CIS_CLI_ERR_CRYPTO;
}

/* 拼装 WAPI 1.0 外层带签名 CSR DER（AlgorithmIdentifier = 1.2.156.11235.1.1.1 + NULL）。 */
static int assemble_wapi_csr_der(
    const uint8_t *tbs, int tbs_len, const uint8_t *sig, size_t sig_len,
    uint8_t *out_csr, size_t csr_cap, size_t *out_len)
{
    const unsigned char *p = tbs;
    ASN1_SEQUENCE_ANY *outer = sk_ASN1_TYPE_new_null();
    ASN1_TYPE *tbs_t = d2i_ASN1_TYPE(NULL, &p, tbs_len);
    X509_ALGOR *alg = X509_ALGOR_new();
    ASN1_OBJECT *oid = OBJ_txt2obj(cis_cli_wapi1_sig_oid, 1);
    ASN1_BIT_STRING *bs = ASN1_BIT_STRING_new();
    ASN1_TYPE *alg_t = NULL, *sig_t = ASN1_TYPE_new();
    unsigned char *alg_der = NULL, *final_der = NULL;
    int alg_len = 0, final_len = 0, ok = 0;

    if (outer == NULL || tbs_t == NULL || alg == NULL || oid == NULL || bs == NULL || sig_t == NULL)
        goto done;
    if (X509_ALGOR_set0(alg, oid, V_ASN1_NULL, NULL) != 1) goto done;
    oid = NULL;
    alg_len = i2d_X509_ALGOR(alg, &alg_der);
    p = alg_der;
    alg_t = (alg_len > 0 && alg_der != NULL) ? d2i_ASN1_TYPE(NULL, &p, alg_len) : NULL;
    if (alg_t == NULL || ASN1_BIT_STRING_set(bs, (unsigned char *)sig, (int)sig_len) != 1)
        goto done;
    bs->flags &= ~(ASN1_STRING_FLAG_BITS_LEFT | 0x07);
    bs->flags |= ASN1_STRING_FLAG_BITS_LEFT;
    ASN1_TYPE_set(sig_t, V_ASN1_BIT_STRING, bs);
    bs = NULL;

    if (sk_ASN1_TYPE_push(outer, tbs_t) > 0) {
        tbs_t = NULL;
        if (sk_ASN1_TYPE_push(outer, alg_t) > 0) {
            alg_t = NULL;
            if (sk_ASN1_TYPE_push(outer, sig_t) > 0) {
                sig_t = NULL;
                final_len = i2d_ASN1_SEQUENCE_ANY(outer, &final_der);
                if (final_len > 0 && final_der != NULL && (size_t)final_len <= csr_cap) {
                    memcpy(out_csr, final_der, (size_t)final_len);
                    *out_len = (size_t)final_len;
                    ok = 1;
                }
            }
        }
    }

done:
    OPENSSL_free(final_der);
    OPENSSL_free(alg_der);
    ASN1_BIT_STRING_free(bs);
    ASN1_OBJECT_free(oid);
    X509_ALGOR_free(alg);
    ASN1_TYPE_free(tbs_t);
    ASN1_TYPE_free(alg_t);
    ASN1_TYPE_free(sig_t);
    sk_ASN1_TYPE_pop_free(outer, ASN1_TYPE_free);
    return ok;
}

/* 生成 SM2 或真实 WAPI 1.0 ECDSA-192 密钥对并导出 PKCS#8 私钥与 SPKI 公钥 DER。 */
cis_cli_err_t cis_cli_gen_keypair(
    cis_cli_suite_t suite,
    uint8_t *priv_der, size_t priv_cap, size_t *priv_len,
    uint8_t *pub_der, size_t pub_cap, size_t *pub_len,
    char *err_buf, size_t err_cap)
{
    EVP_PKEY *pk = NULL, *param_pk = NULL;
    EVP_PKEY_CTX *kctx = NULL;
    PKCS8_PRIV_KEY_INFO *p8 = NULL;
    unsigned char *cur;
    int n_priv, n_pub;
    cis_cli_err_t rc = CIS_CLI_ERR_CRYPTO;

    if (priv_der == NULL || priv_len == NULL || pub_der == NULL || pub_len == NULL)
        return CIS_CLI_ERR_ARG;
    *priv_len = 0U;
    *pub_len = 0U;

    if (suite == CIS_CLI_SUITE_WAPI192) {
        BIGNUM *d = NULL;
        uint8_t priv24[24], pub49[49];
        size_t pt_len = 0U;
        param_pk = wapi_make_pkey(NULL, NULL);
        kctx = param_pk != NULL ? EVP_PKEY_CTX_new_from_pkey(NULL, param_pk, NULL) : NULL;
        if (kctx == NULL || EVP_PKEY_keygen_init(kctx) != 1 || EVP_PKEY_keygen(kctx, &pk) != 1) {
            set_crypto_err(err_buf, err_cap, "生成 WAPI 1.0 密钥对失败");
            goto cleanup;
        }
        if (EVP_PKEY_get_bn_param(pk, OSSL_PKEY_PARAM_PRIV_KEY, &d) != 1 ||
            BN_bn2binpad(d, priv24, 24) != 24 ||
            EVP_PKEY_get_octet_string_param(pk, OSSL_PKEY_PARAM_PUB_KEY, pub49, sizeof(pub49), &pt_len) != 1 ||
            pt_len != 49U || pub49[0] != 0x04U) {
            BN_clear_free(d);
            set_crypto_err(err_buf, err_cap, "导出 WAPI 1.0 密钥分量失败");
            goto cleanup;
        }
        BN_clear_free(d);
        if (!encode_wapi_keypair_der(priv24, pub49, priv_der, priv_cap, priv_len, pub_der, pub_cap, pub_len)) {
            rc = CIS_CLI_ERR_SIZE;
            set_crypto_err(err_buf, err_cap, "WAPI 1.0 密钥输出缓冲区不足");
        } else {
            rc = CIS_CLI_OK;
        }
        cis_cli_memzero(priv24, sizeof(priv24));
        goto cleanup;
    }

    pk = EVP_PKEY_Q_keygen(NULL, NULL, "SM2");
    if (pk == NULL) {
        set_crypto_err(err_buf, err_cap, "生成 SM2 密钥对失败");
        goto cleanup;
    }
    p8 = EVP_PKEY2PKCS8(pk);
    n_priv = p8 != NULL ? i2d_PKCS8_PRIV_KEY_INFO(p8, NULL) : -1;
    n_pub = i2d_PUBKEY(pk, NULL);
    if (n_priv <= 0 || n_pub <= 0) {
        set_crypto_err(err_buf, err_cap, "编码 SM2 密钥 DER 失败");
        goto cleanup;
    }
    if ((size_t)n_priv > priv_cap || (size_t)n_pub > pub_cap) {
        rc = CIS_CLI_ERR_SIZE;
        set_crypto_err(err_buf, err_cap, "输出缓冲区不足");
        goto cleanup;
    }
    cur = priv_der;
    if (i2d_PKCS8_PRIV_KEY_INFO(p8, &cur) != n_priv) goto cleanup;
    cur = pub_der;
    if (i2d_PUBKEY(pk, &cur) != n_pub) goto cleanup;
    *priv_len = (size_t)n_priv;
    *pub_len = (size_t)n_pub;
    rc = CIS_CLI_OK;

cleanup:
    PKCS8_PRIV_KEY_INFO_free(p8);
    EVP_PKEY_CTX_free(kctx);
    EVP_PKEY_free(pk);
    EVP_PKEY_free(param_pk);
    ERR_clear_error();
    return rc;
}

/* 构造精简 P10/CSR（固定 CN=cis-client-csr，支持 SM2 与真实 WAPI 1.0 命名 OID + mod n 签名）。 */
cis_cli_err_t cis_cli_build_minimal_p10(
    cis_cli_suite_t suite,
    const uint8_t *priv_der, size_t priv_len,
    uint8_t *out_csr, size_t csr_cap, size_t *out_len,
    char *err_buf, size_t err_cap)
{
    EVP_PKEY *pk = NULL;
    X509_REQ *req = NULL;
    X509_NAME *name = NULL;
    unsigned char *cur = NULL, *tbs = NULL;
    int der_len = 0, tbs_len = 0;
    cis_cli_err_t rc = CIS_CLI_ERR_CRYPTO;

    if (priv_der == NULL || out_csr == NULL || out_len == NULL) return CIS_CLI_ERR_ARG;
    *out_len = 0U;
    pk = load_priv_der(priv_der, priv_len);
    req = X509_REQ_new();
    if (pk == NULL || req == NULL) {
        set_crypto_err(err_buf, err_cap, "加载私钥或初始化 CSR 对象失败");
        goto cleanup;
    }
    if (X509_REQ_set_version(req, 0L) != 1 || X509_REQ_set_pubkey(req, pk) != 1) {
        set_crypto_err(err_buf, err_cap, "设置 CSR 版本或公钥失败");
        goto cleanup;
    }
    name = X509_REQ_get_subject_name(req);
    if (name == NULL ||
        X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                   (const unsigned char *)"cis-client-csr", -1, -1, 0) != 1) {
        set_crypto_err(err_buf, err_cap, "写入精简 CSR Subject CN 失败");
        goto cleanup;
    }

    if (suite == CIS_CLI_SUITE_WAPI192) {
        uint8_t pub49[49], sig[128];
        size_t pt_len = 0U, sig_len = 0U;
        ASN1_OBJECT *coid = OBJ_txt2obj(cis_cli_wapi1_curve_oid, 1);
        unsigned char *pt_dup = NULL;
        if (EVP_PKEY_get_octet_string_param(pk, OSSL_PKEY_PARAM_PUB_KEY, pub49, sizeof(pub49), &pt_len) != 1 ||
            pt_len != 49U || coid == NULL || (pt_dup = OPENSSL_memdup(pub49, 49U)) == NULL ||
            X509_REQ_sign(req, pk, EVP_sha256()) <= 0 ||
            X509_PUBKEY_set0_param(X509_REQ_get_X509_PUBKEY(req),
                                   OBJ_nid2obj(NID_X9_62_id_ecPublicKey),
                                   V_ASN1_OBJECT, coid, pt_dup, 49) != 1) {
            ASN1_OBJECT_free(coid);
            OPENSSL_free(pt_dup);
            set_crypto_err(err_buf, err_cap, "构造 WAPI 1.0 CSR 公钥参数失败");
            goto cleanup;
        }
        tbs_len = i2d_re_X509_REQ_tbs(req, &tbs);
        if (tbs_len <= 0 || tbs == NULL ||
            wapi_sign_raw(pk, tbs, (size_t)tbs_len, sig, sizeof(sig), &sig_len) != CIS_CLI_OK ||
            !assemble_wapi_csr_der(tbs, tbs_len, sig, sig_len, out_csr, csr_cap, out_len)) {
            set_crypto_err(err_buf, err_cap, "WAPI 1.0 CSR 签名或 DER 拼装失败");
            goto cleanup;
        }
        rc = CIS_CLI_OK;
        goto cleanup;
    }

    if (X509_REQ_sign(req, pk, EVP_sm3()) <= 0) {
        set_crypto_err(err_buf, err_cap, "SM2 自签名 CSR 失败");
        goto cleanup;
    }
    der_len = i2d_X509_REQ(req, NULL);
    if (der_len <= 0 || (size_t)der_len > csr_cap) {
        rc = CIS_CLI_ERR_SIZE;
        set_crypto_err(err_buf, err_cap, "CSR DER 超出缓冲区上限");
        goto cleanup;
    }
    cur = out_csr;
    if (i2d_X509_REQ(req, &cur) != der_len) goto cleanup;
    *out_len = (size_t)der_len;
    rc = CIS_CLI_OK;

cleanup:
    OPENSSL_free(tbs);
    X509_REQ_free(req);
    EVP_PKEY_free(pk);
    ERR_clear_error();
    return rc;
}

/* 计算数据 32 字节 SM3 摘要。 */
cis_cli_err_t cis_cli_digest_sm3(const uint8_t *data, size_t len, uint8_t out[32])
{
    unsigned int dlen = 0U;
    if (data == NULL || out == NULL) return CIS_CLI_ERR_ARG;
    if (EVP_Digest(data, len, out, &dlen, EVP_sm3(), NULL) != 1 || dlen != 32U) {
        ERR_clear_error();
        return CIS_CLI_ERR_CRYPTO;
    }
    return CIS_CLI_OK;
}

/* 使用 PKCS#8 私钥 DER 对 Challenge 原文按对应算法套件签名。 */
cis_cli_err_t cis_cli_sign_message(
    cis_cli_suite_t suite,
    const uint8_t *priv_der, size_t priv_len,
    const uint8_t *msg, size_t msg_len,
    uint8_t *out_sig, size_t sig_cap, size_t *out_sig_len,
    char *err_buf, size_t err_cap)
{
    EVP_PKEY *pk = NULL;
    EVP_MD_CTX *mctx = NULL;
    size_t slen = sig_cap;
    cis_cli_err_t rc = CIS_CLI_ERR_CRYPTO;

    if (priv_der == NULL || msg == NULL || out_sig == NULL || out_sig_len == NULL)
        return CIS_CLI_ERR_ARG;
    *out_sig_len = 0U;
    pk = load_priv_der(priv_der, priv_len);
    if (pk == NULL) {
        set_crypto_err(err_buf, err_cap, "加载签名私钥失败");
        return CIS_CLI_ERR_CRYPTO;
    }
    if (suite == CIS_CLI_SUITE_WAPI192 || cis_cli_has_wapi1_oid(priv_der, priv_len)) {
        rc = wapi_sign_raw(pk, msg, msg_len, out_sig, sig_cap, out_sig_len);
        EVP_PKEY_free(pk);
        if (rc != CIS_CLI_OK) set_crypto_err(err_buf, err_cap, "WAPI 1.0 签名失败");
        return rc;
    }
    mctx = EVP_MD_CTX_new();
    if (mctx == NULL ||
        EVP_DigestSignInit(mctx, NULL, EVP_sm3(), NULL, pk) <= 0 ||
        EVP_DigestSignUpdate(mctx, msg, msg_len) <= 0 ||
        EVP_DigestSignFinal(mctx, out_sig, &slen) <= 0) {
        set_crypto_err(err_buf, err_cap, "SM2/SM3 签名失败");
        goto cleanup;
    }
    *out_sig_len = slen;
    rc = CIS_CLI_OK;

cleanup:
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pk);
    ERR_clear_error();
    return rc;
}

/* 验证 X.509 DER 证书内嵌公钥与本地 PKCS#8 私钥是否严格配对（兼容命名 OID WAPI 1.0）。 */
cis_cli_err_t cis_cli_verify_cert_matches_key(
    const uint8_t *cert_der, size_t cert_len,
    const uint8_t *priv_der, size_t priv_len)
{
    const unsigned char *p = cert_der;
    X509 *cert = NULL;
    EVP_PKEY *cert_pub = NULL, *priv = NULL;
    int eq = 0;

    if (cert_der == NULL || cert_len == 0U || priv_der == NULL || priv_len == 0U)
        return CIS_CLI_ERR_ARG;
    cert = d2i_X509(NULL, &p, (long)cert_len);
    if (cert == NULL || p != cert_der + cert_len) {
        X509_free(cert);
        ERR_clear_error();
        return CIS_CLI_ERR_VERIFY;
    }
    priv = load_priv_der(priv_der, priv_len);
    if (priv == NULL) {
        X509_free(cert);
        ERR_clear_error();
        return CIS_CLI_ERR_VERIFY;
    }

    if (cis_cli_has_wapi1_oid(cert_der, cert_len)) {
        ASN1_OBJECT *alg_oid = NULL;
        const unsigned char *pt = NULL;
        int pt_len = 0;
        uint8_t priv_pub[49];
        size_t priv_pub_len = 0U;
        if (X509_PUBKEY_get0_param(&alg_oid, &pt, &pt_len, NULL, X509_get_X509_PUBKEY(cert)) == 1 &&
            pt != NULL && pt_len == 49 &&
            EVP_PKEY_get_octet_string_param(priv, OSSL_PKEY_PARAM_PUB_KEY,
                                            priv_pub, sizeof(priv_pub), &priv_pub_len) == 1 &&
            priv_pub_len == 49U && memcmp(pt, priv_pub, 49U) == 0) {
            eq = 1;
        }
    } else {
        cert_pub = X509_get_pubkey(cert);
        eq = (cert_pub != NULL && EVP_PKEY_eq(cert_pub, priv) == 1) ? 1 : 0;
    }

    EVP_PKEY_free(cert_pub);
    EVP_PKEY_free(priv);
    X509_free(cert);
    ERR_clear_error();
    return eq == 1 ? CIS_CLI_OK : CIS_CLI_ERR_VERIFY;
}

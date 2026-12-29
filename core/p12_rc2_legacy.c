/* 中文模块说明：RFC 2268 RC2-40-CBC 与 RFC 7292 PKCS#12 KDF 证书包加解密实现。 */
#include "p12_rc2_legacy.h"

#include <limits.h>
#include <openssl/asn1.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define CIS_OID_PBE_SHA1_RC2_40 "1.2.840.113549.1.12.1.6"
#define CIS_P12_RC2_MAX_ITER 1000000
#define CIS_P12_RC2_MAX_PASSLEN 256
#define CIS_P12_RC2_MAX_SALTLEN 256

/* RFC 2268 标准置换表 PITABLE。 */
static const uint8_t RC2_PITABLE[256] = {
    0xd9, 0x78, 0xf9, 0xc4, 0x19, 0xdd, 0xb5, 0xed, 0x28, 0xe9, 0xfd, 0x79, 0x4a, 0xa0, 0xd8, 0x9d,
    0xc6, 0x7e, 0x37, 0x83, 0x2b, 0x76, 0x53, 0x8e, 0x62, 0x4c, 0x64, 0x88, 0x44, 0x8b, 0xfb, 0xa2,
    0x17, 0x9a, 0x59, 0xf5, 0x87, 0xb3, 0x4f, 0x13, 0x61, 0x45, 0x6d, 0x8d, 0x09, 0x81, 0x7d, 0x32,
    0xbd, 0x8f, 0x40, 0xeb, 0x86, 0xb7, 0x7b, 0x0b, 0xf0, 0x95, 0x21, 0x22, 0x5c, 0x6b, 0x4e, 0x82,
    0x54, 0xd6, 0x65, 0x93, 0xce, 0x60, 0xb2, 0x1c, 0x73, 0x56, 0xc0, 0x14, 0xa7, 0x8c, 0xf1, 0xdc,
    0x12, 0x75, 0xca, 0x1f, 0x3b, 0xbe, 0xe4, 0xd1, 0x42, 0x3d, 0xd4, 0x30, 0xa3, 0x3c, 0xb6, 0x26,
    0x6f, 0xbf, 0x0e, 0xda, 0x46, 0x69, 0x07, 0x57, 0x27, 0xf2, 0x1d, 0x9b, 0xbc, 0x94, 0x43, 0x03,
    0xf8, 0x11, 0xc7, 0xf6, 0x90, 0xef, 0x3e, 0xe7, 0x06, 0xc3, 0xd5, 0x2f, 0xc8, 0x66, 0x1e, 0xd7,
    0x08, 0xe8, 0xea, 0xde, 0x80, 0x52, 0xee, 0xf7, 0x84, 0xaa, 0x72, 0xac, 0x35, 0x4d, 0x6a, 0x2a,
    0x96, 0x1a, 0xd2, 0x71, 0x5a, 0x15, 0x49, 0x74, 0x4b, 0x9f, 0xd0, 0x5e, 0x04, 0x18, 0xa4, 0xec,
    0xc2, 0xe0, 0x41, 0x6e, 0x0f, 0x51, 0xcb, 0xcc, 0x24, 0x91, 0xaf, 0x50, 0xa1, 0xf4, 0x70, 0x39,
    0x99, 0x7c, 0x3a, 0x85, 0x23, 0xb8, 0xb4, 0x7a, 0xfc, 0x02, 0x36, 0x5b, 0x25, 0x55, 0x97, 0x31,
    0x2d, 0x5d, 0xfa, 0x98, 0xe3, 0x8a, 0x92, 0xae, 0x05, 0xdf, 0x29, 0x10, 0x67, 0x6c, 0xba, 0xc9,
    0xd3, 0x00, 0xe6, 0xcf, 0xe1, 0x9e, 0xa8, 0x2c, 0x63, 0x16, 0x01, 0x3f, 0x58, 0xe2, 0x89, 0xa9,
    0x0d, 0x38, 0x34, 0x1b, 0xab, 0x33, 0xff, 0xb0, 0xbb, 0x48, 0x0c, 0x5f, 0xb9, 0xb1, 0xcd, 0x2e,
    0xc5, 0xf3, 0xdb, 0x47, 0xe5, 0xa5, 0x9c, 0x77, 0x0a, 0xa6, 0x20, 0x68, 0xfe, 0x7f, 0xc1, 0xad
};

static uint16_t rc2_rotl16(uint16_t x, unsigned int s)
{
    return (uint16_t)((x << s) | (x >> (16U - s)));
}

static uint16_t rc2_rotr16(uint16_t x, unsigned int s)
{
    return (uint16_t)((x >> s) | (x << (16U - s)));
}

/* 按 RFC 2268 扩展 40-bit（5 字节）RC2 密钥为 64 个 16-bit 子密钥。 */
static void rc2_40_key_schedule(const uint8_t key5[5], uint16_t k[64])
{
    uint8_t l[128];
    int i;
    memcpy(l, key5, 5U);
    for (i = 5; i < 128; ++i)
        l[i] = RC2_PITABLE[(uint8_t)(l[i - 1] + l[i - 5])];
    l[123] = RC2_PITABLE[l[123]];
    for (i = 122; i >= 0; --i)
        l[i] = RC2_PITABLE[(uint8_t)(l[i + 1] ^ l[i + 5])];
    for (i = 0; i < 64; ++i)
        k[i] = (uint16_t)l[2 * i] | ((uint16_t)l[2 * i + 1] << 8U);
    OPENSSL_cleanse(l, sizeof(l));
}

static void rc2_mix(uint16_t r[4], const uint16_t k[64], int *j)
{
    r[0] = rc2_rotl16((uint16_t)(r[0] + k[(*j)++] + (r[3] & r[2]) + ((~r[3]) & r[1])), 1U);
    r[1] = rc2_rotl16((uint16_t)(r[1] + k[(*j)++] + (r[0] & r[3]) + ((~r[0]) & r[2])), 2U);
    r[2] = rc2_rotl16((uint16_t)(r[2] + k[(*j)++] + (r[1] & r[0]) + ((~r[1]) & r[3])), 3U);
    r[3] = rc2_rotl16((uint16_t)(r[3] + k[(*j)++] + (r[2] & r[1]) + ((~r[2]) & r[0])), 5U);
}

static void rc2_mash(uint16_t r[4], const uint16_t k[64])
{
    r[0] = (uint16_t)(r[0] + k[r[3] & 63U]);
    r[1] = (uint16_t)(r[1] + k[r[0] & 63U]);
    r[2] = (uint16_t)(r[2] + k[r[1] & 63U]);
    r[3] = (uint16_t)(r[3] + k[r[2] & 63U]);
}

static void rc2_rmix(uint16_t r[4], const uint16_t k[64], int *j)
{
    r[3] = (uint16_t)(rc2_rotr16(r[3], 5U) - k[(*j)--] - (r[2] & r[1]) - ((~r[2]) & r[0]));
    r[2] = (uint16_t)(rc2_rotr16(r[2], 3U) - k[(*j)--] - (r[1] & r[0]) - ((~r[1]) & r[3]));
    r[1] = (uint16_t)(rc2_rotr16(r[1], 2U) - k[(*j)--] - (r[0] & r[3]) - ((~r[0]) & r[2]));
    r[0] = (uint16_t)(rc2_rotr16(r[0], 1U) - k[(*j)--] - (r[3] & r[2]) - ((~r[3]) & r[1]));
}

static void rc2_rmash(uint16_t r[4], const uint16_t k[64])
{
    r[3] = (uint16_t)(r[3] - k[r[2] & 63U]);
    r[2] = (uint16_t)(r[2] - k[r[1] & 63U]);
    r[1] = (uint16_t)(r[1] - k[r[0] & 63U]);
    r[0] = (uint16_t)(r[0] - k[r[3] & 63U]);
}

static void rc2_encrypt_block(const uint16_t k[64], const uint8_t in[8], uint8_t out[8])
{
    uint16_t r[4];
    int i, j = 0;
    for (i = 0; i < 4; ++i)
        r[i] = (uint16_t)in[2 * i] | ((uint16_t)in[2 * i + 1] << 8U);
    for (i = 0; i < 5; ++i) rc2_mix(r, k, &j);
    rc2_mash(r, k);
    for (i = 0; i < 6; ++i) rc2_mix(r, k, &j);
    rc2_mash(r, k);
    for (i = 0; i < 5; ++i) rc2_mix(r, k, &j);
    for (i = 0; i < 4; ++i) {
        out[2 * i] = (uint8_t)(r[i] & 0xFFU);
        out[2 * i + 1] = (uint8_t)(r[i] >> 8U);
    }
}

static void rc2_decrypt_block(const uint16_t k[64], const uint8_t in[8], uint8_t out[8])
{
    uint16_t r[4];
    int i, j = 63;
    for (i = 0; i < 4; ++i)
        r[i] = (uint16_t)in[2 * i] | ((uint16_t)in[2 * i + 1] << 8U);
    for (i = 0; i < 5; ++i) rc2_rmix(r, k, &j);
    rc2_rmash(r, k);
    for (i = 0; i < 6; ++i) rc2_rmix(r, k, &j);
    rc2_rmash(r, k);
    for (i = 0; i < 5; ++i) rc2_rmix(r, k, &j);
    for (i = 0; i < 4; ++i) {
        out[2 * i] = (uint8_t)(r[i] & 0xFFU);
        out[2 * i + 1] = (uint8_t)(r[i] >> 8U);
    }
}

/* RFC 7292 Appendix B PKCS#12 KDF（SHA-1，u=20, v=64）。 */
static int pkcs12_kdf_sha1(const char *pass, int passlen,
                           const uint8_t *salt, int saltlen,
                           uint8_t id, int iter, uint8_t *out, int outlen)
{
    const EVP_MD *md = EVP_sha1();
    EVP_MD_CTX *ctx = NULL;
    uint8_t d[64], a[20], b[64];
    uint8_t *i_buf = NULL;
    int s_len, p_len, i_len, pos = 0, k, m;
    int ok = 0;

    if (md == NULL || salt == NULL || saltlen <= 0 || saltlen > CIS_P12_RC2_MAX_SALTLEN ||
        iter <= 0 || iter > CIS_P12_RC2_MAX_ITER ||
        outlen <= 0 || outlen > 1024 ||
        passlen < 0 || passlen > CIS_P12_RC2_MAX_PASSLEN)
        return 0;
    s_len = ((saltlen + 63) / 64) * 64;
    p_len = passlen > 0 ? ((((passlen * 2 + 2) + 63) / 64) * 64) : 0;
    i_len = s_len + p_len;
    i_buf = (uint8_t *)OPENSSL_zalloc((size_t)i_len);
    ctx = EVP_MD_CTX_new();
    if (i_buf == NULL || ctx == NULL) goto cleanup;

    memset(d, id, sizeof(d));
    for (k = 0; k < s_len; ++k)
        i_buf[k] = salt[k % saltlen];
    if (p_len > 0) {
        int bmp_len = passlen * 2 + 2;
        uint8_t *bmp = (uint8_t *)OPENSSL_zalloc((size_t)bmp_len);
        if (bmp == NULL) goto cleanup;
        for (k = 0; k < passlen; ++k) {
            bmp[2 * k] = 0x00U;
            bmp[2 * k + 1] = (uint8_t)pass[k];
        }
        for (k = 0; k < p_len; ++k)
            i_buf[s_len + k] = bmp[k % bmp_len];
        OPENSSL_clear_free(bmp, (size_t)bmp_len);
    }

    while (pos < outlen) {
        unsigned int md_len = 0U;
        if (EVP_DigestInit_ex(ctx, md, NULL) != 1 ||
            EVP_DigestUpdate(ctx, d, sizeof(d)) != 1 ||
            EVP_DigestUpdate(ctx, i_buf, (size_t)i_len) != 1 ||
            EVP_DigestFinal_ex(ctx, a, &md_len) != 1)
            goto cleanup;
        for (k = 1; k < iter; ++k) {
            if (EVP_DigestInit_ex(ctx, md, NULL) != 1 ||
                EVP_DigestUpdate(ctx, a, md_len) != 1 ||
                EVP_DigestFinal_ex(ctx, a, &md_len) != 1)
                goto cleanup;
        }
        m = outlen - pos;
        if (m > (int)md_len) m = (int)md_len;
        memcpy(out + pos, a, (size_t)m);
        pos += m;
        if (pos >= outlen) break;

        for (k = 0; k < 64; ++k) b[k] = a[k % md_len];
        for (k = 0; k < i_len; k += 64) {
            uint16_t carry = 1U;
            for (m = 63; m >= 0; --m) {
                uint16_t sum = (uint16_t)i_buf[k + m] + (uint16_t)b[m] + carry;
                i_buf[k + m] = (uint8_t)(sum & 0xFFU);
                carry = sum >> 8U;
            }
        }
    }
    ok = 1;

cleanup:
    OPENSSL_cleanse(a, sizeof(a));
    OPENSSL_cleanse(b, sizeof(b));
    OPENSSL_clear_free(i_buf, (size_t)i_len);
    EVP_MD_CTX_free(ctx);
    return ok;
}

/* 将 SafeBag 栈序列化为 DER 并使用 PKCS#12 KDF + RC2-40-CBC 封装为 PKCS#7 EncryptedData。 */
PKCS7 *cis_p12_rc2_pack_cert_p7(
    const char *pass, int passlen, int iter, STACK_OF(PKCS12_SAFEBAG) *bags)
{
    uint8_t salt[8], key5[5], iv[8], prev[8];
    uint16_t ks[64];
    unsigned char *der = NULL;
    uint8_t *enc = NULL;
    int der_len = 0, enc_len = 0, pad_len, i, b;
    PBEPARAM *pbe = NULL;
    ASN1_STRING *pbe_str = NULL;
    PKCS7 *p7 = NULL;

    if (pass == NULL || passlen < 0 || passlen > CIS_P12_RC2_MAX_PASSLEN ||
        bags == NULL || iter <= 0 || iter > CIS_P12_RC2_MAX_ITER) return NULL;
    der_len = ASN1_item_i2d((ASN1_VALUE *)bags, &der, ASN1_ITEM_rptr(PKCS12_SAFEBAGS));
    if (der_len <= 0 || der == NULL) goto cleanup;

    if (RAND_bytes(salt, sizeof(salt)) != 1 ||
        !pkcs12_kdf_sha1(pass, passlen, salt, sizeof(salt), 1U, iter, key5, sizeof(key5)) ||
        !pkcs12_kdf_sha1(pass, passlen, salt, sizeof(salt), 2U, iter, iv, sizeof(iv)))
        goto cleanup;

    rc2_40_key_schedule(key5, ks);
    pad_len = 8 - (der_len % 8);
    enc_len = der_len + pad_len;
    enc = (uint8_t *)OPENSSL_malloc((size_t)enc_len);
    if (enc == NULL) goto cleanup;

    memcpy(enc, der, (size_t)der_len);
    memset(enc + der_len, pad_len, (size_t)pad_len);
    memcpy(prev, iv, 8U);
    for (i = 0; i < enc_len; i += 8) {
        uint8_t blk[8];
        for (b = 0; b < 8; ++b) blk[b] = (uint8_t)(enc[i + b] ^ prev[b]);
        rc2_encrypt_block(ks, blk, enc + i);
        memcpy(prev, enc + i, 8U);
    }

    pbe = PBEPARAM_new();
    if (pbe == NULL ||
        ASN1_OCTET_STRING_set(pbe->salt, salt, sizeof(salt)) != 1 ||
        ASN1_INTEGER_set(pbe->iter, iter) != 1 ||
        ASN1_item_pack(pbe, ASN1_ITEM_rptr(PBEPARAM), &pbe_str) == NULL)
        goto cleanup;

    p7 = PKCS7_new();
    if (p7 == NULL || PKCS7_set_type(p7, NID_pkcs7_encrypted) != 1 ||
        p7->d.encrypted == NULL || p7->d.encrypted->enc_data == NULL) {
        PKCS7_free(p7); p7 = NULL; goto cleanup;
    }
    p7->d.encrypted->enc_data->content_type = OBJ_nid2obj(NID_pkcs7_data);
    {
        ASN1_OBJECT *rc2_oid = OBJ_txt2obj(CIS_OID_PBE_SHA1_RC2_40, 1);
        if (rc2_oid == NULL) {
            PKCS7_free(p7); p7 = NULL; goto cleanup;
        }
        X509_ALGOR_set0(p7->d.encrypted->enc_data->algorithm,
                        rc2_oid, V_ASN1_SEQUENCE, pbe_str);
    }
    pbe_str = NULL;
    p7->d.encrypted->enc_data->enc_data = ASN1_OCTET_STRING_new();
    if (p7->d.encrypted->enc_data->enc_data == NULL ||
        ASN1_OCTET_STRING_set(p7->d.encrypted->enc_data->enc_data, enc, enc_len) != 1) {
        PKCS7_free(p7); p7 = NULL; goto cleanup;
    }

cleanup:
    OPENSSL_cleanse(key5, sizeof(key5));
    OPENSSL_cleanse(iv, sizeof(iv));
    OPENSSL_cleanse(ks, sizeof(ks));
    OPENSSL_free(der);
    OPENSSL_free(enc);
    PBEPARAM_free(pbe);
    ASN1_STRING_free(pbe_str);
    return p7;
}

int cis_p12_is_rc2_40_encrypted_p7(const PKCS7 *p7)
{
    char oid_buf[64];
    if (p7 == NULL || OBJ_obj2nid(p7->type) != NID_pkcs7_encrypted) return 0;
    if (p7->d.encrypted == NULL || p7->d.encrypted->enc_data == NULL ||
        p7->d.encrypted->enc_data->algorithm == NULL ||
        p7->d.encrypted->enc_data->algorithm->algorithm == NULL)
        return 0;
    if (OBJ_obj2txt(oid_buf, sizeof(oid_buf),
                    p7->d.encrypted->enc_data->algorithm->algorithm, 1) <= 0)
        return 0;
    return strcmp(oid_buf, CIS_OID_PBE_SHA1_RC2_40) == 0;
}

/* 使用口令解密 pbeWithSHA1And40BitRC2-CBC 证书包并反序列化 SafeBag 栈。 */
STACK_OF(PKCS12_SAFEBAG) *cis_p12_rc2_unpack_cert_p7(
    const PKCS7 *p7, const char *pass, int passlen)
{
    const X509_ALGOR *alg;
    const ASN1_OCTET_STRING *oct;
    int ptype = 0, enc_len, iter = 1, i, b;
    const void *pval = NULL;
    PBEPARAM *pbe = NULL;
    uint8_t key5[5], iv[8], prev[8];
    uint16_t ks[64];
    uint8_t *dec = NULL;
    const unsigned char *p;
    uint8_t pad;
    STACK_OF(PKCS12_SAFEBAG) *bags = NULL;

    if (!cis_p12_is_rc2_40_encrypted_p7(p7) || pass == NULL ||
        passlen < 0 || passlen > CIS_P12_RC2_MAX_PASSLEN) return NULL;
    alg = p7->d.encrypted->enc_data->algorithm;
    oct = p7->d.encrypted->enc_data->enc_data;
    if (oct == NULL || oct->data == NULL || oct->length <= 0 || (oct->length % 8) != 0)
        return NULL;

    X509_ALGOR_get0(NULL, &ptype, &pval, alg);
    if (ptype != V_ASN1_SEQUENCE || pval == NULL) return NULL;
    pbe = (PBEPARAM *)ASN1_item_unpack((const ASN1_STRING *)pval, ASN1_ITEM_rptr(PBEPARAM));
    if (pbe == NULL || pbe->salt == NULL ||
        pbe->salt->length <= 0 || pbe->salt->length > CIS_P12_RC2_MAX_SALTLEN) goto cleanup;
    if (pbe->iter != NULL) {
        int64_t iter64 = 0;
        if (ASN1_INTEGER_get_int64(&iter64, pbe->iter) != 1 ||
            iter64 < 1 || iter64 > (int64_t)CIS_P12_RC2_MAX_ITER)
            goto cleanup;
        iter = (int)iter64;
    }

    if (!pkcs12_kdf_sha1(pass, passlen, pbe->salt->data, pbe->salt->length,
                         1U, iter, key5, sizeof(key5)) ||
        !pkcs12_kdf_sha1(pass, passlen, pbe->salt->data, pbe->salt->length,
                         2U, iter, iv, sizeof(iv)))
        goto cleanup;

    rc2_40_key_schedule(key5, ks);
    enc_len = oct->length;
    dec = (uint8_t *)OPENSSL_malloc((size_t)enc_len);
    if (dec == NULL) goto cleanup;

    memcpy(prev, iv, 8U);
    for (i = 0; i < enc_len; i += 8) {
        uint8_t blk[8];
        rc2_decrypt_block(ks, oct->data + i, blk);
        for (b = 0; b < 8; ++b) dec[i + b] = (uint8_t)(blk[b] ^ prev[b]);
        memcpy(prev, oct->data + i, 8U);
    }

    pad = dec[enc_len - 1];
    if (pad == 0U || pad > 8U || (int)pad > enc_len) goto cleanup;
    for (i = 0; i < (int)pad; ++i) {
        if (dec[enc_len - 1 - i] != pad) goto cleanup;
    }

    p = dec;
    bags = (STACK_OF(PKCS12_SAFEBAG) *)ASN1_item_d2i(
        NULL, &p, enc_len - (int)pad, ASN1_ITEM_rptr(PKCS12_SAFEBAGS));
    if (bags != NULL && p != dec + (enc_len - (int)pad)) {
        sk_PKCS12_SAFEBAG_pop_free(bags, PKCS12_SAFEBAG_free);
        bags = NULL;
    }

cleanup:
    OPENSSL_cleanse(key5, sizeof(key5));
    OPENSSL_cleanse(iv, sizeof(iv));
    OPENSSL_cleanse(ks, sizeof(ks));
    if (dec != NULL) OPENSSL_clear_free(dec, (size_t)enc_len);
    PBEPARAM_free(pbe);
    return bags;
}


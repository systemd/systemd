/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "alloc-util.h"
#include "ask-password-api.h"
#include "crypto-util.h"
#include "dlfcn-util.h"
#include "fd-util.h"
#include "fileio.h"
#include "hexdecoct.h"
#include "log.h"
#include "memory-util.h"
#include "memstream-util.h"
#include "random-util.h"
#include "string-util.h"
#include "strv.h"

#if HAVE_OPENSSL
#  include <openssl/kdf.h>
#  include <openssl/provider.h>
#  include <openssl/store.h>
#  include <openssl/x509v3.h>

#  if !defined(OPENSSL_NO_ENGINE) && !defined(OPENSSL_NO_DEPRECATED_3_0)
#    include <openssl/engine.h>
#  endif

#  ifndef OPENSSL_NO_UI_CONSOLE
#    include <openssl/ui.h>
#  endif

/* Forward declarations for OpenSSL thread pool API (optional, available in OpenSSL >= 3.2). These
 * are resolved at runtime via DLSYM_OPTIONAL later. */
int OSSL_set_max_threads(OSSL_LIB_CTX *ctx, uint64_t max_threads);
uint64_t OSSL_get_max_threads(OSSL_LIB_CTX *ctx);

/* Newer headers may hide the legacy APIs, but we may still load an older libcrypto at runtime. */
#  ifdef OPENSSL_NO_DEPRECATED_4_1
int ASN1_STRING_length(const ASN1_STRING *x);
int ASN1_STRING_set(ASN1_STRING *str, const void *data, int len);
#  endif

struct OpenSSLAskPasswordUI {
        AskPasswordRequest request;
        UI_METHOD *method;
        const UI_METHOD *previous_method;
};

DLSYM_PROTOTYPE(ASN1_ANY_it) = NULL;
DLSYM_PROTOTYPE(ASN1_BIT_STRING_it) = NULL;
DLSYM_PROTOTYPE(ASN1_BMPSTRING_it) = NULL;
DLSYM_PROTOTYPE(ASN1_BMPSTRING_new) = NULL;
DLSYM_PROTOTYPE(ASN1_IA5STRING_it) = NULL;
static DLSYM_PROTOTYPE(ASN1_INTEGER_dup) = NULL;
static DLSYM_PROTOTYPE(ASN1_INTEGER_free) = NULL;
static DLSYM_PROTOTYPE(ASN1_INTEGER_set) = NULL;
DLSYM_PROTOTYPE(ASN1_OBJECT_it) = NULL;
DLSYM_PROTOTYPE(ASN1_OCTET_STRING_free) = NULL;
DLSYM_PROTOTYPE(ASN1_OCTET_STRING_it) = NULL;
DLSYM_PROTOTYPE(ASN1_OCTET_STRING_set) = NULL;
DLSYM_PROTOTYPE(ASN1_STRING_get0_data) = NULL;
DLSYM_PROTOTYPE(ASN1_STRING_get_length) = NULL;
DISABLE_WARNING_DEPRECATED_DECLARATIONS;
static DLSYM_PROTOTYPE(ASN1_STRING_length) = NULL;
REENABLE_WARNING;
DLSYM_PROTOTYPE(ASN1_STRING_new) = NULL;
DISABLE_WARNING_DEPRECATED_DECLARATIONS;
static DLSYM_PROTOTYPE(ASN1_STRING_set) = NULL;
REENABLE_WARNING;
DLSYM_PROTOTYPE(ASN1_STRING_set0) = NULL;
DLSYM_PROTOTYPE(ASN1_STRING_set1_data) = NULL;
DLSYM_PROTOTYPE(ASN1_STRING_type) = NULL;
DLSYM_PROTOTYPE(ASN1_TIME_free) = NULL;
DLSYM_PROTOTYPE(ASN1_TIME_set) = NULL;
DLSYM_PROTOTYPE(ASN1_TYPE_new) = NULL;
DLSYM_PROTOTYPE(ASN1_get_object) = NULL;
DLSYM_PROTOTYPE(ASN1_item_d2i) = NULL;
DLSYM_PROTOTYPE(ASN1_item_free) = NULL;
DLSYM_PROTOTYPE(ASN1_item_i2d) = NULL;
DLSYM_PROTOTYPE(ASN1_item_new) = NULL;
static DLSYM_PROTOTYPE(BASIC_CONSTRAINTS_free) = NULL;
static DLSYM_PROTOTYPE(BASIC_CONSTRAINTS_new) = NULL;
DLSYM_PROTOTYPE(BIO_ctrl) = NULL;
DLSYM_PROTOTYPE(BIO_f_md) = NULL;
DLSYM_PROTOTYPE(BIO_find_type) = NULL;
DLSYM_PROTOTYPE(BIO_free) = NULL;
DLSYM_PROTOTYPE(BIO_free_all) = NULL;
DLSYM_PROTOTYPE(BIO_new) = NULL;
DLSYM_PROTOTYPE(BIO_new_mem_buf) = NULL;
DLSYM_PROTOTYPE(BIO_new_socket) = NULL;
DLSYM_PROTOTYPE(BIO_push) = NULL;
DLSYM_PROTOTYPE(BIO_s_mem) = NULL;
DLSYM_PROTOTYPE(BIO_s_null) = NULL;
DLSYM_PROTOTYPE(BIO_write) = NULL;
DLSYM_PROTOTYPE(BN_CTX_free) = NULL;
DLSYM_PROTOTYPE(BN_CTX_new) = NULL;
DLSYM_PROTOTYPE(BN_CTX_secure_new) = NULL;
DLSYM_PROTOTYPE(BN_add) = NULL;
DLSYM_PROTOTYPE(BN_add_word) = NULL;
DLSYM_PROTOTYPE(BN_bin2bn) = NULL;
DLSYM_PROTOTYPE(BN_bn2bin) = NULL;
DLSYM_PROTOTYPE(BN_bn2binpad) = NULL;
DLSYM_PROTOTYPE(BN_bn2nativepad) = NULL;
DLSYM_PROTOTYPE(BN_check_prime) = NULL;
DLSYM_PROTOTYPE(BN_clear_free) = NULL;
DLSYM_PROTOTYPE(BN_cmp) = NULL;
DLSYM_PROTOTYPE(BN_copy) = NULL;
DLSYM_PROTOTYPE(BN_free) = NULL;
DLSYM_PROTOTYPE(BN_is_negative) = NULL;
DLSYM_PROTOTYPE(BN_mod_exp) = NULL;
DLSYM_PROTOTYPE(BN_mod_inverse) = NULL;
DLSYM_PROTOTYPE(BN_mod_lshift1_quick) = NULL;
DLSYM_PROTOTYPE(BN_mod_mul) = NULL;
DLSYM_PROTOTYPE(BN_mod_sqr) = NULL;
DLSYM_PROTOTYPE(BN_mod_sub) = NULL;
DLSYM_PROTOTYPE(BN_mul) = NULL;
DLSYM_PROTOTYPE(BN_new) = NULL;
DLSYM_PROTOTYPE(BN_nnmod) = NULL;
DLSYM_PROTOTYPE(BN_num_bits) = NULL;
DLSYM_PROTOTYPE(BN_secure_new) = NULL;
DLSYM_PROTOTYPE(BN_set_word) = NULL;
DLSYM_PROTOTYPE(BN_sub_word) = NULL;
static DLSYM_PROTOTYPE(BN_to_ASN1_INTEGER) = NULL;
DLSYM_PROTOTYPE(CMS_ContentInfo_free) = NULL;
DLSYM_PROTOTYPE(CMS_SignerInfo_get0_algs) = NULL;
DLSYM_PROTOTYPE(CMS_SignerInfo_set1_signer_cert) = NULL;
DLSYM_PROTOTYPE(CMS_SignerInfo_verify) = NULL;
DLSYM_PROTOTYPE(CMS_SignerInfo_verify_content) = NULL;
DLSYM_PROTOTYPE(CMS_add1_signer) = NULL;
DLSYM_PROTOTYPE(CMS_dataFinal) = NULL;
DLSYM_PROTOTYPE(CMS_dataInit) = NULL;
DLSYM_PROTOTYPE(CMS_get0_SignerInfos) = NULL;
DLSYM_PROTOTYPE(CMS_get0_eContentType) = NULL;
DLSYM_PROTOTYPE(CMS_get0_type) = NULL;
DLSYM_PROTOTYPE(CMS_is_detached) = NULL;
DLSYM_PROTOTYPE(CMS_sign) = NULL;
DLSYM_PROTOTYPE(CMS_signed_get0_data_by_OBJ) = NULL;
DLSYM_PROTOTYPE(CMS_signed_get_attr_count) = NULL;
DLSYM_PROTOTYPE(CRYPTO_free) = NULL;
DLSYM_PROTOTYPE(ECDSA_SIG_free) = NULL;
DLSYM_PROTOTYPE(ECDSA_SIG_get0_r) = NULL;
DLSYM_PROTOTYPE(ECDSA_SIG_get0_s) = NULL;
DLSYM_PROTOTYPE(ECDSA_SIG_new) = NULL;
DLSYM_PROTOTYPE(ECDSA_SIG_set0) = NULL;
DLSYM_PROTOTYPE(EC_GROUP_free) = NULL;
DLSYM_PROTOTYPE(EC_GROUP_get0_generator) = NULL;
DLSYM_PROTOTYPE(EC_GROUP_get0_order) = NULL;
DLSYM_PROTOTYPE(EC_GROUP_get_curve) = NULL;
DLSYM_PROTOTYPE(EC_GROUP_get_curve_name) = NULL;
static DLSYM_PROTOTYPE(EC_GROUP_get_degree) = NULL;
DLSYM_PROTOTYPE(EC_GROUP_get_field_type) = NULL;
DLSYM_PROTOTYPE(EC_GROUP_new_by_curve_name) = NULL;
DLSYM_PROTOTYPE(EC_POINT_free) = NULL;
DLSYM_PROTOTYPE(EC_POINT_new) = NULL;
DLSYM_PROTOTYPE(EC_POINT_oct2point) = NULL;
static DLSYM_PROTOTYPE(EC_POINT_point2buf) = NULL;
DLSYM_PROTOTYPE(EC_POINT_point2oct) = NULL;
static DLSYM_PROTOTYPE(EC_POINT_set_affine_coordinates) = NULL;
DLSYM_PROTOTYPE(ERR_clear_error) = NULL;
DLSYM_PROTOTYPE(ERR_error_string) = NULL;
DLSYM_PROTOTYPE(ERR_error_string_n) = NULL;
DLSYM_PROTOTYPE(ERR_get_error) = NULL;
static DLSYM_PROTOTYPE(ERR_peek_last_error) = NULL;
DLSYM_PROTOTYPE(EVP_CIPHER_CTX_ctrl) = NULL;
DLSYM_PROTOTYPE(EVP_CIPHER_CTX_free) = NULL;
static DLSYM_PROTOTYPE(EVP_CIPHER_CTX_get_block_size) = NULL;
DLSYM_PROTOTYPE(EVP_CIPHER_CTX_get_tag_length) = NULL;
DLSYM_PROTOTYPE(EVP_CIPHER_CTX_new) = NULL;
static DLSYM_PROTOTYPE(EVP_CIPHER_fetch) = NULL;
DLSYM_PROTOTYPE(EVP_CIPHER_free) = NULL;
DLSYM_PROTOTYPE(EVP_CIPHER_get_block_size) = NULL;
DLSYM_PROTOTYPE(EVP_CIPHER_get_iv_length) = NULL;
DLSYM_PROTOTYPE(EVP_CIPHER_get_key_length) = NULL;
DLSYM_PROTOTYPE(EVP_DecryptFinal_ex) = NULL;
DLSYM_PROTOTYPE(EVP_DecryptInit_ex) = NULL;
DLSYM_PROTOTYPE(EVP_DecryptUpdate) = NULL;
DLSYM_PROTOTYPE(EVP_Digest) = NULL;
DLSYM_PROTOTYPE(EVP_DigestFinal_ex) = NULL;
DLSYM_PROTOTYPE(EVP_DigestInit_ex) = NULL;
static DLSYM_PROTOTYPE(EVP_DigestSign) = NULL;
static DLSYM_PROTOTYPE(EVP_DigestSignInit) = NULL;
DLSYM_PROTOTYPE(EVP_DigestUpdate) = NULL;
DLSYM_PROTOTYPE(EVP_DigestVerify) = NULL;
DLSYM_PROTOTYPE(EVP_DigestVerifyInit) = NULL;
DLSYM_PROTOTYPE(EVP_EncryptFinal_ex) = NULL;
static DLSYM_PROTOTYPE(EVP_EncryptInit) = NULL;
DLSYM_PROTOTYPE(EVP_EncryptInit_ex) = NULL;
DLSYM_PROTOTYPE(EVP_EncryptUpdate) = NULL;
static DLSYM_PROTOTYPE(EVP_KDF_CTX_free) = NULL;
static DLSYM_PROTOTYPE(EVP_KDF_CTX_new) = NULL;
static DLSYM_PROTOTYPE(EVP_KDF_derive) = NULL;
static DLSYM_PROTOTYPE(EVP_KDF_fetch) = NULL;
static DLSYM_PROTOTYPE(EVP_KDF_free) = NULL;
DLSYM_PROTOTYPE(EVP_MAC_CTX_free) = NULL;
static DLSYM_PROTOTYPE(EVP_MAC_CTX_get_mac_size) = NULL;
DLSYM_PROTOTYPE(EVP_MAC_CTX_new) = NULL;
DLSYM_PROTOTYPE(EVP_MAC_fetch) = NULL;
DLSYM_PROTOTYPE(EVP_MAC_final) = NULL;
DLSYM_PROTOTYPE(EVP_MAC_free) = NULL;
DLSYM_PROTOTYPE(EVP_MAC_init) = NULL;
DLSYM_PROTOTYPE(EVP_MAC_update) = NULL;
DLSYM_PROTOTYPE(EVP_MD_CTX_copy_ex) = NULL;
DLSYM_PROTOTYPE(EVP_MD_CTX_free) = NULL;
DLSYM_PROTOTYPE(EVP_MD_CTX_get0_md) = NULL;
DLSYM_PROTOTYPE(EVP_MD_CTX_new) = NULL;
DLSYM_PROTOTYPE(EVP_MD_CTX_set_pkey_ctx) = NULL;
static DLSYM_PROTOTYPE(EVP_MD_fetch) = NULL;
DLSYM_PROTOTYPE(EVP_MD_free) = NULL;
DLSYM_PROTOTYPE(EVP_MD_get0_name) = NULL;
DLSYM_PROTOTYPE(EVP_MD_get_size) = NULL;
static DLSYM_PROTOTYPE(EVP_MD_get_type) = NULL;
DLSYM_PROTOTYPE(EVP_PKEY_CTX_free) = NULL;
DLSYM_PROTOTYPE(EVP_PKEY_CTX_new) = NULL;
DLSYM_PROTOTYPE(EVP_PKEY_CTX_new_from_name) = NULL;
static DLSYM_PROTOTYPE(EVP_PKEY_CTX_new_from_pkey) = NULL;
DLSYM_PROTOTYPE(EVP_PKEY_CTX_new_id) = NULL;
static DLSYM_PROTOTYPE(EVP_PKEY_CTX_set0_rsa_oaep_label) = NULL;
DLSYM_PROTOTYPE(EVP_PKEY_CTX_set_ec_paramgen_curve_nid) = NULL;
static DLSYM_PROTOTYPE(EVP_PKEY_CTX_set_params) = NULL;
DLSYM_PROTOTYPE(EVP_PKEY_CTX_set_rsa_keygen_bits) = NULL;
static DLSYM_PROTOTYPE(EVP_PKEY_CTX_set_rsa_oaep_md) = NULL;
DLSYM_PROTOTYPE(EVP_PKEY_CTX_set_rsa_padding) = NULL;
DLSYM_PROTOTYPE(EVP_PKEY_CTX_set_signature_md) = NULL;
static DLSYM_PROTOTYPE(EVP_PKEY_CTX_settable_params) = NULL;
static DLSYM_PROTOTYPE(EVP_PKEY_derive) = NULL;
static DLSYM_PROTOTYPE(EVP_PKEY_derive_init) = NULL;
static DLSYM_PROTOTYPE(EVP_PKEY_derive_set_peer) = NULL;
static DLSYM_PROTOTYPE(EVP_PKEY_encrypt) = NULL;
static DLSYM_PROTOTYPE(EVP_PKEY_encrypt_init) = NULL;
DLSYM_PROTOTYPE(EVP_PKEY_eq) = NULL;
DLSYM_PROTOTYPE(EVP_PKEY_free) = NULL;
DLSYM_PROTOTYPE(EVP_PKEY_fromdata) = NULL;
DLSYM_PROTOTYPE(EVP_PKEY_fromdata_init) = NULL;
DLSYM_PROTOTYPE(EVP_PKEY_generate) = NULL;
DLSYM_PROTOTYPE(EVP_PKEY_get0_type_name) = NULL;
static DLSYM_PROTOTYPE(EVP_PKEY_get1_encoded_public_key) = NULL;
DLSYM_PROTOTYPE(EVP_PKEY_get_base_id) = NULL;
DLSYM_PROTOTYPE(EVP_PKEY_get_bits) = NULL;
DLSYM_PROTOTYPE(EVP_PKEY_get_bn_param) = NULL;
static DLSYM_PROTOTYPE(EVP_PKEY_get_default_digest_name) = NULL;
static DLSYM_PROTOTYPE(EVP_PKEY_get_group_name) = NULL;
DLSYM_PROTOTYPE(EVP_PKEY_get_id) = NULL;
DLSYM_PROTOTYPE(EVP_PKEY_get_octet_string_param) = NULL;
DLSYM_PROTOTYPE(EVP_PKEY_get_security_bits) = NULL;
DLSYM_PROTOTYPE(EVP_PKEY_get_size) = NULL;
static DLSYM_PROTOTYPE(EVP_PKEY_get_utf8_string_param) = NULL;
DLSYM_PROTOTYPE(EVP_PKEY_is_a) = NULL;
DLSYM_PROTOTYPE(EVP_PKEY_keygen) = NULL;
DLSYM_PROTOTYPE(EVP_PKEY_keygen_init) = NULL;
DLSYM_PROTOTYPE(EVP_PKEY_new) = NULL;
DLSYM_PROTOTYPE(EVP_PKEY_new_raw_public_key) = NULL;
DLSYM_PROTOTYPE(EVP_PKEY_public_check) = NULL;
DLSYM_PROTOTYPE(EVP_PKEY_sign) = NULL;
DLSYM_PROTOTYPE(EVP_PKEY_sign_init) = NULL;
DLSYM_PROTOTYPE(EVP_PKEY_verify) = NULL;
DLSYM_PROTOTYPE(EVP_PKEY_verify_init) = NULL;
DLSYM_PROTOTYPE(EVP_aes_256_ctr) = NULL;
DLSYM_PROTOTYPE(EVP_aes_256_gcm) = NULL;
DLSYM_PROTOTYPE(EVP_get_cipherbyname) = NULL;
DLSYM_PROTOTYPE(EVP_get_digestbyname) = NULL;
DLSYM_PROTOTYPE(EVP_sha1) = NULL;
DLSYM_PROTOTYPE(EVP_sha256) = NULL;
DLSYM_PROTOTYPE(EVP_sha384) = NULL;
DLSYM_PROTOTYPE(EVP_sha512) = NULL;
DLSYM_PROTOTYPE(HMAC) = NULL;
DLSYM_PROTOTYPE(OBJ_nid2obj) = NULL;
DLSYM_PROTOTYPE(OBJ_nid2sn) = NULL;
DLSYM_PROTOTYPE(OBJ_obj2nid) = NULL;
DLSYM_PROTOTYPE(OBJ_sn2nid) = NULL;
DLSYM_PROTOTYPE(OBJ_txt2obj) = NULL;
DLSYM_PROTOTYPE(OPENSSL_sk_new_null) = NULL;
DLSYM_PROTOTYPE(OPENSSL_sk_num) = NULL;
DLSYM_PROTOTYPE(OPENSSL_sk_pop_free) = NULL;
DLSYM_PROTOTYPE(OPENSSL_sk_push) = NULL;
DLSYM_PROTOTYPE(OPENSSL_sk_value) = NULL;
DLSYM_PROTOTYPE(OSSL_EC_curve_nid2name) = NULL;
DLSYM_PROTOTYPE(OSSL_PARAM_BLD_free) = NULL;
DLSYM_PROTOTYPE(OSSL_PARAM_BLD_new) = NULL;
DLSYM_PROTOTYPE(OSSL_PARAM_BLD_push_BN) = NULL;
static DLSYM_PROTOTYPE(OSSL_PARAM_BLD_push_octet_string) = NULL;
static DLSYM_PROTOTYPE(OSSL_PARAM_BLD_push_uint) = NULL;
DLSYM_PROTOTYPE(OSSL_PARAM_BLD_push_utf8_string) = NULL;
DLSYM_PROTOTYPE(OSSL_PARAM_BLD_to_param) = NULL;
static DLSYM_PROTOTYPE(OSSL_set_max_threads) = NULL;
static DLSYM_PROTOTYPE(OSSL_get_max_threads) = NULL;
DLSYM_PROTOTYPE(OSSL_PARAM_construct_BN) = NULL;
DLSYM_PROTOTYPE(OSSL_PARAM_construct_end) = NULL;
DLSYM_PROTOTYPE(OSSL_PARAM_construct_octet_string) = NULL;
static DLSYM_PROTOTYPE(OSSL_PARAM_construct_uint) = NULL;
DLSYM_PROTOTYPE(OSSL_PARAM_construct_utf8_string) = NULL;
DLSYM_PROTOTYPE(OSSL_PARAM_free) = NULL;
static DLSYM_PROTOTYPE(OSSL_PARAM_locate_const) = NULL;
static DLSYM_PROTOTYPE(OSSL_PROVIDER_try_load) = NULL;
static DLSYM_PROTOTYPE(OSSL_STORE_INFO_free) = NULL;
static DLSYM_PROTOTYPE(OSSL_STORE_INFO_get1_CERT) = NULL;
static DLSYM_PROTOTYPE(OSSL_STORE_INFO_get1_PKEY) = NULL;
static DLSYM_PROTOTYPE(OSSL_STORE_close) = NULL;
static DLSYM_PROTOTYPE(OSSL_STORE_expect) = NULL;
static DLSYM_PROTOTYPE(OSSL_STORE_load) = NULL;
static DLSYM_PROTOTYPE(OSSL_STORE_open) = NULL;
DLSYM_PROTOTYPE(OpenSSL_version_num) = NULL;
DLSYM_PROTOTYPE(PEM_read_PUBKEY) = NULL;
DLSYM_PROTOTYPE(PEM_read_PrivateKey) = NULL;
DLSYM_PROTOTYPE(PEM_read_X509) = NULL;
static DLSYM_PROTOTYPE(PEM_read_bio_PrivateKey) = NULL;
static DLSYM_PROTOTYPE(PEM_read_bio_X509) = NULL;
DLSYM_PROTOTYPE(PEM_write) = NULL;
DLSYM_PROTOTYPE(PEM_write_PUBKEY) = NULL;
DLSYM_PROTOTYPE(PEM_write_PrivateKey) = NULL;
DLSYM_PROTOTYPE(PEM_write_X509) = NULL;
static DLSYM_PROTOTYPE(PEM_write_bio_PrivateKey_traditional) = NULL;
DLSYM_PROTOTYPE(PKCS5_PBKDF2_HMAC) = NULL;
DLSYM_PROTOTYPE(PKCS7_ATTR_SIGN_it) = NULL;
DLSYM_PROTOTYPE(PKCS7_SIGNER_INFO_free) = NULL;
static DLSYM_PROTOTYPE(PKCS7_SIGNER_INFO_new) = NULL;
static DLSYM_PROTOTYPE(PKCS7_SIGNER_INFO_set) = NULL;
DLSYM_PROTOTYPE(PKCS7_add0_attrib_signing_time) = NULL;
DLSYM_PROTOTYPE(PKCS7_add1_attrib_digest) = NULL;
DLSYM_PROTOTYPE(PKCS7_add_attrib_content_type) = NULL;
DLSYM_PROTOTYPE(PKCS7_add_attrib_smimecap) = NULL;
static DLSYM_PROTOTYPE(PKCS7_add_certificate) = NULL;
DLSYM_PROTOTYPE(PKCS7_add_signed_attribute) = NULL;
static DLSYM_PROTOTYPE(PKCS7_add_signer) = NULL;
DLSYM_PROTOTYPE(PKCS7_content_new) = NULL;
DLSYM_PROTOTYPE(PKCS7_ctrl) = NULL;
DLSYM_PROTOTYPE(PKCS7_dataFinal) = NULL;
DLSYM_PROTOTYPE(PKCS7_dataInit) = NULL;
DLSYM_PROTOTYPE(PKCS7_free) = NULL;
DLSYM_PROTOTYPE(PKCS7_get_signer_info) = NULL;
DLSYM_PROTOTYPE(PKCS7_new) = NULL;
DLSYM_PROTOTYPE(PKCS7_set_content) = NULL;
static DLSYM_PROTOTYPE(PKCS7_set_type) = NULL;
DLSYM_PROTOTYPE(PKCS7_sign) = NULL;
DLSYM_PROTOTYPE(PKCS7_verify) = NULL;
DLSYM_PROTOTYPE(SHA512) = NULL;
DLSYM_PROTOTYPE(X509_ALGOR_free) = NULL;
DLSYM_PROTOTYPE(X509_ALGOR_get0) = NULL;
static DLSYM_PROTOTYPE(X509_ALGOR_set0) = NULL;
DLSYM_PROTOTYPE(X509_ATTRIBUTE_free) = NULL;
static DLSYM_PROTOTYPE(X509_NAME_add_entry_by_txt) = NULL;
DLSYM_PROTOTYPE(X509_NAME_free) = NULL;
static DLSYM_PROTOTYPE(X509_NAME_new) = NULL;
DLSYM_PROTOTYPE(X509_NAME_oneline) = NULL;
static DLSYM_PROTOTYPE(X509_NAME_set) = NULL;
DLSYM_PROTOTYPE(X509_VERIFY_PARAM_set1_host) = NULL;
DLSYM_PROTOTYPE(X509_VERIFY_PARAM_set1_ip) = NULL;
DLSYM_PROTOTYPE(X509_VERIFY_PARAM_set_hostflags) = NULL;
static DLSYM_PROTOTYPE(X509_add1_ext_i2d) = NULL;
DLSYM_PROTOTYPE(X509_free) = NULL;
DLSYM_PROTOTYPE(X509_get0_pubkey) = NULL;
DLSYM_PROTOTYPE(X509_get0_serialNumber) = NULL;
DLSYM_PROTOTYPE(X509_get0_subject_key_id) = NULL;
DLSYM_PROTOTYPE(X509_get_extended_key_usage) = NULL;
DLSYM_PROTOTYPE(X509_get_extension_flags) = NULL;
DLSYM_PROTOTYPE(X509_get_issuer_name) = NULL;
DLSYM_PROTOTYPE(X509_get_key_usage) = NULL;
DLSYM_PROTOTYPE(X509_get_pubkey) = NULL;
DLSYM_PROTOTYPE(X509_get_subject_name) = NULL;
static DLSYM_PROTOTYPE(X509_getm_notAfter) = NULL;
static DLSYM_PROTOTYPE(X509_getm_notBefore) = NULL;
DLSYM_PROTOTYPE(X509_gmtime_adj) = NULL;
static DLSYM_PROTOTYPE(X509_new) = NULL;
static DLSYM_PROTOTYPE(X509_set_issuer_name) = NULL;
static DLSYM_PROTOTYPE(X509_set_pubkey) = NULL;
static DLSYM_PROTOTYPE(X509_set_serialNumber) = NULL;
static DLSYM_PROTOTYPE(X509_set_subject_name) = NULL;
static DLSYM_PROTOTYPE(X509_set_version) = NULL;
static DLSYM_PROTOTYPE(X509_sign) = NULL;
static DLSYM_PROTOTYPE(X509_time_adj_ex) = NULL;
DLSYM_PROTOTYPE(X509_verify) = NULL;
DLSYM_PROTOTYPE(d2i_ASN1_OCTET_STRING) = NULL;
DLSYM_PROTOTYPE(d2i_CMS_ContentInfo) = NULL;
DLSYM_PROTOTYPE(d2i_ECDSA_SIG) = NULL;
DLSYM_PROTOTYPE(d2i_ECPKParameters) = NULL;
DLSYM_PROTOTYPE(d2i_PKCS7) = NULL;
DLSYM_PROTOTYPE(d2i_PUBKEY) = NULL;
DLSYM_PROTOTYPE(d2i_X509) = NULL;
DLSYM_PROTOTYPE(i2d_ASN1_INTEGER) = NULL;
DLSYM_PROTOTYPE(i2d_CMS_ContentInfo) = NULL;
DLSYM_PROTOTYPE(i2d_ECDSA_SIG) = NULL;
DLSYM_PROTOTYPE(i2d_PKCS7) = NULL;
DLSYM_PROTOTYPE(i2d_PKCS7_fp) = NULL;
DLSYM_PROTOTYPE(i2d_PUBKEY) = NULL;
static DLSYM_PROTOTYPE(i2d_PublicKey) = NULL;
DLSYM_PROTOTYPE(i2d_X509) = NULL;
DLSYM_PROTOTYPE(i2d_X509_NAME) = NULL;

DEFINE_TRIVIAL_CLEANUP_FUNC_FULL_RENAME(ASN1_INTEGER*, sym_ASN1_INTEGER_free, ASN1_INTEGER_freep, NULL);
DEFINE_TRIVIAL_CLEANUP_FUNC_FULL_RENAME(BASIC_CONSTRAINTS*, sym_BASIC_CONSTRAINTS_free, BASIC_CONSTRAINTS_freep, NULL);
DEFINE_TRIVIAL_CLEANUP_FUNC_FULL_RENAME(OSSL_STORE_CTX*, sym_OSSL_STORE_close, OSSL_STORE_closep, NULL);
DEFINE_TRIVIAL_CLEANUP_FUNC_FULL_RENAME(OSSL_STORE_INFO*, sym_OSSL_STORE_INFO_free, OSSL_STORE_INFO_freep, NULL);
DEFINE_TRIVIAL_CLEANUP_FUNC_FULL_RENAME(EVP_KDF*, sym_EVP_KDF_free, EVP_KDF_freep, NULL);
DEFINE_TRIVIAL_CLEANUP_FUNC_FULL_RENAME(EVP_KDF_CTX*, sym_EVP_KDF_CTX_free, EVP_KDF_CTX_freep, NULL);

#if !defined(OPENSSL_NO_ENGINE) && !defined(OPENSSL_NO_DEPRECATED_3_0)
DISABLE_WARNING_DEPRECATED_DECLARATIONS;
static DLSYM_PROTOTYPE(ENGINE_by_id) = NULL;
static DLSYM_PROTOTYPE(ENGINE_free) = NULL;
static DLSYM_PROTOTYPE(ENGINE_init) = NULL;
static DLSYM_PROTOTYPE(ENGINE_load_private_key) = NULL;
REENABLE_WARNING;

DEFINE_TRIVIAL_CLEANUP_FUNC_FULL_RENAME(ENGINE*, sym_ENGINE_free, ENGINE_freep, NULL);
#endif

#ifndef OPENSSL_NO_UI_CONSOLE
static DLSYM_PROTOTYPE(UI_OpenSSL) = NULL;
static DLSYM_PROTOTYPE(UI_create_method) = NULL;
static DLSYM_PROTOTYPE(UI_destroy_method) = NULL;
static DLSYM_PROTOTYPE(UI_get0_output_string) = NULL;
static DLSYM_PROTOTYPE(UI_get_default_method) = NULL;
static DLSYM_PROTOTYPE(UI_get_method) = NULL;
static DLSYM_PROTOTYPE(UI_get_string_type) = NULL;
static DLSYM_PROTOTYPE(UI_method_get_ex_data) = NULL;
static DLSYM_PROTOTYPE(UI_method_get_reader) = NULL;
static DLSYM_PROTOTYPE(UI_method_set_ex_data) = NULL;
static DLSYM_PROTOTYPE(UI_method_set_reader) = NULL;
static DLSYM_PROTOTYPE(UI_set_default_method) = NULL;
static DLSYM_PROTOTYPE(UI_set_result) = NULL;

DEFINE_TRIVIAL_CLEANUP_FUNC_FULL_RENAME(UI_METHOD*, sym_UI_destroy_method, UI_destroy_methodp, NULL);
#endif

static size_t missing_ASN1_STRING_get_length(const ASN1_STRING *x) {
        return MAX(sym_ASN1_STRING_length(x), 0);
}

static int missing_ASN1_STRING_set1_data(ASN1_STRING *str, const uint8_t *data, size_t len) {
        if (sym_ASN1_STRING_type(str) == V_ASN1_BIT_STRING) {
                log_debug("Cannot set ASN.1 bit string data with ASN1_STRING_set1_data().");
                return 0;
        }

        if (len > INT_MAX) {
                log_debug("ASN.1 string data is too large for ASN1_STRING_set(): %zu bytes.", len);
                return 0;
        }

        return sym_ASN1_STRING_set(str, data, (int) len);
}

#endif

int dlopen_libcrypto(int log_level) {
#if HAVE_OPENSSL
        static void *libcrypto_dl = NULL;
        int r;

        LIBCRYPTO_NOTE(suggested);

        if (libcrypto_dl)
                return 0;

        FOREACH_STRING(soname, "libcrypto.so.4", "libcrypto.so.3") {
                _cleanup_(dlclosep) void *dl = NULL;

                r = dlopen_many_sym_or_warn(
                        &dl,
                        soname,
                        LOG_DEBUG,
                        DLSYM_ARG(ASN1_ANY_it),
                        DLSYM_ARG(ASN1_BIT_STRING_it),
                        DLSYM_ARG(ASN1_BMPSTRING_it),
                        DLSYM_ARG(ASN1_BMPSTRING_new),
                        DLSYM_ARG(ASN1_IA5STRING_it),
                        DLSYM_ARG(ASN1_INTEGER_dup),
                        DLSYM_ARG(ASN1_INTEGER_free),
                        DLSYM_ARG(ASN1_INTEGER_set),
                        DLSYM_ARG(ASN1_OBJECT_it),
                        DLSYM_ARG(ASN1_OCTET_STRING_free),
                        DLSYM_ARG(ASN1_OCTET_STRING_it),
                        DLSYM_ARG(ASN1_OCTET_STRING_set),
                        DLSYM_ARG(ASN1_STRING_get0_data),
                        DLSYM_ARG(ASN1_STRING_new),
                        DLSYM_ARG(ASN1_STRING_set0),
                        DLSYM_ARG(ASN1_STRING_type),
                        DLSYM_ARG(ASN1_TIME_free),
                        DLSYM_ARG(ASN1_TIME_set),
                        DLSYM_ARG(ASN1_TYPE_new),
                        DLSYM_ARG(ASN1_get_object),
                        DLSYM_ARG(ASN1_item_d2i),
                        DLSYM_ARG(ASN1_item_free),
                        DLSYM_ARG(ASN1_item_i2d),
                        DLSYM_ARG(ASN1_item_new),
                        DLSYM_ARG(BASIC_CONSTRAINTS_free),
                        DLSYM_ARG(BASIC_CONSTRAINTS_new),
                        DLSYM_ARG(BIO_ctrl),
                        DLSYM_ARG(BIO_f_md),
                        DLSYM_ARG(BIO_find_type),
                        DLSYM_ARG(BIO_free),
                        DLSYM_ARG(BIO_free_all),
                        DLSYM_ARG(BIO_new),
                        DLSYM_ARG(BIO_new_mem_buf),
                        DLSYM_ARG(BIO_new_socket),
                        DLSYM_ARG(BIO_push),
                        DLSYM_ARG(BIO_s_mem),
                        DLSYM_ARG(BIO_s_null),
                        DLSYM_ARG(BIO_write),
                        DLSYM_ARG(BN_CTX_free),
                        DLSYM_ARG(BN_CTX_new),
                        DLSYM_ARG(BN_CTX_secure_new),
                        DLSYM_ARG(BN_add),
                        DLSYM_ARG(BN_add_word),
                        DLSYM_ARG(BN_bin2bn),
                        DLSYM_ARG(BN_bn2bin),
                        DLSYM_ARG(BN_bn2binpad),
                        DLSYM_ARG(BN_bn2nativepad),
                        DLSYM_ARG(BN_check_prime),
                        DLSYM_ARG(BN_clear_free),
                        DLSYM_ARG(BN_cmp),
                        DLSYM_ARG(BN_copy),
                        DLSYM_ARG(BN_free),
                        DLSYM_ARG(BN_is_negative),
                        DLSYM_ARG(BN_mod_exp),
                        DLSYM_ARG(BN_mod_inverse),
                        DLSYM_ARG(BN_mod_lshift1_quick),
                        DLSYM_ARG(BN_mod_mul),
                        DLSYM_ARG(BN_mod_sqr),
                        DLSYM_ARG(BN_mod_sub),
                        DLSYM_ARG(BN_mul),
                        DLSYM_ARG(BN_new),
                        DLSYM_ARG(BN_nnmod),
                        DLSYM_ARG(BN_num_bits),
                        DLSYM_ARG(BN_secure_new),
                        DLSYM_ARG(BN_set_word),
                        DLSYM_ARG(BN_sub_word),
                        DLSYM_ARG(BN_to_ASN1_INTEGER),
                        DLSYM_ARG(CMS_ContentInfo_free),
                        DLSYM_ARG(CMS_SignerInfo_get0_algs),
                        DLSYM_ARG(CMS_SignerInfo_set1_signer_cert),
                        DLSYM_ARG(CMS_SignerInfo_verify),
                        DLSYM_ARG(CMS_SignerInfo_verify_content),
                        DLSYM_ARG(CMS_add1_signer),
                        DLSYM_ARG(CMS_dataFinal),
                        DLSYM_ARG(CMS_dataInit),
                        DLSYM_ARG(CMS_get0_SignerInfos),
                        DLSYM_ARG(CMS_get0_eContentType),
                        DLSYM_ARG(CMS_get0_type),
                        DLSYM_ARG(CMS_is_detached),
                        DLSYM_ARG(CMS_sign),
                        DLSYM_ARG(CMS_signed_get0_data_by_OBJ),
                        DLSYM_ARG(CMS_signed_get_attr_count),
                        DLSYM_ARG(CRYPTO_free),
                        DLSYM_ARG(ECDSA_SIG_free),
                        DLSYM_ARG(ECDSA_SIG_get0_r),
                        DLSYM_ARG(ECDSA_SIG_get0_s),
                        DLSYM_ARG(ECDSA_SIG_new),
                        DLSYM_ARG(ECDSA_SIG_set0),
                        DLSYM_ARG(EC_GROUP_free),
                        DLSYM_ARG(EC_GROUP_get0_generator),
                        DLSYM_ARG(EC_GROUP_get0_order),
                        DLSYM_ARG(EC_GROUP_get_curve),
                        DLSYM_ARG(EC_GROUP_get_curve_name),
                        DLSYM_ARG(EC_GROUP_get_degree),
                        DLSYM_ARG(EC_GROUP_get_field_type),
                        DLSYM_ARG(EC_GROUP_new_by_curve_name),
                        DLSYM_ARG(EC_POINT_free),
                        DLSYM_ARG(EC_POINT_new),
                        DLSYM_ARG(EC_POINT_oct2point),
                        DLSYM_ARG(EC_POINT_point2buf),
                        DLSYM_ARG(EC_POINT_point2oct),
                        DLSYM_ARG(EC_POINT_set_affine_coordinates),
                        DLSYM_ARG(ERR_clear_error),
                        DLSYM_ARG(ERR_error_string),
                        DLSYM_ARG(ERR_error_string_n),
                        DLSYM_ARG(ERR_get_error),
                        DLSYM_ARG(ERR_peek_last_error),
                        DLSYM_ARG(EVP_CIPHER_CTX_ctrl),
                        DLSYM_ARG(EVP_CIPHER_CTX_free),
                        DLSYM_ARG(EVP_CIPHER_CTX_get_block_size),
                        DLSYM_ARG(EVP_CIPHER_CTX_get_tag_length),
                        DLSYM_ARG(EVP_CIPHER_CTX_new),
                        DLSYM_ARG(EVP_CIPHER_fetch),
                        DLSYM_ARG(EVP_CIPHER_free),
                        DLSYM_ARG(EVP_CIPHER_get_block_size),
                        DLSYM_ARG(EVP_CIPHER_get_iv_length),
                        DLSYM_ARG(EVP_CIPHER_get_key_length),
                        DLSYM_ARG(EVP_DecryptFinal_ex),
                        DLSYM_ARG(EVP_DecryptInit_ex),
                        DLSYM_ARG(EVP_DecryptUpdate),
                        DLSYM_ARG(EVP_Digest),
                        DLSYM_ARG(EVP_DigestFinal_ex),
                        DLSYM_ARG(EVP_DigestInit_ex),
                        DLSYM_ARG(EVP_DigestSign),
                        DLSYM_ARG(EVP_DigestSignInit),
                        DLSYM_ARG(EVP_DigestUpdate),
                        DLSYM_ARG(EVP_DigestVerify),
                        DLSYM_ARG(EVP_DigestVerifyInit),
                        DLSYM_ARG(EVP_EncryptFinal_ex),
                        DLSYM_ARG(EVP_EncryptInit),
                        DLSYM_ARG(EVP_EncryptInit_ex),
                        DLSYM_ARG(EVP_EncryptUpdate),
                        DLSYM_ARG(EVP_KDF_CTX_free),
                        DLSYM_ARG(EVP_KDF_CTX_new),
                        DLSYM_ARG(EVP_KDF_derive),
                        DLSYM_ARG(EVP_KDF_fetch),
                        DLSYM_ARG(EVP_KDF_free),
                        DLSYM_ARG(EVP_MAC_CTX_free),
                        DLSYM_ARG(EVP_MAC_CTX_get_mac_size),
                        DLSYM_ARG(EVP_MAC_CTX_new),
                        DLSYM_ARG(EVP_MAC_fetch),
                        DLSYM_ARG(EVP_MAC_final),
                        DLSYM_ARG(EVP_MAC_free),
                        DLSYM_ARG(EVP_MAC_init),
                        DLSYM_ARG(EVP_MAC_update),
                        DLSYM_ARG(EVP_MD_CTX_copy_ex),
                        DLSYM_ARG(EVP_MD_CTX_free),
                        DLSYM_ARG(EVP_MD_CTX_get0_md),
                        DLSYM_ARG(EVP_MD_CTX_new),
                        DLSYM_ARG(EVP_MD_CTX_set_pkey_ctx),
                        DLSYM_ARG(EVP_MD_fetch),
                        DLSYM_ARG(EVP_MD_free),
                        DLSYM_ARG(EVP_MD_get0_name),
                        DLSYM_ARG(EVP_MD_get_size),
                        DLSYM_ARG(EVP_MD_get_type),
                        DLSYM_ARG(EVP_PKEY_CTX_free),
                        DLSYM_ARG(EVP_PKEY_CTX_new),
                        DLSYM_ARG(EVP_PKEY_CTX_new_from_name),
                        DLSYM_ARG(EVP_PKEY_CTX_new_from_pkey),
                        DLSYM_ARG(EVP_PKEY_CTX_new_id),
                        DLSYM_ARG(EVP_PKEY_CTX_set0_rsa_oaep_label),
                        DLSYM_ARG(EVP_PKEY_CTX_set_ec_paramgen_curve_nid),
                        DLSYM_ARG(EVP_PKEY_CTX_set_params),
                        DLSYM_ARG(EVP_PKEY_CTX_set_rsa_keygen_bits),
                        DLSYM_ARG(EVP_PKEY_CTX_set_rsa_oaep_md),
                        DLSYM_ARG(EVP_PKEY_CTX_set_rsa_padding),
                        DLSYM_ARG(EVP_PKEY_CTX_set_signature_md),
                        DLSYM_ARG(EVP_PKEY_CTX_settable_params),
                        DLSYM_ARG(EVP_PKEY_derive),
                        DLSYM_ARG(EVP_PKEY_derive_init),
                        DLSYM_ARG(EVP_PKEY_derive_set_peer),
                        DLSYM_ARG(EVP_PKEY_encrypt),
                        DLSYM_ARG(EVP_PKEY_encrypt_init),
                        DLSYM_ARG(EVP_PKEY_eq),
                        DLSYM_ARG(EVP_PKEY_free),
                        DLSYM_ARG(EVP_PKEY_fromdata),
                        DLSYM_ARG(EVP_PKEY_fromdata_init),
                        DLSYM_ARG(EVP_PKEY_generate),
                        DLSYM_ARG(EVP_PKEY_get0_type_name),
                        DLSYM_ARG(EVP_PKEY_get1_encoded_public_key),
                        DLSYM_ARG(EVP_PKEY_get_base_id),
                        DLSYM_ARG(EVP_PKEY_get_bits),
                        DLSYM_ARG(EVP_PKEY_get_bn_param),
                        DLSYM_ARG(EVP_PKEY_get_default_digest_name),
                        DLSYM_ARG(EVP_PKEY_get_group_name),
                        DLSYM_ARG(EVP_PKEY_get_id),
                        DLSYM_ARG(EVP_PKEY_get_octet_string_param),
                        DLSYM_ARG(EVP_PKEY_get_security_bits),
                        DLSYM_ARG(EVP_PKEY_get_size),
                        DLSYM_ARG(EVP_PKEY_get_utf8_string_param),
                        DLSYM_ARG(EVP_PKEY_is_a),
                        DLSYM_ARG(EVP_PKEY_keygen),
                        DLSYM_ARG(EVP_PKEY_keygen_init),
                        DLSYM_ARG(EVP_PKEY_new),
                        DLSYM_ARG(EVP_PKEY_new_raw_public_key),
                        DLSYM_ARG(EVP_PKEY_public_check),
                        DLSYM_ARG(EVP_PKEY_sign),
                        DLSYM_ARG(EVP_PKEY_sign_init),
                        DLSYM_ARG(EVP_PKEY_verify),
                        DLSYM_ARG(EVP_PKEY_verify_init),
                        DLSYM_ARG(EVP_aes_256_ctr),
                        DLSYM_ARG(EVP_aes_256_gcm),
                        DLSYM_ARG(EVP_get_cipherbyname),
                        DLSYM_ARG(EVP_get_digestbyname),
                        DLSYM_ARG(EVP_sha1),
                        DLSYM_ARG(EVP_sha256),
                        DLSYM_ARG(EVP_sha384),
                        DLSYM_ARG(EVP_sha512),
                        DLSYM_ARG(HMAC),
                        DLSYM_ARG(OBJ_nid2obj),
                        DLSYM_ARG(OBJ_nid2sn),
                        DLSYM_ARG(OBJ_obj2nid),
                        DLSYM_ARG(OBJ_sn2nid),
                        DLSYM_ARG(OBJ_txt2obj),
                        DLSYM_ARG(OPENSSL_sk_new_null),
                        DLSYM_ARG(OPENSSL_sk_num),
                        DLSYM_ARG(OPENSSL_sk_pop_free),
                        DLSYM_ARG(OPENSSL_sk_push),
                        DLSYM_ARG(OPENSSL_sk_value),
                        DLSYM_ARG(OSSL_EC_curve_nid2name),
                        DLSYM_ARG(OSSL_PARAM_BLD_free),
                        DLSYM_ARG(OSSL_PARAM_BLD_new),
                        DLSYM_ARG(OSSL_PARAM_BLD_push_BN),
                        DLSYM_ARG(OSSL_PARAM_BLD_push_octet_string),
                        DLSYM_ARG(OSSL_PARAM_BLD_push_uint),
                        DLSYM_ARG(OSSL_PARAM_BLD_push_utf8_string),
                        DLSYM_ARG(OSSL_PARAM_BLD_to_param),
                        DLSYM_ARG(OSSL_PARAM_construct_BN),
                        DLSYM_ARG(OSSL_PARAM_construct_end),
                        DLSYM_ARG(OSSL_PARAM_construct_octet_string),
                        DLSYM_ARG(OSSL_PARAM_construct_uint),
                        DLSYM_ARG(OSSL_PARAM_construct_utf8_string),
                        DLSYM_ARG(OSSL_PARAM_free),
                        DLSYM_ARG(OSSL_PARAM_locate_const),
                        DLSYM_ARG(OSSL_PROVIDER_try_load),
                        DLSYM_ARG(OSSL_STORE_INFO_free),
                        DLSYM_ARG(OSSL_STORE_INFO_get1_CERT),
                        DLSYM_ARG(OSSL_STORE_INFO_get1_PKEY),
                        DLSYM_ARG(OSSL_STORE_close),
                        DLSYM_ARG(OSSL_STORE_expect),
                        DLSYM_ARG(OSSL_STORE_load),
                        DLSYM_ARG(OSSL_STORE_open),
                        DLSYM_ARG(OpenSSL_version_num),
                        DLSYM_ARG(PEM_read_PUBKEY),
                        DLSYM_ARG(PEM_read_PrivateKey),
                        DLSYM_ARG(PEM_read_X509),
                        DLSYM_ARG(PEM_read_bio_PrivateKey),
                        DLSYM_ARG(PEM_read_bio_X509),
                        DLSYM_ARG(PEM_write),
                        DLSYM_ARG(PEM_write_PUBKEY),
                        DLSYM_ARG(PEM_write_PrivateKey),
                        DLSYM_ARG(PEM_write_X509),
                        DLSYM_ARG(PEM_write_bio_PrivateKey_traditional),
                        DLSYM_ARG(PKCS5_PBKDF2_HMAC),
                        DLSYM_ARG(PKCS7_ATTR_SIGN_it),
                        DLSYM_ARG(PKCS7_SIGNER_INFO_free),
                        DLSYM_ARG(PKCS7_SIGNER_INFO_new),
                        DLSYM_ARG(PKCS7_SIGNER_INFO_set),
                        DLSYM_ARG(PKCS7_add0_attrib_signing_time),
                        DLSYM_ARG(PKCS7_add1_attrib_digest),
                        DLSYM_ARG(PKCS7_add_attrib_content_type),
                        DLSYM_ARG(PKCS7_add_attrib_smimecap),
                        DLSYM_ARG(PKCS7_add_certificate),
                        DLSYM_ARG(PKCS7_add_signed_attribute),
                        DLSYM_ARG(PKCS7_add_signer),
                        DLSYM_ARG(PKCS7_content_new),
                        DLSYM_ARG(PKCS7_ctrl),
                        DLSYM_ARG(PKCS7_dataFinal),
                        DLSYM_ARG(PKCS7_dataInit),
                        DLSYM_ARG(PKCS7_free),
                        DLSYM_ARG(PKCS7_get_signer_info),
                        DLSYM_ARG(PKCS7_new),
                        DLSYM_ARG(PKCS7_set_content),
                        DLSYM_ARG(PKCS7_set_type),
                        DLSYM_ARG(PKCS7_sign),
                        DLSYM_ARG(PKCS7_verify),
                        DLSYM_ARG(SHA512),
                        DLSYM_ARG(X509_ALGOR_free),
                        DLSYM_ARG(X509_ALGOR_get0),
                        DLSYM_ARG(X509_ALGOR_set0),
                        DLSYM_ARG(X509_ATTRIBUTE_free),
                        DLSYM_ARG(X509_NAME_add_entry_by_txt),
                        DLSYM_ARG(X509_NAME_free),
                        DLSYM_ARG(X509_NAME_new),
                        DLSYM_ARG(X509_NAME_oneline),
                        DLSYM_ARG(X509_NAME_set),
                        DLSYM_ARG(X509_VERIFY_PARAM_set1_host),
                        DLSYM_ARG(X509_VERIFY_PARAM_set1_ip),
                        DLSYM_ARG(X509_VERIFY_PARAM_set_hostflags),
                        DLSYM_ARG(X509_add1_ext_i2d),
                        DLSYM_ARG(X509_free),
                        DLSYM_ARG(X509_get0_pubkey),
                        DLSYM_ARG(X509_get0_serialNumber),
                        DLSYM_ARG(X509_get0_subject_key_id),
                        DLSYM_ARG(X509_get_extended_key_usage),
                        DLSYM_ARG(X509_get_extension_flags),
                        DLSYM_ARG(X509_get_issuer_name),
                        DLSYM_ARG(X509_get_key_usage),
                        DLSYM_ARG(X509_get_pubkey),
                        DLSYM_ARG(X509_get_subject_name),
                        DLSYM_ARG(X509_getm_notAfter),
                        DLSYM_ARG(X509_getm_notBefore),
                        DLSYM_ARG(X509_gmtime_adj),
                        DLSYM_ARG(X509_new),
                        DLSYM_ARG(X509_set_issuer_name),
                        DLSYM_ARG(X509_set_pubkey),
                        DLSYM_ARG(X509_set_serialNumber),
                        DLSYM_ARG(X509_set_subject_name),
                        DLSYM_ARG(X509_set_version),
                        DLSYM_ARG(X509_sign),
                        DLSYM_ARG(X509_time_adj_ex),
                        DLSYM_ARG(X509_verify),
                        DLSYM_ARG(d2i_ASN1_OCTET_STRING),
                        DLSYM_ARG(d2i_CMS_ContentInfo),
                        DLSYM_ARG(d2i_ECDSA_SIG),
                        DLSYM_ARG(d2i_ECPKParameters),
                        DLSYM_ARG(d2i_PKCS7),
                        DLSYM_ARG(d2i_PUBKEY),
                        DLSYM_ARG(d2i_X509),
                        DLSYM_ARG(i2d_ASN1_INTEGER),
                        DLSYM_ARG(i2d_CMS_ContentInfo),
                        DLSYM_ARG(i2d_ECDSA_SIG),
                        DLSYM_ARG(i2d_PKCS7),
                        DLSYM_ARG(i2d_PKCS7_fp),
                        DLSYM_ARG(i2d_PUBKEY),
                        DLSYM_ARG(i2d_PublicKey),
                        DLSYM_ARG(i2d_X509),
                        DLSYM_ARG(i2d_X509_NAME));
                if (r < 0)
                        continue;

                sym_ASN1_STRING_get_length = NULL;
                sym_ASN1_STRING_set1_data = NULL;
                sym_ASN1_STRING_length = NULL;
                sym_ASN1_STRING_set = NULL;

                DLSYM_OPTIONAL(dl, ASN1_STRING_get_length);
                DLSYM_OPTIONAL(dl, ASN1_STRING_set1_data);
                if (!sym_ASN1_STRING_get_length)
                        DLSYM_OPTIONAL(dl, ASN1_STRING_length);
                if (!sym_ASN1_STRING_set1_data)
                        DLSYM_OPTIONAL(dl, ASN1_STRING_set);

                if ((!sym_ASN1_STRING_get_length && !sym_ASN1_STRING_length) ||
                    (!sym_ASN1_STRING_set1_data && !sym_ASN1_STRING_set)) {
                        r = log_debug_errno(SYNTHETIC_ERRNO(ELIBBAD),
                                            "Required ASN.1 string APIs are missing from '%s'.", soname);
                        continue;
                }

                /* The new APIs use size_t rather than int, so the legacy symbols need wrappers. */
                if (!sym_ASN1_STRING_get_length)
                        sym_ASN1_STRING_get_length = missing_ASN1_STRING_get_length;
                if (!sym_ASN1_STRING_set1_data)
                        sym_ASN1_STRING_set1_data = missing_ASN1_STRING_set1_data;

                libcrypto_dl = TAKE_PTR(dl);
                break;
        }
        if (r < 0) {
                log_full_errno(log_level, r, "Neither libcrypto.so.4 nor libcrypto.so.3 could be loaded");
                return -EOPNOTSUPP; /* turn into recognizable error */
        }

#ifndef OPENSSL_NO_UI_CONSOLE
        /* Load UI API optionally so we don't fail to load libcrypto.so lacking UI support,
         * even if systemd is built with UI support enabled in the headers. */
        DLSYM_OPTIONAL(libcrypto_dl, UI_OpenSSL);
        DLSYM_OPTIONAL(libcrypto_dl, UI_create_method);
        DLSYM_OPTIONAL(libcrypto_dl, UI_destroy_method);
        DLSYM_OPTIONAL(libcrypto_dl, UI_get0_output_string);
        DLSYM_OPTIONAL(libcrypto_dl, UI_get_default_method);
        DLSYM_OPTIONAL(libcrypto_dl, UI_get_method);
        DLSYM_OPTIONAL(libcrypto_dl, UI_get_string_type);
        DLSYM_OPTIONAL(libcrypto_dl, UI_method_get_ex_data);
        DLSYM_OPTIONAL(libcrypto_dl, UI_method_get_reader);
        DLSYM_OPTIONAL(libcrypto_dl, UI_method_set_ex_data);
        DLSYM_OPTIONAL(libcrypto_dl, UI_method_set_reader);
        DLSYM_OPTIONAL(libcrypto_dl, UI_set_default_method);
        DLSYM_OPTIONAL(libcrypto_dl, UI_set_result);
#endif

#if !defined(OPENSSL_NO_ENGINE) && !defined(OPENSSL_NO_DEPRECATED_3_0)
        /* Load ENGINE API optionally so we don't fail when loading libcrypto.so.4 even if systemd is built
         * with openssl-3 headers. */
        DLSYM_OPTIONAL(libcrypto_dl, ENGINE_by_id);
        DLSYM_OPTIONAL(libcrypto_dl, ENGINE_init);
        DLSYM_OPTIONAL(libcrypto_dl, ENGINE_free);
        DLSYM_OPTIONAL(libcrypto_dl, ENGINE_load_private_key);
#endif

        /* Optional thread pool API (OpenSSL >= 3.2). These symbols are resolved at runtime — if the
         * running libcrypto doesn't provide them, the function pointers stay NULL and threading is
         * skipped in kdf_argon2id_derive(). */
        DLSYM_OPTIONAL(libcrypto_dl, OSSL_set_max_threads);
        DLSYM_OPTIONAL(libcrypto_dl, OSSL_get_max_threads);
        return r;
#else
        return log_full_errno(log_level, SYNTHETIC_ERRNO(EOPNOTSUPP),
                              "libcrypto support is not compiled in.");
#endif
}

bool dlopen_libcrypto_has_argon2id(void) {
#if HAVE_OPENSSL
        if (dlopen_libcrypto(LOG_DEBUG) < 0)
                return false;

        _cleanup_(EVP_KDF_freep) EVP_KDF *kdf = sym_EVP_KDF_fetch(/* libctx= */ NULL, "ARGON2ID", /* properties= */ NULL);
        return !!kdf;
#else
        return false;
#endif
}

#if HAVE_OPENSSL

int openssl_to_errno(unsigned long e) {
        if (e == 0)
                return -ENOTRECOVERABLE;

        if (ERR_SYSTEM_ERROR(e))
                /* ERR_GET_REASON() returns the raw errno in this case. OpenSSL can record a system error
                 * with a zero errno though (e.g. bio_sock2.c raises ERR_LIB_SYS with a socket error that
                 * "may be 0"), which would yield 0 here. Clamp that to -ENOTRECOVERABLE so we never return 0
                 * and break the negative-return invariant that the log_openssl_errors() call sites depend
                 * on. */
                return -ERR_GET_REASON(e) ?: -ENOTRECOVERABLE;

        switch (ERR_GET_REASON(e)) {

        case ERR_R_MALLOC_FAILURE:
                return -ENOMEM;

        case ERR_R_PASSED_NULL_PARAMETER:
        case ERR_R_PASSED_INVALID_ARGUMENT:
#ifdef ERR_R_INVALID_PROPERTY_DEFINITION
        case ERR_R_INVALID_PROPERTY_DEFINITION:
#endif
                return -EINVAL;

        case ERR_R_UNSUPPORTED:
        case ERR_R_FETCH_FAILED:
        case ERR_R_DISABLED:
                return -EOPNOTSUPP;

        case ERR_R_NESTED_ASN1_ERROR:
        case ERR_R_MISSING_ASN1_EOS:
                return -EBADMSG;

#ifdef ERR_R_INTERRUPTED_OR_CANCELLED
        case ERR_R_INTERRUPTED_OR_CANCELLED:
                return -EINTR;
#endif

        default:
                /* Includes the internal/should-not-happen reasons (ERR_R_INTERNAL_ERROR,
                 * ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED, ERR_R_INIT_FAIL, ERR_R_OPERATION_FAIL, …) and the
                 * "error originated in sub-library X" markers, none of which have a meaningful errno. Use
                 * -ENOTRECOVERABLE for these opaque OpenSSL failures, matching the convention used for
                 * unexpected crypto/digest failures elsewhere in the tree, and keeping them distinct from
                 * genuine -EIO (disk/socket) errors. */
                return -ENOTRECOVERABLE;
        }
}

int log_openssl_errors_internal(int level, const char *file, int line, const char *func, const char *format, ...) {
        _cleanup_free_ char *prefix = NULL;
        va_list ap;
        int r;

        va_start(ap, format);
        r = vasprintf(&prefix, format, ap);
        va_end(ap);
        if (r < 0)
                return log_oom_full(level);

        char buf[512]; /* openssl docs require >= 256 */
        int ret = 0;
        for (;;) {
                unsigned long e = sym_ERR_get_error();
                if (e == 0)
                        break;

                sym_ERR_error_string_n(e, buf, sizeof(buf));

                /* The queue is drained oldest-first (ERR_get_error() is FIFO), and the oldest entry is
                 * normally the deepest, most-specific reason while newer entries are higher-level
                 * "came-from" wrappers that translate to the -ENOTRECOVERABLE fallback. Keep the first
                 * specific (non-fallback) errno we see, so a trailing wrapper can't shadow it. */
                int translated = openssl_to_errno(e);
                if (ret == 0 || (ret == -ENOTRECOVERABLE && translated != -ENOTRECOVERABLE))
                        ret = translated;

                log_internal(level, SYNTHETIC_ERRNO(translated), file, line, func, "%s: %s", prefix, buf);
        }

        if (ret == 0) /* The queue was empty. */
                return log_internal(level, SYNTHETIC_ERRNO(ENOTRECOVERABLE), file, line, func, "%s: No OpenSSL errors.", prefix);

        return ret;
}

int openssl_pubkey_from_pem(const void *pem, size_t pem_size, EVP_PKEY **ret) {
        int r;

        assert(pem);
        assert(ret);

        r = dlopen_libcrypto(LOG_DEBUG);
        if (r < 0)
                return r;

        if (pem_size == SIZE_MAX)
                pem_size = strlen(pem);

        _cleanup_fclose_ FILE *f = NULL;
        f = fmemopen((void*) pem, pem_size, "r");
        if (!f)
                return log_oom_debug();

        _cleanup_(EVP_PKEY_freep) EVP_PKEY *pkey = sym_PEM_read_PUBKEY(f, /* x= */ NULL, /* cb= */ NULL, /* u= */ NULL);
        if (!pkey)
                return log_openssl_errors(LOG_DEBUG, "Failed to parse PEM");

        *ret = TAKE_PTR(pkey);
        return 0;
}

int openssl_pubkey_to_pem(EVP_PKEY *pkey, char **ret) {
        int r;

        assert(pkey);
        assert(ret);

        r = dlopen_libcrypto(LOG_DEBUG);
        if (r < 0)
                return r;

        _cleanup_(memstream_done) MemStream m = {};
        FILE *f = memstream_init(&m);
        if (!f)
                return -ENOMEM;

        if (sym_PEM_write_PUBKEY(f, pkey) <= 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to write public key in PEM format");

        return memstream_finalize(&m, ret, /* ret_size= */ NULL);
}

int x509_to_pem(X509 *cert, char **ret) {
        int r;

        assert(cert);
        assert(ret);

        r = dlopen_libcrypto(LOG_DEBUG);
        if (r < 0)
                return r;

        _cleanup_(memstream_done) MemStream m = {};
        FILE *f = memstream_init(&m);
        if (!f)
                return -ENOMEM;

        if (sym_PEM_write_X509(f, cert) <= 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to write certificate in PEM format");

        return memstream_finalize(&m, ret, /* ret_size= */ NULL);
}

/* Returns the number of bytes generated by the specified digest algorithm. This can be used only for
 * fixed-size algorithms, e.g. md5, sha1, sha256, etc. Do not use this for variable-sized digest algorithms,
 * e.g. shake128. Returns 0 on success, -EOPNOTSUPP if the algorithm is not supported, or < 0 for any other
 * error. */
int openssl_digest_size(const char *digest_alg, size_t *ret_digest_size) {
        int r;

        assert(digest_alg);
        assert(ret_digest_size);

        r = dlopen_libcrypto(LOG_DEBUG);
        if (r < 0)
                return r;

        _cleanup_(EVP_MD_freep) EVP_MD *md = sym_EVP_MD_fetch(/* ctx= */ NULL, digest_alg, /* properties= */ NULL);
        if (!md)
                return log_debug_errno(SYNTHETIC_ERRNO(EOPNOTSUPP),
                                       "Digest algorithm '%s' not supported.", digest_alg);

        size_t digest_size = sym_EVP_MD_get_size(md);
        if (digest_size == 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to get Digest size");

        *ret_digest_size = digest_size;

        return 0;
}

/* Calculate the digest hash value for the provided data, using the specified digest algorithm. Returns 0 on
 * success, -EOPNOTSUPP if the digest algorithm is not supported, or < 0 for any other error. */
int openssl_digest_many(
                const char *digest_alg,
                const struct iovec data[],
                size_t n_data,
                void **ret_digest,
                size_t *ret_digest_size) {

        int r;

        assert(digest_alg);
        assert(data || n_data == 0);
        assert(ret_digest);
        /* ret_digest_size is optional, as caller may already know the digest size */

        r = dlopen_libcrypto(LOG_DEBUG);
        if (r < 0)
                return r;

        _cleanup_(EVP_MD_freep) EVP_MD *md = sym_EVP_MD_fetch(/* ctx= */ NULL, digest_alg, /* properties= */ NULL);
        if (!md)
                return log_debug_errno(SYNTHETIC_ERRNO(EOPNOTSUPP),
                                       "Digest algorithm '%s' not supported.", digest_alg);

        _cleanup_(EVP_MD_CTX_freep) EVP_MD_CTX *ctx = sym_EVP_MD_CTX_new();
        if (!ctx)
                return log_openssl_errors(LOG_DEBUG, "Failed to create new EVP_MD_CTX");

        if (!sym_EVP_DigestInit_ex(ctx, md, /* impl= */ NULL))
                return log_openssl_errors(LOG_DEBUG, "Failed to initialize EVP_MD_CTX");

        for (size_t i = 0; i < n_data; i++)
                if (!sym_EVP_DigestUpdate(ctx, data[i].iov_base, data[i].iov_len))
                        return log_openssl_errors(LOG_DEBUG, "Failed to update Digest");

        size_t digest_size;
        r = openssl_digest_size(digest_alg, &digest_size);
        if (r < 0)
                return r;

        _cleanup_free_ void *buf = malloc(digest_size);
        if (!buf)
                return log_oom_debug();

        unsigned size;
        if (!sym_EVP_DigestFinal_ex(ctx, buf, &size))
                return log_openssl_errors(LOG_DEBUG, "Failed to finalize Digest");

        assert(size == digest_size);

        *ret_digest = TAKE_PTR(buf);
        if (ret_digest_size)
                *ret_digest_size = size;

        return 0;
}

/* Calculate the HMAC digest hash value for the provided data, using the provided key and specified digest
 * algorithm. Returns 0 on success, -EOPNOTSUPP if the digest algorithm is not supported, or < 0 for any
 * other error. */
int openssl_hmac_many(
                const char *digest_alg,
                const void *key,
                size_t key_size,
                const struct iovec data[],
                size_t n_data,
                void **ret_digest,
                size_t *ret_digest_size) {

        int r;

        assert(digest_alg);
        assert(key);
        assert(data || n_data == 0);
        assert(ret_digest);
        /* ret_digest_size is optional, as caller may already know the digest size */

        r = dlopen_libcrypto(LOG_DEBUG);
        if (r < 0)
                return r;

        _cleanup_(EVP_MD_freep) EVP_MD *md = sym_EVP_MD_fetch(/* ctx= */ NULL, digest_alg, /* properties= */ NULL);
        if (!md)
                return log_debug_errno(SYNTHETIC_ERRNO(EOPNOTSUPP),
                                       "Digest algorithm '%s' not supported.", digest_alg);

        _cleanup_(EVP_MAC_freep) EVP_MAC *mac = sym_EVP_MAC_fetch(/* libctx= */ NULL, "HMAC", /* properties= */ NULL);
        if (!mac)
                return log_openssl_errors(LOG_DEBUG, "Failed to create new EVP_MAC");

        _cleanup_(EVP_MAC_CTX_freep) EVP_MAC_CTX *ctx = sym_EVP_MAC_CTX_new(mac);
        if (!ctx)
                return log_openssl_errors(LOG_DEBUG, "Failed to create new EVP_MAC_CTX");

        _cleanup_(OSSL_PARAM_BLD_freep) OSSL_PARAM_BLD *bld = sym_OSSL_PARAM_BLD_new();
        if (!bld)
                return log_openssl_errors(LOG_DEBUG, "Failed to create new OSSL_PARAM_BLD");

        if (!sym_OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_MAC_PARAM_DIGEST, (char*) digest_alg, /* bsize= */ 0))
                return log_openssl_errors(LOG_DEBUG, "Failed to set HMAC OSSL_MAC_PARAM_DIGEST");

        _cleanup_(OSSL_PARAM_freep) OSSL_PARAM *params = sym_OSSL_PARAM_BLD_to_param(bld);
        if (!params)
                return log_openssl_errors(LOG_DEBUG, "Failed to build HMAC OSSL_PARAM");

        if (!sym_EVP_MAC_init(ctx, key, key_size, params))
                return log_openssl_errors(LOG_DEBUG, "Failed to initialize EVP_MAC_CTX");

        for (size_t i = 0; i < n_data; i++)
                if (!sym_EVP_MAC_update(ctx, data[i].iov_base, data[i].iov_len))
                        return log_openssl_errors(LOG_DEBUG, "Failed to update HMAC");

        size_t digest_size = sym_EVP_MAC_CTX_get_mac_size(ctx);
        if (digest_size == 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to get HMAC digest size");

        _cleanup_free_ void *buf = malloc(digest_size);
        if (!buf)
                return log_oom_debug();

        size_t size;
        if (!sym_EVP_MAC_final(ctx, buf, &size, digest_size))
                return log_openssl_errors(LOG_DEBUG, "Failed to finalize HMAC");

        assert(size == digest_size);

        *ret_digest = TAKE_PTR(buf);
        if (ret_digest_size)
                *ret_digest_size = size;

        return 0;
}

/* Symmetric Cipher encryption using the alg-bits-mode cipher, e.g. AES-128-CFB. The key is required and must
 * be at least the minimum required key length for the cipher. The IV is optional but, if provided, it must
 * be at least the minimum iv length for the cipher. If no IV is provided and the cipher requires one, a
 * buffer of zeroes is used. Returns 0 on success, -EOPNOTSUPP if the cipher algorithm is not supported, or <
 * 0 on any other error. */
int openssl_cipher_many(
                const char *alg,
                size_t bits,
                const char *mode,
                const void *key,
                size_t key_size,
                const void *iv,
                size_t iv_size,
                const struct iovec data[],
                size_t n_data,
                void **ret,
                size_t *ret_size) {

        int r;

        assert(alg);
        assert(bits > 0);
        assert(mode);
        assert(key);
        assert(iv || iv_size == 0);
        assert(data || n_data == 0);
        assert(ret);
        assert(ret_size);

        r = dlopen_libcrypto(LOG_DEBUG);
        if (r < 0)
                return r;

        _cleanup_free_ char *cipher_alg = NULL;
        if (asprintf(&cipher_alg, "%s-%zu-%s", alg, bits, mode) < 0)
                return log_oom_debug();

        _cleanup_(EVP_CIPHER_freep) EVP_CIPHER *cipher = sym_EVP_CIPHER_fetch(/* ctx= */ NULL, cipher_alg, /* properties= */ NULL);
        if (!cipher)
                return log_debug_errno(SYNTHETIC_ERRNO(EOPNOTSUPP),
                                       "Cipher algorithm '%s' not supported.", cipher_alg);

        _cleanup_(EVP_CIPHER_CTX_freep) EVP_CIPHER_CTX *ctx = sym_EVP_CIPHER_CTX_new();
        if (!ctx)
                return log_openssl_errors(LOG_DEBUG, "Failed to create new EVP_CIPHER_CTX");

        /* Verify enough key data was provided. */
        int cipher_key_length = sym_EVP_CIPHER_get_key_length(cipher);
        assert(cipher_key_length >= 0);
        if ((size_t) cipher_key_length > key_size)
                return log_debug_errno(SYNTHETIC_ERRNO(EINVAL),
                                       "Not enough key bytes provided, require %d", cipher_key_length);

        /* Verify enough IV data was provided or, if no IV was provided, use a zeroed buffer for IV data. */
        int cipher_iv_length = sym_EVP_CIPHER_get_iv_length(cipher);
        assert(cipher_iv_length >= 0);
        _cleanup_free_ void *zero_iv = NULL;
        if (iv_size == 0) {
                zero_iv = malloc0(cipher_iv_length);
                if (!zero_iv)
                        return log_oom_debug();

                iv = zero_iv;
                iv_size = (size_t) cipher_iv_length;
        }
        if ((size_t) cipher_iv_length > iv_size)
                return log_debug_errno(SYNTHETIC_ERRNO(EINVAL),
                                       "Not enough IV bytes provided, require %d", cipher_iv_length);

        if (!sym_EVP_EncryptInit(ctx, cipher, key, iv))
                return log_openssl_errors(LOG_DEBUG, "Failed to initialize EVP_CIPHER_CTX.");

        int cipher_block_size = sym_EVP_CIPHER_CTX_get_block_size(ctx);
        assert(cipher_block_size > 0);

        _cleanup_free_ uint8_t *buf = NULL;
        size_t size = 0;

        for (size_t i = 0; i < n_data; i++) {
                /* Cipher may produce (up to) input length + cipher block size of output. */
                if (!GREEDY_REALLOC(buf, size + data[i].iov_len + cipher_block_size))
                        return log_oom_debug();

                int update_size;
                if (!sym_EVP_EncryptUpdate(ctx, &buf[size], &update_size, data[i].iov_base, data[i].iov_len))
                        return log_openssl_errors(LOG_DEBUG, "Failed to update Cipher.");

                size += update_size;
        }

        if (!GREEDY_REALLOC(buf, size + cipher_block_size))
                return log_oom_debug();

        int final_size;
        if (!sym_EVP_EncryptFinal_ex(ctx, &buf[size], &final_size))
                return log_openssl_errors(LOG_DEBUG, "Failed to finalize Cipher.");

        *ret = TAKE_PTR(buf);
        *ret_size = size + final_size;

        return 0;
}

/* Perform Single-Step (aka "Concat") KDF. Currently, this only supports using the digest for the auxiliary
 * function. The derive_size parameter specifies how many bytes are derived.
 *
 * For more details see: https://www.openssl.org/docs/manmaster/man7/EVP_KDF-SS.html */
int kdf_ss_derive(
                const char *digest,
                const void *key,
                size_t key_size,
                const void *salt,
                size_t salt_size,
                const void *info,
                size_t info_size,
                size_t derive_size,
                void **ret) {

        int r;

        assert(digest);
        assert(key);
        assert(derive_size > 0);
        assert(ret);

        r = dlopen_libcrypto(LOG_DEBUG);
        if (r < 0)
                return r;

        _cleanup_(EVP_KDF_freep) EVP_KDF *kdf = sym_EVP_KDF_fetch(/* libctx= */ NULL, "SSKDF", /* properties= */ NULL);
        if (!kdf)
                return log_openssl_errors(LOG_DEBUG, "Failed to create new EVP_KDF");

        _cleanup_(EVP_KDF_CTX_freep) EVP_KDF_CTX *ctx = sym_EVP_KDF_CTX_new(kdf);
        if (!ctx)
                return log_openssl_errors(LOG_DEBUG, "Failed to create new EVP_KDF_CTX");

        _cleanup_(OSSL_PARAM_BLD_freep) OSSL_PARAM_BLD *bld = sym_OSSL_PARAM_BLD_new();
        if (!bld)
                return log_openssl_errors(LOG_DEBUG, "Failed to create new OSSL_PARAM_BLD");

        _cleanup_free_ void *buf = malloc(derive_size);
        if (!buf)
                return log_oom_debug();

        if (!sym_OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_KDF_PARAM_DIGEST, (char*) digest, /* bsize= */ 0))
                return log_openssl_errors(LOG_DEBUG, "Failed to add KDF-SS OSSL_KDF_PARAM_DIGEST");

        if (!sym_OSSL_PARAM_BLD_push_octet_string(bld, OSSL_KDF_PARAM_KEY, (char*) key, key_size))
                return log_openssl_errors(LOG_DEBUG, "Failed to add KDF-SS OSSL_KDF_PARAM_KEY");

        if (salt)
                if (!sym_OSSL_PARAM_BLD_push_octet_string(bld, OSSL_KDF_PARAM_SALT, (char*) salt, salt_size))
                        return log_openssl_errors(LOG_DEBUG, "Failed to add KDF-SS OSSL_KDF_PARAM_SALT");

        if (info)
                if (!sym_OSSL_PARAM_BLD_push_octet_string(bld, OSSL_KDF_PARAM_INFO, (char*) info, info_size))
                        return log_openssl_errors(LOG_DEBUG, "Failed to add KDF-SS OSSL_KDF_PARAM_INFO");

        _cleanup_(OSSL_PARAM_freep) OSSL_PARAM *params = sym_OSSL_PARAM_BLD_to_param(bld);
        if (!params)
                return log_openssl_errors(LOG_DEBUG, "Failed to build KDF-SS OSSL_PARAM");

        if (sym_EVP_KDF_derive(ctx, buf, derive_size, params) <= 0)
                return log_openssl_errors(LOG_DEBUG, "OpenSSL KDF-SS derive failed");

        *ret = TAKE_PTR(buf);

        return 0;
}

/* Perform Key-Based HMAC KDF. The mode must be "COUNTER" or "FEEDBACK". The parameter naming is from the
 * OpenSSL api, and maps to SP800-108 naming as "...key, salt, info, and seed correspond to KI, Label,
 * Context, and IV (respectively)...". The derive_size parameter specifies how many bytes are derived.
 *
 * For more details see: https://www.openssl.org/docs/manmaster/man7/EVP_KDF-KB.html */
int kdf_kb_hmac_derive(
                const char *mode,
                const char *digest,
                const void *key,
                size_t key_size,
                const void *salt,
                size_t salt_size,
                const void *info,
                size_t info_size,
                const void *seed,
                size_t seed_size,
                size_t derive_size,
                void **ret) {

        int r;

        assert(mode);
        assert(strcaseeq(mode, "COUNTER") || strcaseeq(mode, "FEEDBACK"));
        assert(digest);
        assert(key || key_size == 0);
        assert(salt || salt_size == 0);
        assert(info || info_size == 0);
        assert(seed || seed_size == 0);
        assert(derive_size > 0);
        assert(ret);

        r = dlopen_libcrypto(LOG_DEBUG);
        if (r < 0)
                return r;

        _cleanup_(EVP_KDF_freep) EVP_KDF *kdf = sym_EVP_KDF_fetch(/* libctx= */ NULL, "KBKDF", /* properties= */ NULL);
        if (!kdf)
                return log_openssl_errors(LOG_DEBUG, "Failed to create new EVP_KDF");

        _cleanup_(EVP_KDF_CTX_freep) EVP_KDF_CTX *ctx = sym_EVP_KDF_CTX_new(kdf);
        if (!ctx)
                return log_openssl_errors(LOG_DEBUG, "Failed to create new EVP_KDF_CTX");

        _cleanup_(OSSL_PARAM_BLD_freep) OSSL_PARAM_BLD *bld = sym_OSSL_PARAM_BLD_new();
        if (!bld)
                return log_openssl_errors(LOG_DEBUG, "Failed to create new OSSL_PARAM_BLD");

        if (!sym_OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_KDF_PARAM_MAC, (char*) "HMAC", /* bsize= */ 0))
                return log_openssl_errors(LOG_DEBUG, "Failed to add KDF-KB OSSL_KDF_PARAM_MAC");

        if (!sym_OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_KDF_PARAM_MODE, (char*) mode, /* bsize= */ 0))
                return log_openssl_errors(LOG_DEBUG, "Failed to add KDF-KB OSSL_KDF_PARAM_MODE");

        if (!sym_OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_KDF_PARAM_DIGEST, (char*) digest, /* bsize= */ 0))
                return log_openssl_errors(LOG_DEBUG, "Failed to add KDF-KB OSSL_KDF_PARAM_DIGEST");

        if (key)
                if (!sym_OSSL_PARAM_BLD_push_octet_string(bld, OSSL_KDF_PARAM_KEY, (char*) key, key_size))
                        return log_openssl_errors(LOG_DEBUG, "Failed to add KDF-KB OSSL_KDF_PARAM_KEY");

        if (salt)
                if (!sym_OSSL_PARAM_BLD_push_octet_string(bld, OSSL_KDF_PARAM_SALT, (char*) salt, salt_size))
                        return log_openssl_errors(LOG_DEBUG, "Failed to add KDF-KB OSSL_KDF_PARAM_SALT");

        if (info)
                if (!sym_OSSL_PARAM_BLD_push_octet_string(bld, OSSL_KDF_PARAM_INFO, (char*) info, info_size))
                        return log_openssl_errors(LOG_DEBUG, "Failed to add KDF-KB OSSL_KDF_PARAM_INFO");

        if (seed)
                if (!sym_OSSL_PARAM_BLD_push_octet_string(bld, OSSL_KDF_PARAM_SEED, (char*) seed, seed_size))
                        return log_openssl_errors(LOG_DEBUG, "Failed to add KDF-KB OSSL_KDF_PARAM_SEED");

        _cleanup_(OSSL_PARAM_freep) OSSL_PARAM *params = sym_OSSL_PARAM_BLD_to_param(bld);
        if (!params)
                return log_openssl_errors(LOG_DEBUG, "Failed to build KDF-KB OSSL_PARAM");

        _cleanup_free_ void *buf = malloc(derive_size);
        if (!buf)
                return log_oom_debug();

        if (sym_EVP_KDF_derive(ctx, buf, derive_size, params) <= 0)
                return log_openssl_errors(LOG_DEBUG, "OpenSSL KDF-KB derive failed");

        *ret = TAKE_PTR(buf);

        return 0;
}

/* Perform Argon2id KDF, producing derive_size bytes of output.
 *
 * For more details see: https://docs.openssl.org/master/man7/EVP_KDF-ARGON2/ */
int kdf_argon2id_derive(
                const struct iovec *password,
                const struct iovec *salt,
                const Argon2IdParameters *params,
                size_t derive_size,
                struct iovec *ret) {

        int r;

        assert(!password || password->iov_len > 0);
        assert(!salt || salt->iov_len > 0);
        assert(derive_size > 0);
        assert(ret);

        r = dlopen_libcrypto(LOG_DEBUG);
        if (r < 0)
                return r;

        _cleanup_(EVP_KDF_freep) EVP_KDF *kdf = sym_EVP_KDF_fetch(/* libctx= */ NULL, "ARGON2ID", /* properties= */ NULL);
        if (!kdf)
                return log_openssl_errors(LOG_DEBUG, "Failed to create new EVP_KDF for ARGON2ID");

        _cleanup_(EVP_KDF_CTX_freep) EVP_KDF_CTX *ctx = sym_EVP_KDF_CTX_new(kdf);
        if (!ctx)
                return log_openssl_errors(LOG_DEBUG, "Failed to create new EVP_KDF_CTX");

        _cleanup_(OSSL_PARAM_BLD_freep) OSSL_PARAM_BLD *bld = sym_OSSL_PARAM_BLD_new();
        if (!bld)
                return log_openssl_errors(LOG_DEBUG, "Failed to create new OSSL_PARAM_BLD");

        assert(params);
        assert(params->memcost_bytes > 0);
        assert(params->iterations > 0);
        assert(params->lanes > 0);

        _cleanup_(erase_and_freep) void *buf = malloc(derive_size);
        if (!buf)
                return log_oom_debug();

        if (password && !sym_OSSL_PARAM_BLD_push_octet_string(bld, "pass", password->iov_base, password->iov_len))
                return log_openssl_errors(LOG_DEBUG, "Failed to add ARGON2ID pass");

        if (salt && !sym_OSSL_PARAM_BLD_push_octet_string(bld, "salt", salt->iov_base, salt->iov_len))
                return log_openssl_errors(LOG_DEBUG, "Failed to add ARGON2ID salt");

        uint64_t memcost_kb = params->memcost_bytes / 1024;

        if (memcost_kb > UINT_MAX)
                return log_debug_errno(SYNTHETIC_ERRNO(EINVAL), "Argon2id memory cost too large: %"PRIu64" bytes", params->memcost_bytes);

        if (!sym_OSSL_PARAM_BLD_push_uint(bld, "memcost", (unsigned) memcost_kb))
                return log_openssl_errors(LOG_DEBUG, "Failed to add ARGON2ID memcost");

        if (!sym_OSSL_PARAM_BLD_push_uint(bld, "iter", params->iterations))
                return log_openssl_errors(LOG_DEBUG, "Failed to add ARGON2ID iter");

        if (!sym_OSSL_PARAM_BLD_push_uint(bld, "lanes", params->lanes))
                return log_openssl_errors(LOG_DEBUG, "Failed to add ARGON2ID lanes");

        /* FIXME: drop sym_OSSL_set_max_threads() conditionalization once OpenSSL 3.2 becomes the minimum baseline */
        if (params->lanes > 1 && sym_OSSL_set_max_threads && !sym_OSSL_PARAM_BLD_push_uint(bld, "threads", params->lanes))
                return log_openssl_errors(LOG_DEBUG, "Failed to add ARGON2ID threads");

        _cleanup_(OSSL_PARAM_freep) OSSL_PARAM *openssl_params = sym_OSSL_PARAM_BLD_to_param(bld);
        if (!openssl_params)
                return log_openssl_errors(LOG_DEBUG, "Failed to build ARGON2ID OSSL_PARAM");

        /* FIXME: drop sym_OSSL_set_max_threads() conditionalization once OpenSSL 3.2 becomes the minimum baseline */
        uint64_t saved_max_threads = 0;
        if (params->lanes > 1 && sym_OSSL_set_max_threads) {
                if (sym_OSSL_get_max_threads)
                        saved_max_threads = sym_OSSL_get_max_threads(/* ctx= */ NULL);
                if (!sym_OSSL_set_max_threads(/* ctx= */ NULL, params->lanes))
                        return log_openssl_errors(LOG_DEBUG, "Failed to set Argon2id thread pool size");
        }

        if (sym_EVP_KDF_derive(ctx, buf, derive_size, openssl_params) <= 0) {
                if (params->lanes > 1 && sym_OSSL_set_max_threads)
                        sym_OSSL_set_max_threads(/* ctx= */ NULL, saved_max_threads);
                return log_openssl_errors(LOG_DEBUG, "OpenSSL ARGON2ID derive failed");
        }

        if (params->lanes > 1 && sym_OSSL_set_max_threads)
                sym_OSSL_set_max_threads(/* ctx= */ NULL, saved_max_threads);

        ret->iov_base = TAKE_PTR(buf);
        ret->iov_len = derive_size;

        return 0;
}

/* Perform HKDF (RFC 5869). 'key' is the input keying material (required, non-empty). 'salt' and 'info'
 * are optional: pass NULL or an empty iovec to omit. The output is written to 'ret' as a fresh allocation
 * of 'derive_size' bytes (must be ≤ 255 × HashLen).
 *
 * For more details see: https://www.openssl.org/docs/manmaster/man7/EVP_KDF-HKDF.html */
int kdf_hkdf_derive(
                const char *digest,
                const struct iovec *key,
                const struct iovec *salt,
                const struct iovec *info,
                size_t derive_size,
                struct iovec *ret) {

        int r;

        assert(digest);
        assert(iovec_is_set(key));
        assert(iovec_is_valid(salt));
        assert(iovec_is_valid(info));
        assert(derive_size > 0);
        assert(ret);

        r = dlopen_libcrypto(LOG_DEBUG);
        if (r < 0)
                return r;

        _cleanup_(EVP_KDF_freep) EVP_KDF *kdf = sym_EVP_KDF_fetch(/* libctx= */ NULL, "HKDF", /* properties= */ NULL);
        if (!kdf)
                return log_openssl_errors(LOG_DEBUG, "Failed to create new EVP_KDF");

        _cleanup_(EVP_KDF_CTX_freep) EVP_KDF_CTX *ctx = sym_EVP_KDF_CTX_new(kdf);
        if (!ctx)
                return log_openssl_errors(LOG_DEBUG, "Failed to create new EVP_KDF_CTX");

        _cleanup_(OSSL_PARAM_BLD_freep) OSSL_PARAM_BLD *bld = sym_OSSL_PARAM_BLD_new();
        if (!bld)
                return log_openssl_errors(LOG_DEBUG, "Failed to create new OSSL_PARAM_BLD");

        if (!sym_OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_KDF_PARAM_DIGEST, (char*) digest, /* bsize= */ 0))
                return log_openssl_errors(LOG_DEBUG, "Failed to add HKDF OSSL_KDF_PARAM_DIGEST");

        if (!sym_OSSL_PARAM_BLD_push_octet_string(bld, OSSL_KDF_PARAM_KEY, key->iov_base, key->iov_len))
                return log_openssl_errors(LOG_DEBUG, "Failed to add HKDF OSSL_KDF_PARAM_KEY");

        if (iovec_is_set(salt))
                if (!sym_OSSL_PARAM_BLD_push_octet_string(bld, OSSL_KDF_PARAM_SALT, salt->iov_base, salt->iov_len))
                        return log_openssl_errors(LOG_DEBUG, "Failed to add HKDF OSSL_KDF_PARAM_SALT");

        if (iovec_is_set(info))
                if (!sym_OSSL_PARAM_BLD_push_octet_string(bld, OSSL_KDF_PARAM_INFO, info->iov_base, info->iov_len))
                        return log_openssl_errors(LOG_DEBUG, "Failed to add HKDF OSSL_KDF_PARAM_INFO");

        _cleanup_(OSSL_PARAM_freep) OSSL_PARAM *params = sym_OSSL_PARAM_BLD_to_param(bld);
        if (!params)
                return log_openssl_errors(LOG_DEBUG, "Failed to build HKDF OSSL_PARAM");

        _cleanup_(erase_and_freep) void *buf = malloc(derive_size);
        if (!buf)
                return log_oom_debug();

        if (sym_EVP_KDF_derive(ctx, buf, derive_size, params) <= 0)
                return log_openssl_errors(LOG_DEBUG, "OpenSSL HKDF derive failed");

        *ret = IOVEC_MAKE(TAKE_PTR(buf), derive_size);
        return 0;
}

/* Perform HKDF-SHA256 derivation, producing derive_size bytes of output. */
int kdf_hkdf_sha256(
                const struct iovec *key,
                const struct iovec *salt,
                const struct iovec *info,
                size_t derive_size,
                struct iovec *ret) {

        return kdf_hkdf_derive("SHA256", key, salt, info, derive_size, ret);
}

/* Encrypt the key data using RSA-OAEP with the provided label and specified digest algorithm. Returns 0 on
 * success, -EOPNOTSUPP if the digest algorithm is not supported, or < 0 for any other error. */
int rsa_oaep_encrypt_bytes(
                const EVP_PKEY *pkey,
                const char *digest_alg,
                const char *label,
                const void *decrypted_key,
                size_t decrypted_key_size,
                void **ret_encrypt_key,
                size_t *ret_encrypt_key_size) {

        int r;

        assert(pkey);
        assert(digest_alg);
        assert(decrypted_key);
        assert(decrypted_key_size > 0);
        assert(ret_encrypt_key);
        assert(ret_encrypt_key_size);

        r = dlopen_libcrypto(LOG_DEBUG);
        if (r < 0)
                return r;

        _cleanup_(EVP_MD_freep) EVP_MD *md = sym_EVP_MD_fetch(/* ctx= */ NULL, digest_alg, /* properties= */ NULL);
        if (!md)
                return log_debug_errno(SYNTHETIC_ERRNO(EOPNOTSUPP),
                                       "Digest algorithm '%s' not supported.", digest_alg);

        _cleanup_(EVP_PKEY_CTX_freep) EVP_PKEY_CTX *ctx = sym_EVP_PKEY_CTX_new((EVP_PKEY*) pkey, NULL);
        if (!ctx)
                return log_openssl_errors(LOG_DEBUG, "Failed to create new EVP_PKEY_CTX");

        if (sym_EVP_PKEY_encrypt_init(ctx) <= 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to initialize EVP_PKEY_CTX");

        if (sym_EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) <= 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to configure RSA-OAEP padding");

        if (sym_EVP_PKEY_CTX_set_rsa_oaep_md(ctx, md) <= 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to configure RSA-OAEP MD");

        if (label) {
                _cleanup_free_ char *duplabel = strdup(label);
                if (!duplabel)
                        return log_oom_debug();

                if (sym_EVP_PKEY_CTX_set0_rsa_oaep_label(ctx, duplabel, strlen(duplabel) + 1) <= 0)
                        return log_openssl_errors(LOG_DEBUG, "Failed to configure RSA-OAEP label");
                /* ctx owns this now, don't free */
                TAKE_PTR(duplabel);
        }

        size_t size = 0;
        if (sym_EVP_PKEY_encrypt(ctx, /* out= */ NULL, &size, decrypted_key, decrypted_key_size) <= 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to determine RSA-OAEP encrypted key size");

        _cleanup_free_ void *buf = malloc(size);
        if (!buf)
                return log_oom_debug();

        if (sym_EVP_PKEY_encrypt(ctx, buf, &size, decrypted_key, decrypted_key_size) <= 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to RSA-OAEP encrypt");

        *ret_encrypt_key = TAKE_PTR(buf);
        *ret_encrypt_key_size = size;

        return 0;
}

int rsa_pkey_to_suitable_key_size(
                EVP_PKEY *pkey,
                size_t *ret_suitable_key_size) {

        size_t suitable_key_size;
        int bits, r;

        assert(pkey);
        assert(ret_suitable_key_size);

        /* Analyzes the specified public key and that it is RSA. If so, will return a suitable size for a
         * disk encryption key to encrypt with RSA for use in PKCS#11 security token schemes. */

        r = dlopen_libcrypto(LOG_DEBUG);
        if (r < 0)
                return r;

        if (sym_EVP_PKEY_get_base_id(pkey) != EVP_PKEY_RSA)
                return log_debug_errno(SYNTHETIC_ERRNO(EBADMSG), "X.509 certificate does not refer to RSA key.");

        bits = sym_EVP_PKEY_get_bits(pkey);
        log_debug("Bits in RSA key: %i", bits);

        /* We use RSA-OAEP for the cleartext, which has 2*hash_len + 2 bytes of overhead (e.g. 66 bytes
         * for SHA-256, 42 for SHA-1). Leave plenty of headroom by only generating a key half the size of
         * the RSA modulus. */
        suitable_key_size = bits / 8 / 2;

        if (suitable_key_size < 1)
                return log_debug_errno(SYNTHETIC_ERRNO(EIO), "Uh, RSA key size too short?");

        *ret_suitable_key_size = suitable_key_size;
        return 0;
}

/* Generate RSA public key from provided "n" and "e" values. Numbers "n" and "e" must be provided here
 * in big-endian format, e.g. wrap it with htobe32() for uint32_t. */
int rsa_pkey_from_n_e(const void *n, size_t n_size, const void *e, size_t e_size, EVP_PKEY **ret) {
        _cleanup_(EVP_PKEY_freep) EVP_PKEY *pkey = NULL;
        int r;

        assert(n);
        assert(n_size != 0);
        assert(e);
        assert(e_size != 0);
        assert(ret);

        r = dlopen_libcrypto(LOG_DEBUG);
        if (r < 0)
                return r;

        _cleanup_(EVP_PKEY_CTX_freep) EVP_PKEY_CTX *ctx = sym_EVP_PKEY_CTX_new_from_name(/* libctx= */ NULL, "RSA", /* propquery= */ NULL);
        if (!ctx)
                return log_openssl_errors(LOG_DEBUG, "Failed to create new EVP_PKEY_CTX");

        if (sym_EVP_PKEY_fromdata_init(ctx) <= 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to initialize EVP_PKEY_CTX");

        _cleanup_(BN_freep) BIGNUM *bn_n = sym_BN_bin2bn(n, n_size, /* ret= */ NULL);
        if (!bn_n)
                return log_openssl_errors(LOG_DEBUG, "Failed to create BIGNUM n");

        _cleanup_(BN_freep) BIGNUM *bn_e = sym_BN_bin2bn(e, e_size, /* ret= */ NULL);
        if (!bn_e)
                return log_openssl_errors(LOG_DEBUG, "Failed to create BIGNUM e");

        _cleanup_(OSSL_PARAM_BLD_freep) OSSL_PARAM_BLD *bld = sym_OSSL_PARAM_BLD_new();
        if (!bld)
                return log_openssl_errors(LOG_DEBUG, "Failed to create new OSSL_PARAM_BLD");

        if (!sym_OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, bn_n))
                return log_openssl_errors(LOG_DEBUG, "Failed to push n to RSA params");

        if (!sym_OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, bn_e))
                return log_openssl_errors(LOG_DEBUG, "Failed to push e to RSA params");

        _cleanup_(OSSL_PARAM_freep) OSSL_PARAM *params = sym_OSSL_PARAM_BLD_to_param(bld);
        if (!params)
                return log_openssl_errors(LOG_DEBUG, "Failed to build RSA OSSL_PARAM");

        if (sym_EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) <= 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to create RSA EVP_PKEY");

        *ret = TAKE_PTR(pkey);
        return 0;
}

/* Get the "n" and "e" values from the pkey. The values are returned in "bin" format, i.e. BN_bn2bin(). */
int rsa_pkey_to_n_e(
                const EVP_PKEY *pkey,
                void **ret_n,
                size_t *ret_n_size,
                void **ret_e,
                size_t *ret_e_size) {

        int r;

        assert(pkey);
        assert(ret_n);
        assert(ret_n_size);
        assert(ret_e);
        assert(ret_e_size);

        r = dlopen_libcrypto(LOG_DEBUG);
        if (r < 0)
                return r;

        _cleanup_(BN_freep) BIGNUM *bn_n = NULL;
        if (!sym_EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_N, &bn_n))
                return log_openssl_errors(LOG_DEBUG, "Failed to get RSA n");

        _cleanup_(BN_freep) BIGNUM *bn_e = NULL;
        if (!sym_EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_E, &bn_e))
                return log_openssl_errors(LOG_DEBUG, "Failed to get RSA e");

        size_t n_size = sym_BN_num_bytes(bn_n), e_size = sym_BN_num_bytes(bn_e);
        _cleanup_free_ void *n = malloc(n_size), *e = malloc(e_size);
        if (!n || !e)
                return log_oom_debug();

        assert_se(sym_BN_bn2bin(bn_n, n) == (int) n_size);
        assert_se(sym_BN_bn2bin(bn_e, e) == (int) e_size);

        *ret_n = TAKE_PTR(n);
        *ret_n_size = n_size;
        *ret_e = TAKE_PTR(e);
        *ret_e_size = e_size;

        return 0;
}

/* Generate ECC public key from provided curve ID and x/y points. */
int ecc_pkey_from_curve_x_y(
                int curve_id,
                const void *x,
                size_t x_size,
                const void *y,
                size_t y_size,
                EVP_PKEY **ret) {

        int r;

        assert(x);
        assert(y);
        assert(ret);

        r = dlopen_libcrypto(LOG_DEBUG);
        if (r < 0)
                return r;

        _cleanup_(EVP_PKEY_CTX_freep) EVP_PKEY_CTX *ctx = sym_EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
        if (!ctx)
                return log_openssl_errors(LOG_DEBUG, "Failed to create new EVP_PKEY_CTX");

        _cleanup_(BN_freep) BIGNUM *bn_x = sym_BN_bin2bn(x, x_size, /* ret= */ NULL);
        if (!bn_x)
                return log_openssl_errors(LOG_DEBUG, "Failed to create BIGNUM x");

        _cleanup_(BN_freep) BIGNUM *bn_y = sym_BN_bin2bn(y, y_size, /* ret= */ NULL);
        if (!bn_y)
                return log_openssl_errors(LOG_DEBUG, "Failed to create BIGNUM y");

        _cleanup_(EC_GROUP_freep) EC_GROUP *group = sym_EC_GROUP_new_by_curve_name(curve_id);
        if (!group)
                return log_openssl_errors(LOG_DEBUG, "ECC curve id %d not supported", curve_id);

        _cleanup_(EC_POINT_freep) EC_POINT *point = sym_EC_POINT_new(group);
        if (!point)
                return log_openssl_errors(LOG_DEBUG, "Failed to create new EC_POINT");

        if (!sym_EC_POINT_set_affine_coordinates(group, point, bn_x, bn_y, /* ctx= */ NULL))
                return log_openssl_errors(LOG_DEBUG, "Failed to set ECC coordinates");

        if (sym_EVP_PKEY_fromdata_init(ctx) <= 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to initialize EVP_PKEY_CTX");

        _cleanup_(OSSL_PARAM_BLD_freep) OSSL_PARAM_BLD *bld = sym_OSSL_PARAM_BLD_new();
        if (!bld)
                return log_openssl_errors(LOG_DEBUG, "Failed to create new OSSL_PARAM_BLD");

        if (!sym_OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, (char*) sym_OSSL_EC_curve_nid2name(curve_id), /* bsize= */ 0))
                return log_openssl_errors(LOG_DEBUG, "Failed to add ECC OSSL_PKEY_PARAM_GROUP_NAME");

        _cleanup_(OPENSSL_freep) void *pbuf = NULL;
        size_t pbuf_len = 0;
        pbuf_len = sym_EC_POINT_point2buf(group, point, POINT_CONVERSION_UNCOMPRESSED, (unsigned char**) &pbuf, /* ctx= */ NULL);
        if (pbuf_len == 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to convert ECC point to buffer");

        if (!sym_OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, pbuf, pbuf_len))
                return log_openssl_errors(LOG_DEBUG, "Failed to add ECC OSSL_PKEY_PARAM_PUB_KEY");

        _cleanup_(OSSL_PARAM_freep) OSSL_PARAM *params = sym_OSSL_PARAM_BLD_to_param(bld);
        if (!params)
                return log_openssl_errors(LOG_DEBUG, "Failed to build ECC OSSL_PARAM");

        _cleanup_(EVP_PKEY_freep) EVP_PKEY *pkey = NULL;
        if (sym_EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) <= 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to create ECC EVP_PKEY");

        *ret = TAKE_PTR(pkey);
        return 0;
}

int ecc_pkey_to_curve_x_y(
                const EVP_PKEY *pkey,
                int *ret_curve_id,
                void **ret_x,
                size_t *ret_x_size,
                void **ret_y,
                size_t *ret_y_size) {

        _cleanup_(BN_freep) BIGNUM *bn_x = NULL, *bn_y = NULL;
        int curve_id, r;

        assert(pkey);

        r = dlopen_libcrypto(LOG_DEBUG);
        if (r < 0)
                return r;

        size_t name_size;
        if (!sym_EVP_PKEY_get_utf8_string_param(pkey, OSSL_PKEY_PARAM_GROUP_NAME, /* str= */ NULL, /* max_buf_sz= */ 0, &name_size))
                return log_openssl_errors(LOG_DEBUG, "Failed to get ECC group name size");

        _cleanup_free_ char *name = new(char, name_size + 1);
        if (!name)
                return log_oom_debug();

        if (!sym_EVP_PKEY_get_utf8_string_param(pkey, OSSL_PKEY_PARAM_GROUP_NAME, name, name_size + 1, /* out_sz= */ NULL))
                return log_openssl_errors(LOG_DEBUG, "Failed to get ECC group name");

        curve_id = sym_OBJ_sn2nid(name);
        if (curve_id == NID_undef)
                return log_openssl_errors(LOG_DEBUG, "Failed to get ECC curve id");

        if (!sym_EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_EC_PUB_X, &bn_x))
                return log_openssl_errors(LOG_DEBUG, "Failed to get ECC point x");

        if (!sym_EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_EC_PUB_Y, &bn_y))
                return log_openssl_errors(LOG_DEBUG, "Failed to get ECC point y");

        /* The affine coordinates are elements of the curve's underlying field and must be
         * marshalled at the fixed field width. BN_bn2bin() writes the minimal big-endian
         * encoding, dropping any leading zero bytes, so a coordinate whose most significant byte
         * is zero (roughly 1 in 256 keys per coordinate) comes out one or more bytes short. A short
         * coordinate makes callers such as tpm2_tpm2b_public_from_openssl_pkey() build a
         * TPM2B_PUBLIC that TPM2_LoadExternal() rejects with TPM_RC_KEY. The object name hashes
         * the marshalled public area, so the name a TPM derives for the key also stops matching
         * the name systemd computes in software. Size the buffers to the field width and
         * zero-pad. */
        _cleanup_(EC_GROUP_freep) EC_GROUP *group = sym_EC_GROUP_new_by_curve_name(curve_id);
        if (!group)
                return log_openssl_errors(LOG_DEBUG, "ECC curve id %d not supported", curve_id);

        int bits = sym_EC_GROUP_get_degree(group);
        assert(bits > 0);

        size_t size = DIV_ROUND_UP(bits, 8);
        _cleanup_free_ void *x = malloc(size), *y = malloc(size);
        if (!x || !y)
                return log_oom_debug();

        if (sym_BN_bn2binpad(bn_x, x, size) < 0)
                return log_debug_errno(SYNTHETIC_ERRNO(EIO), "Failed to marshal ECC point x to %zu bytes.", size);

        if (sym_BN_bn2binpad(bn_y, y, size) < 0)
                return log_debug_errno(SYNTHETIC_ERRNO(EIO), "Failed to marshal ECC point y to %zu bytes.", size);

        if (ret_curve_id)
                *ret_curve_id = curve_id;
        if (ret_x)
                *ret_x = TAKE_PTR(x);
        if (ret_x_size)
                *ret_x_size = size;
        if (ret_y)
                *ret_y = TAKE_PTR(y);
        if (ret_y_size)
                *ret_y_size = size;

        return 0;
}

/* Generate a new ECC key for the specified ECC curve id. */
int ecc_pkey_new(int curve_id, EVP_PKEY **ret) {
        int r;

        assert(ret);

        r = dlopen_libcrypto(LOG_DEBUG);
        if (r < 0)
                return r;

        _cleanup_(EVP_PKEY_CTX_freep) EVP_PKEY_CTX *ctx = sym_EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
        if (!ctx)
                return log_openssl_errors(LOG_DEBUG, "Failed to create new EVP_PKEY_CTX");

        if (sym_EVP_PKEY_keygen_init(ctx) <= 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to initialize EVP_PKEY_CTX");

        if (sym_EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, curve_id) <= 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to set ECC curve %d", curve_id);

        _cleanup_(EVP_PKEY_freep) EVP_PKEY *pkey = NULL;
        if (sym_EVP_PKEY_keygen(ctx, &pkey) <= 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to generate ECC key");

        *ret = TAKE_PTR(pkey);

        return 0;
}

int rsa_pkey_new(int bits, EVP_PKEY **ret) {
        int r;

        assert(bits > 0);
        assert(ret);

        r = dlopen_libcrypto(LOG_DEBUG);
        if (r < 0)
                return r;

        _cleanup_(EVP_PKEY_CTX_freep) EVP_PKEY_CTX *ctx = sym_EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
        if (!ctx)
                return log_openssl_errors(LOG_DEBUG, "Failed to create new EVP_PKEY_CTX");

        if (sym_EVP_PKEY_keygen_init(ctx) <= 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to initialize EVP_PKEY_CTX");

        if (sym_EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits) <= 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to set RSA key size to %i bits", bits);

        _cleanup_(EVP_PKEY_freep) EVP_PKEY *pkey = NULL;
        if (sym_EVP_PKEY_keygen(ctx, &pkey) <= 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to generate RSA key");

        *ret = TAKE_PTR(pkey);
        return 0;
}

int x509_new_self_signed(EVP_PKEY *pkey, const char *common_name, unsigned validity_days, X509 **ret) {
        int r;

        assert(pkey);
        assert(common_name);
        assert(ret);

        /* X509_time_adj_ex() takes the number of days as an int. */
        if (validity_days > INT_MAX)
                return log_debug_errno(SYNTHETIC_ERRNO(ERANGE), "Certificate validity of %u days is too long.", validity_days);

        r = dlopen_libcrypto(LOG_DEBUG);
        if (r < 0)
                return r;

        _cleanup_(X509_freep) X509 *cert = sym_X509_new();
        if (!cert)
                return log_openssl_errors(LOG_DEBUG, "Failed to allocate X.509 certificate");

        if (sym_X509_set_version(cert, X509_VERSION_3) <= 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to set X.509 certificate version");

        /* RFC 5280 allows serial numbers of up to 20 bytes. Clearing the top bit keeps the number positive. */
        uint8_t serial[20];
        r = crypto_random_bytes(serial, sizeof(serial));
        if (r < 0)
                return log_debug_errno(r, "Failed to generate certificate serial number: %m");
        serial[0] &= 0x7f;

        _cleanup_(BN_freep) BIGNUM *bn = sym_BN_bin2bn(serial, sizeof(serial), /* ret= */ NULL);
        if (!bn)
                return log_openssl_errors(LOG_DEBUG, "Failed to convert certificate serial number to BIGNUM");

        _cleanup_(ASN1_INTEGER_freep) ASN1_INTEGER *serial_number = sym_BN_to_ASN1_INTEGER(bn, /* ai= */ NULL);
        if (!serial_number)
                return log_openssl_errors(LOG_DEBUG, "Failed to convert certificate serial number to ASN1_INTEGER");

        if (sym_X509_set_serialNumber(cert, serial_number) <= 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to set certificate serial number");

        /* systemd doesn't set _TIME_BITS, so time_t has 32 bits on 32-bit architectures such as armhf.
         * Distributions build libcrypto with a 64-bit time_t there. If we pass a pointer to our time_t,
         * libcrypto reads 8 bytes from a 4 byte variable, and X509_time_adj_ex() fails with "error getting
         * time". With NULL, libcrypto uses the current time. */
        if (!sym_X509_time_adj_ex(sym_X509_getm_notBefore(cert), /* offset_day= */ 0, /* offset_sec= */ 0, NULL) ||
            !sym_X509_time_adj_ex(sym_X509_getm_notAfter(cert), validity_days, /* offset_sec= */ 0, NULL))
                return log_openssl_errors(LOG_DEBUG, "Failed to set certificate validity");

        _cleanup_(X509_NAME_freep) X509_NAME *name = sym_X509_NAME_new();
        if (!name)
                return log_openssl_errors(LOG_DEBUG, "Failed to allocate certificate subject name");

        if (sym_X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_UTF8, (const unsigned char*) common_name, /* len= */ -1, /* loc= */ -1, /* set= */ 0) <= 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to set certificate common name");

        if (sym_X509_set_subject_name(cert, name) <= 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to set certificate subject name");

        if (sym_X509_set_issuer_name(cert, name) <= 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to set certificate issuer name");

        if (sym_X509_set_pubkey(cert, pkey) <= 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to set certificate public key");

        _cleanup_(BASIC_CONSTRAINTS_freep) BASIC_CONSTRAINTS *bc = sym_BASIC_CONSTRAINTS_new();
        if (!bc)
                return log_openssl_errors(LOG_DEBUG, "Failed to allocate basic constraints");

        bc->ca = 0;
        if (sym_X509_add1_ext_i2d(cert, NID_basic_constraints, bc, /* crit= */ 1, X509V3_ADD_DEFAULT) <= 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to add basic constraints to certificate");

        /* Ed25519, Ed448, and ML-DSA hash the data themselves. X509_sign() fails with "invalid digest" when
         * it gets a digest together with an Ed25519, Ed448, or ML-DSA key. For a key that must sign without a
         * digest, EVP_PKEY_get_default_digest_name() returns 2 and the name "UNDEF". "openssl req" uses the
         * same check. */
        const EVP_MD *md = sym_EVP_sha256();
        char default_md[80];
        if (sym_EVP_PKEY_get_default_digest_name(pkey, default_md, sizeof(default_md)) == 2 &&
            streq(default_md, "UNDEF"))
                md = NULL;

        if (sym_X509_sign(cert, pkey, md) <= 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to sign certificate");

        *ret = TAKE_PTR(cert);
        return 0;
}

int openssl_private_key_to_pem_traditional(EVP_PKEY *pkey, char **ret) {
        int r;

        assert(pkey);
        assert(ret);

        r = dlopen_libcrypto(LOG_DEBUG);
        if (r < 0)
                return r;

        _cleanup_(BIO_freep) BIO *bio = sym_BIO_new(sym_BIO_s_mem());
        if (!bio)
                return log_openssl_errors(LOG_DEBUG, "Failed to allocate memory BIO");

        if (sym_PEM_write_bio_PrivateKey_traditional(bio, pkey, /* enc= */ NULL, /* kstr= */ NULL, /* klen= */ 0, /* cb= */ NULL, /* u= */ NULL) <= 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to write private key in PEM format");

        char *p = NULL;
        long n = sym_BIO_get_mem_data(bio, &p);
        if (n < 0 || !p)
                return log_openssl_errors(LOG_DEBUG, "Failed to get PEM data");

        /* The BIO data is not NUL-terminated. */
        char *pem = memdup_suffix0(p, n);
        if (!pem)
                return log_oom_debug();

        *ret = pem;
        return 0;
}

/* Perform ECDH to derive an ECC shared secret between the provided private key and public peer key. For two
 * keys, this will result in the same shared secret in either direction; ECDH using Alice's private key and
 * Bob's public (peer) key will result in the same shared secret as ECDH using Bob's private key and Alice's
 * public (peer) key. On success, this returns 0 and provides the shared secret; otherwise this returns an
 * error. */
int ecc_ecdh(const EVP_PKEY *private_pkey,
             const EVP_PKEY *peer_pkey,
             void **ret_shared_secret,
             size_t *ret_shared_secret_size) {

        int r;

        assert(private_pkey);
        assert(peer_pkey);
        assert(ret_shared_secret);
        assert(ret_shared_secret_size);

        r = dlopen_libcrypto(LOG_DEBUG);
        if (r < 0)
                return r;

        _cleanup_(EVP_PKEY_CTX_freep) EVP_PKEY_CTX *ctx = sym_EVP_PKEY_CTX_new((EVP_PKEY*) private_pkey, NULL);
        if (!ctx)
                return log_openssl_errors(LOG_DEBUG, "Failed to create new EVP_PKEY_CTX");

        if (sym_EVP_PKEY_derive_init(ctx) <= 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to initialize EVP_PKEY_CTX");

        if (sym_EVP_PKEY_derive_set_peer(ctx, (EVP_PKEY*) peer_pkey) <= 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to set ECC derive peer");

        size_t shared_secret_size;
        if (sym_EVP_PKEY_derive(ctx, /* key= */ NULL, &shared_secret_size) <= 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to get ECC shared secret size");

        _cleanup_(erase_and_freep) void *shared_secret = malloc(shared_secret_size);
        if (!shared_secret)
                return log_oom_debug();

        if (sym_EVP_PKEY_derive(ctx, (unsigned char*) shared_secret, &shared_secret_size) <= 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to derive ECC shared secret");

        *ret_shared_secret = TAKE_PTR(shared_secret);
        *ret_shared_secret_size = shared_secret_size;

        return 0;
}

int pubkey_fingerprint(EVP_PKEY *pk, const EVP_MD *md, void **ret, size_t *ret_size) {
        _cleanup_(EVP_MD_CTX_freep) EVP_MD_CTX* m = NULL;
        _cleanup_free_ void *h = NULL;
        int lsz, msz;
        unsigned umsz;
        int r;

        /* Calculates a message digest of the DER encoded public key */

        assert(pk);
        assert(md);
        assert(ret);
        assert(ret_size);

        r = dlopen_libcrypto(LOG_DEBUG);
        if (r < 0)
                return r;

        _cleanup_(OPENSSL_freep) void *d = NULL;
        lsz = sym_i2d_PublicKey(pk, (unsigned char**) &d);
        if (lsz < 0)
                return log_openssl_errors(LOG_DEBUG, "Unable to convert public key to DER format");

        m = sym_EVP_MD_CTX_new();
        if (!m)
                return log_openssl_errors(LOG_DEBUG, "Failed to create new EVP_MD_CTX");

        if (sym_EVP_DigestInit_ex(m, md, /* impl= */ NULL) != 1)
                return log_openssl_errors(LOG_DEBUG, "Failed to initialize %s context", sym_EVP_MD_get0_name(md));

        if (sym_EVP_DigestUpdate(m, d, lsz) != 1)
                return log_openssl_errors(LOG_DEBUG, "Failed to run %s context", sym_EVP_MD_get0_name(md));

        msz = sym_EVP_MD_get_size(md);
        assert(msz > 0);

        h = malloc(msz);
        if (!h)
                return log_oom_debug();

        umsz = msz;
        if (sym_EVP_DigestFinal_ex(m, h, &umsz) != 1)
                return log_openssl_errors(LOG_DEBUG, "Failed to finalize hash context");

        assert(umsz == (unsigned) msz);

        *ret = TAKE_PTR(h);
        *ret_size = msz;

        return 0;
}

int digest_and_sign(
                const EVP_MD *md,
                EVP_PKEY *privkey,
                const void *data, size_t size,
                void **ret, size_t *ret_size) {

        int r;

        assert(privkey);
        assert(ret);
        assert(ret_size);

        r = dlopen_libcrypto(LOG_DEBUG);
        if (r < 0)
                return r;

        if (size == 0)
                data = ""; /* make sure to pass a valid pointer to OpenSSL */
        else {
                assert(data);

                if (size == SIZE_MAX) /* If SIZE_MAX input is a string whose size we determine automatically */
                        size = strlen(data);
        }

        _cleanup_(EVP_MD_CTX_freep) EVP_MD_CTX* mdctx = sym_EVP_MD_CTX_new();
        if (!mdctx)
                return log_openssl_errors(LOG_DEBUG, "Failed to create new EVP_MD_CTX");

        /* Will be set by EVP_DigestSignInit(), and freed with mdctx. */
        EVP_PKEY_CTX *pctx = NULL;
        /* Note that a NULL 'md' (message digest algorithm) means to sign the provided data directly, without
         * hashing it first, as long as a suitable signing algorithm is used that supports this, such as
         * Ed25519 (PureEdDSA). For such algorithms callers may pass an already calculated digest as input. */
        if (sym_EVP_DigestSignInit(mdctx, &pctx, md, NULL, privkey) != 1) {
                /* Distro security policies often disable support for SHA-1. Let's return a recognizable
                 * error for that case. */
                bool invalid_digest = ERR_GET_REASON(sym_ERR_peek_last_error()) == EVP_R_INVALID_DIGEST;
                r = log_openssl_errors(LOG_DEBUG, "Failed to initialize signature context");
                return invalid_digest ? -EADDRNOTAVAIL : r;
        }

#ifdef OSSL_SIGNATURE_PARAM_NONCE_TYPE
        /* Enable enable deterministic ECDSA signature, if possible. That depends on the key type (can't work
         * with RSA keys), requires a message digest (required for ECDSA, but may be NULL with other key
         * types), and OpenSSL >= 3.2. */
        const OSSL_PARAM *settable = sym_EVP_PKEY_CTX_settable_params(pctx);
        if (md && settable && sym_OSSL_PARAM_locate_const(settable, OSSL_SIGNATURE_PARAM_NONCE_TYPE)) {
                /* value to be set, 1 means deterministic */
                unsigned nonce_type = 1;
                /* The digest parameter must be set explicitly with nonce-type, see
                 * man:provider-signature(7). Use the selected signature digest. */
                _cleanup_free_ char *digest_name = strdup(sym_EVP_MD_get0_name(md));
                if (!digest_name)
                        return log_oom_debug();
                OSSL_PARAM params[3] = {
                        sym_OSSL_PARAM_construct_uint(OSSL_SIGNATURE_PARAM_NONCE_TYPE, &nonce_type),
                        sym_OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, digest_name, strlen(digest_name)),
                        sym_OSSL_PARAM_construct_end(),
                };
                r = sym_EVP_PKEY_CTX_set_params(pctx, params);
                if (!r)
                        return log_openssl_errors(LOG_DEBUG, "Failed to enable deterministic ECDSA.");
                log_debug("Enabled deterministic ECDSA signature (RFC 6979).");
        }
#endif

        /* Determine signature size */
        size_t ss;
        if (sym_EVP_DigestSign(mdctx, /* sigret= */ NULL, &ss, data, size) != 1)
                return log_openssl_errors(LOG_DEBUG, "Failed to determine size of signature");

        _cleanup_free_ void *sig = malloc(ss);
        if (!sig)
                return log_oom_debug();

        if (sym_EVP_DigestSign(mdctx, sig, &ss, data, size) != 1)
                return log_openssl_errors(LOG_DEBUG, "Failed to sign data");

        *ret = TAKE_PTR(sig);
        *ret_size = ss;
        return 0;
}

static bool pkcs7_key_signs_data(EVP_PKEY *key) {
        assert(key);

        /* Whether the key is of a scheme that signs the data itself rather than a digest of it, whose
         * algorithm identifiers have no parameters (RFC 8419, RFC 9882, RFC 9814) */

        const char *type = sym_EVP_PKEY_get0_type_name(key);
        if (!type)
                return false;

        return STR_IN_SET(type, "ED25519", "ED448") ||
                startswith(type, "ML-DSA-") ||
                startswith(type, "SLH-DSA-");
}

int pkcs7_new(X509 *certificate, EVP_PKEY *private_key, const char *hash_algorithm, PKCS7 **ret_p7, PKCS7_SIGNER_INFO **ret_si) {
        int r;

        assert(certificate);
        assert(ret_p7);

        /* This function sets up a new PKCS7 signing context. If a private key is provided, the context is
         * set up for "in-band" signing with PKCS7_dataFinal(). If a private key is not provided, the context
         * is set up for "out-of-band" signing, meaning the signature has to be provided by the user and
         * copied into the signer info's "enc_digest" field. If the signing hash algorithm is not provided,
         * SHA-256 is used. */

        r = dlopen_libcrypto(LOG_DEBUG);
        if (r < 0)
                return r;

        _cleanup_(PKCS7_freep) PKCS7 *p7 = sym_PKCS7_new();
        if (!p7)
                return log_oom();

        if (sym_PKCS7_set_type(p7, NID_pkcs7_signed) == 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to set PKCS7 type");

        if (sym_PKCS7_content_new(p7, NID_pkcs7_data) == 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to set PKCS7 content");

        if (sym_PKCS7_add_certificate(p7, certificate) == 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to set PKCS7 certificate");

        const EVP_MD *md = sym_EVP_get_digestbyname(hash_algorithm ?: "SHA256");
        if (!md)
                return log_debug_errno(SYNTHETIC_ERRNO(EOPNOTSUPP), "Unsupported digest algorithm '%s'",
                                       hash_algorithm ?: "SHA256");

        _cleanup_(PKCS7_SIGNER_INFO_freep) PKCS7_SIGNER_INFO *si = sym_PKCS7_SIGNER_INFO_new();
        if (!si)
                return log_oom();

        /* For "out-of-band" signing the signature algorithm comes from the public key of the certificate,
         * i.e. the key that makes the signature, and not from the certificate's own signature, which its
         * issuer made. */
        EVP_PKEY *key = private_key ?: sym_X509_get0_pubkey(certificate);
        if (!key)
                return log_openssl_errors(LOG_DEBUG, "Failed to get public key of certificate");

        if (private_key ||
            sym_EVP_PKEY_is_a(key, "RSA") > 0 ||
            sym_EVP_PKEY_is_a(key, "EC") > 0 ||
            sym_EVP_PKEY_is_a(key, "DSA") > 0) {
                if (sym_PKCS7_SIGNER_INFO_set(si, certificate, key, md) <= 0)
                        return log_openssl_errors(LOG_DEBUG, "Failed to configure signer info");

                /* For "out-of-band" signing the key was only needed to pick the algorithms, hence drop it
                 * again so that PKCS7_dataFinal() doesn't try to sign with it. */
                if (!private_key)
                        sym_EVP_PKEY_free(TAKE_PTR(si->pkey));

        } else if (pkcs7_key_signs_data(key)) {
                /* PKCS7_SIGNER_INFO_set() only knows RSA, EC and DSA keys. For the others the signature
                 * algorithm is the key's own, without parameters. */
                if (sym_ASN1_INTEGER_set(si->version, 1) == 0)
                        return log_openssl_errors(LOG_DEBUG, "Failed to set signer info version");

                if (sym_X509_NAME_set(&si->issuer_and_serial->issuer, sym_X509_get_issuer_name(certificate)) == 0)
                        return log_openssl_errors(LOG_DEBUG, "Failed to set signer info issuer");

                sym_ASN1_INTEGER_free(si->issuer_and_serial->serial);
                si->issuer_and_serial->serial = sym_ASN1_INTEGER_dup(sym_X509_get0_serialNumber(certificate));
                if (!si->issuer_and_serial->serial)
                        return log_openssl_errors(LOG_DEBUG, "Failed to set signer info serial");

                if (sym_X509_ALGOR_set0(si->digest_alg, sym_OBJ_nid2obj(sym_EVP_MD_get_type(md)), V_ASN1_NULL, /* pval= */ NULL) == 0)
                        return log_openssl_errors(LOG_DEBUG, "Failed to set signer info digest algorithm");

                ASN1_OBJECT *algorithm = sym_OBJ_txt2obj(sym_EVP_PKEY_get0_type_name(key), /* no_name= */ 0);
                if (!algorithm)
                        return log_openssl_errors(LOG_DEBUG, "Failed to look up the algorithm of the key");

                if (sym_X509_ALGOR_set0(si->digest_enc_alg, algorithm, V_ASN1_UNDEF, /* pval= */ NULL) == 0)
                        return log_openssl_errors(LOG_DEBUG, "Failed to set signer info signing algorithm");
        } else
                return log_debug_errno(SYNTHETIC_ERRNO(EOPNOTSUPP),
                                       "Out-of-band PKCS#7 signatures with keys of type %s are not supported.",
                                       strna(sym_EVP_PKEY_get0_type_name(key)));

        if (sym_PKCS7_add_signer(p7, si) == 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to set PKCS7 signer info");

        *ret_p7 = TAKE_PTR(p7);
        if (ret_si)
                /* We do not pass ownership here, 'si' object remains owned by 'p7' object. */
                *ret_si = si;

        TAKE_PTR(si);

        return 0;
}

int string_hashsum(
                const char *s,
                size_t len,
                const char *md_algorithm,
                char **ret) {

        _cleanup_free_ void *hash = NULL;
        size_t hash_size;
        _cleanup_free_ char *enc = NULL;
        int r;

        assert(s || len == 0);
        assert(md_algorithm);
        assert(ret);

        r = openssl_digest(md_algorithm, s, len, &hash, &hash_size);
        if (r < 0)
                return r;

        enc = hexmem(hash, hash_size);
        if (!enc)
                return -ENOMEM;

        *ret = TAKE_PTR(enc);
        return 0;
}

static int ecc_pkey_generate_volume_keys(
                EVP_PKEY *pkey,
                void **ret_decrypted_key,
                size_t *ret_decrypted_key_size,
                void **ret_saved_key,
                size_t *ret_saved_key_size) {

        assert(ret_decrypted_key);
        assert(ret_decrypted_key_size);
        assert(ret_saved_key);
        assert(ret_saved_key_size);

        _cleanup_(EVP_PKEY_freep) EVP_PKEY *pkey_new = NULL;
        _cleanup_(erase_and_freep) void *decrypted_key = NULL;
        size_t decrypted_key_size, saved_key_size;
        int r;

        _cleanup_free_ char *curve_name = NULL;
        size_t len = 0;

        if (sym_EVP_PKEY_get_group_name(pkey, /* name= */ NULL, /* name_sz= */ 0, &len) != 1 || len == 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to determine PKEY group name length");

        len++;
        curve_name = new(char, len);
        if (!curve_name)
                return log_oom_debug();

        if (sym_EVP_PKEY_get_group_name(pkey, curve_name, len, &len) != 1)
                return log_openssl_errors(LOG_DEBUG, "Failed to get PKEY group name");

        r = ecc_pkey_new(sym_OBJ_sn2nid(curve_name), &pkey_new);
        if (r < 0)
                return log_debug_errno(r, "Failed to generate a new EC keypair: %m");

        r = ecc_ecdh(pkey_new, pkey, &decrypted_key, &decrypted_key_size);
        if (r < 0)
                return log_debug_errno(r, "Failed to derive shared secret: %m");

        /* EVP_PKEY_get1_encoded_public_key() always returns uncompressed format of EC points.
           See https://github.com/openssl/openssl/discussions/22835 */
        _cleanup_(OPENSSL_freep) void *buf = NULL;
        saved_key_size = sym_EVP_PKEY_get1_encoded_public_key(pkey_new, (unsigned char**) &buf);
        if (saved_key_size == 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to convert the generated public key to SEC1 format");

        /* 'buf' is allocated by OpenSSL and must be freed via OPENSSL_free(). We duplicate it here so the
         * caller can safely use standard free(). */
        _cleanup_free_ void *saved_key = memdup(buf, saved_key_size);
        if (!saved_key)
                return log_oom_debug();

        *ret_decrypted_key = TAKE_PTR(decrypted_key);
        *ret_decrypted_key_size = decrypted_key_size;
        *ret_saved_key = TAKE_PTR(saved_key);
        *ret_saved_key_size = saved_key_size;
        return 0;
}

static int rsa_pkey_generate_volume_keys(
                EVP_PKEY *pkey,
                const char *digest_alg,
                void **ret_decrypted_key,
                size_t *ret_decrypted_key_size,
                void **ret_saved_key,
                size_t *ret_saved_key_size) {

        _cleanup_(erase_and_freep) void *decrypted_key = NULL;
        _cleanup_free_ void *saved_key = NULL;
        size_t decrypted_key_size, saved_key_size;
        int r;

        assert(digest_alg);
        assert(ret_decrypted_key);
        assert(ret_decrypted_key_size);
        assert(ret_saved_key);
        assert(ret_saved_key_size);

        r = rsa_pkey_to_suitable_key_size(pkey, &decrypted_key_size);
        if (r < 0)
                return log_debug_errno(r, "Failed to determine RSA public key size.");

        log_debug("Generating %zu bytes random key.", decrypted_key_size);

        decrypted_key = malloc(decrypted_key_size);
        if (!decrypted_key)
                return log_oom_debug();

        r = crypto_random_bytes(decrypted_key, decrypted_key_size);
        if (r < 0)
                return log_debug_errno(r, "Failed to generate random key: %m");

        r = rsa_oaep_encrypt_bytes(
                        pkey,
                        digest_alg,
                        /* label= */ NULL, /* matches PKCS#11 CKZ_DATA_SPECIFIED with empty source */
                        decrypted_key, decrypted_key_size,
                        &saved_key, &saved_key_size);
        if (r < 0)
                return log_debug_errno(r, "Failed to RSA-OAEP encrypt random key: %m");

        *ret_decrypted_key = TAKE_PTR(decrypted_key);
        *ret_decrypted_key_size = decrypted_key_size;
        *ret_saved_key = TAKE_PTR(saved_key);
        *ret_saved_key_size = saved_key_size;
        return 0;
}

int pkey_generate_volume_keys(
                EVP_PKEY *pkey,
                const char *rsa_oaep_digest_alg,
                void **ret_decrypted_key,
                size_t *ret_decrypted_key_size,
                void **ret_saved_key,
                size_t *ret_saved_key_size) {

        int r;

        assert(pkey);
        assert(ret_decrypted_key);
        assert(ret_decrypted_key_size);
        assert(ret_saved_key);
        assert(ret_saved_key_size);

        r = dlopen_libcrypto(LOG_DEBUG);
        if (r < 0)
                return r;

        int type = sym_EVP_PKEY_get_base_id(pkey);
        switch (type) {

        case EVP_PKEY_RSA:
                return rsa_pkey_generate_volume_keys(pkey, rsa_oaep_digest_alg ?: "SHA-1", ret_decrypted_key, ret_decrypted_key_size, ret_saved_key, ret_saved_key_size);

        case EVP_PKEY_EC:
                return ecc_pkey_generate_volume_keys(pkey, ret_decrypted_key, ret_decrypted_key_size, ret_saved_key, ret_saved_key_size);

        case NID_undef:
                return log_debug_errno(SYNTHETIC_ERRNO(EINVAL), "Failed to determine a type of public key.");

        default:
                return log_debug_errno(SYNTHETIC_ERRNO(EOPNOTSUPP), "Unsupported public key type: %s", sym_OBJ_nid2sn(type));
        }
}

static int load_key_from_provider(
                const char *provider,
                const char *private_key_uri,
                UI_METHOD *ui_method, /* can be NULL */
                EVP_PKEY **ret) {

        assert(provider);
        assert(private_key_uri);
        assert(ret);

        /* Load the provider so that this can work without any custom written configuration in /etc/.
         * Also load the 'default' as that seems to be the recommendation. */
        if (!sym_OSSL_PROVIDER_try_load(/* ctx= */ NULL, provider, /* retain_fallbacks= */ true))
                return log_openssl_errors(LOG_DEBUG, "Failed to load OpenSSL provider '%s'", provider);
        if (!sym_OSSL_PROVIDER_try_load(/* ctx= */ NULL, "default", /* retain_fallbacks= */ true))
                return log_openssl_errors(LOG_DEBUG, "Failed to load OpenSSL provider 'default'");

        _cleanup_(OSSL_STORE_closep) OSSL_STORE_CTX *store = sym_OSSL_STORE_open(
                        private_key_uri,
                        ui_method,
                        /* ui_data= */ NULL,
                        /* post_process= */ NULL,
                        /* post_process_data= */ NULL);
        if (!store)
                return log_openssl_errors(LOG_DEBUG, "Failed to open OpenSSL store via '%s'", private_key_uri);

        if (sym_OSSL_STORE_expect(store, OSSL_STORE_INFO_PKEY) == 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to filter store by private keys");

        _cleanup_(OSSL_STORE_INFO_freep) OSSL_STORE_INFO *info = sym_OSSL_STORE_load(store);
        if (!info)
                return log_openssl_errors(LOG_DEBUG, "Failed to load OpenSSL store via '%s'", private_key_uri);

        _cleanup_(EVP_PKEY_freep) EVP_PKEY *private_key = sym_OSSL_STORE_INFO_get1_PKEY(info);
        if (!private_key)
                return log_openssl_errors(LOG_DEBUG, "Failed to load private key via '%s'", private_key_uri);

        *ret = TAKE_PTR(private_key);

        return 0;
}

static int load_key_from_engine(
                const char *engine,
                const char *private_key_uri,
                UI_METHOD *ui_method, /* can be NULL */
                EVP_PKEY **ret) {

#if !defined(OPENSSL_NO_ENGINE) && !defined(OPENSSL_NO_DEPRECATED_3_0)
        assert(engine);
        assert(private_key_uri);
        assert(ret);

        DISABLE_WARNING_DEPRECATED_DECLARATIONS;
        if (!sym_ENGINE_by_id ||
            !sym_ENGINE_free ||
            !sym_ENGINE_init ||
            !sym_ENGINE_load_private_key)
                return log_debug_errno(SYNTHETIC_ERRNO(EOPNOTSUPP),
                                       "ENGINE API is not available in the loaded OpenSSL library.");

        _cleanup_(ENGINE_freep) ENGINE *e = sym_ENGINE_by_id(engine);
        if (!e)
                return log_openssl_errors(LOG_DEBUG, "Failed to load signing engine '%s'", engine);

        if (sym_ENGINE_init(e) == 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to initialize signing engine '%s'", engine);

        _cleanup_(EVP_PKEY_freep) EVP_PKEY *private_key = sym_ENGINE_load_private_key(e, private_key_uri, ui_method, /* callback_data= */ NULL);
        if (!private_key)
                return log_openssl_errors(LOG_DEBUG, "Failed to load private key from '%s'", private_key_uri);
        REENABLE_WARNING;

        *ret = TAKE_PTR(private_key);

        return 0;
#else
        return -EOPNOTSUPP;
#endif
}

int openssl_load_private_key_from_file(const char *path, EVP_PKEY **ret) {
        _cleanup_(erase_and_freep) char *rawkey = NULL;
        _cleanup_(BIO_freep) BIO *kb = NULL;
        _cleanup_(EVP_PKEY_freep) EVP_PKEY *pk = NULL;
        size_t rawkeysz;
        int r;

        assert(path);
        assert(ret);

        r = dlopen_libcrypto(LOG_DEBUG);
        if (r < 0)
                return r;

        r = read_full_file_full(
                        AT_FDCWD, path, UINT64_MAX, SIZE_MAX,
                        READ_FULL_FILE_SECURE|READ_FULL_FILE_WARN_WORLD_READABLE|READ_FULL_FILE_CONNECT_SOCKET,
                        /* bind_name= */ NULL,
                        &rawkey, &rawkeysz);
        if (r < 0)
                return log_debug_errno(r, "Failed to read key file '%s': %m", path);

        kb = sym_BIO_new_mem_buf(rawkey, rawkeysz);
        if (!kb)
                return log_oom_debug();

        pk = sym_PEM_read_bio_PrivateKey(kb, NULL, /* cb= */ NULL, NULL);
        if (!pk)
                return log_openssl_errors(LOG_DEBUG, "Failed to parse PEM private key");

        *ret = TAKE_PTR(pk);

        return 0;
}

static bool openssl_ui_supported(void) {
#ifndef OPENSSL_NO_UI_CONSOLE
        return
                sym_UI_OpenSSL &&
                sym_UI_create_method &&
                sym_UI_destroy_method &&
                sym_UI_get0_output_string &&
                sym_UI_get_default_method &&
                sym_UI_get_method &&
                sym_UI_get_string_type &&
                sym_UI_method_get_ex_data &&
                sym_UI_method_get_reader &&
                sym_UI_method_set_ex_data &&
                sym_UI_method_set_reader &&
                sym_UI_set_default_method &&
                sym_UI_set_result;
#else
        return false;
#endif
}

OpenSSLAskPasswordUI* openssl_ask_password_ui_free(OpenSSLAskPasswordUI *ui) {
        if (!ui)
                return NULL;

        assert(openssl_ui_supported());

#ifndef OPENSSL_NO_UI_CONSOLE
        /* Each OpenSSLAskPasswordUI object installs itself as default UI method, and restores the previous
         * one when freed. Hence, if multiple objects are allocated at the same time they must be freed in
         * the reverse order of allocation. */
        assert(sym_UI_get_default_method() == ui->method);
        sym_UI_set_default_method(ui->previous_method ?: sym_UI_OpenSSL());
        sym_UI_destroy_method(ui->method);
#endif
        return mfree(ui);
}

#ifndef OPENSSL_NO_UI_CONSOLE
static int openssl_ask_password_ui_read(UI *ui, UI_STRING *uis) {
        int r;

        assert(openssl_ui_supported());

        switch (sym_UI_get_string_type(uis)) {
        case UIT_PROMPT: {
                /* If no ask password request was configured use the default openssl UI. */
                AskPasswordRequest *req = (AskPasswordRequest*) sym_UI_method_get_ex_data(sym_UI_get_method(ui), /* idx= */ 0);
                if (!req)
                        return (sym_UI_method_get_reader(sym_UI_OpenSSL()))(ui, uis);

                req->message = sym_UI_get0_output_string(uis);

                _cleanup_strv_free_ char **l = NULL;
                r = ask_password_auto(req, ASK_PASSWORD_ACCEPT_CACHED|ASK_PASSWORD_PUSH_CACHE, &l);
                if (r < 0) {
                        log_error_errno(r, "Failed to query for PIN: %m");
                        return 0;
                }

                if (strv_length(l) != 1) {
                        log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Expected only a single password/pin.");
                        return 0;
                }

                if (sym_UI_set_result(ui, uis, *l) != 0) {
                        log_openssl_errors(LOG_DEBUG, "Failed to set user interface result");
                        return 0;
                }

                return 1;
        }
        default:
                return (sym_UI_method_get_reader(sym_UI_OpenSSL()))(ui, uis);
        }
}
#endif

int openssl_ask_password_ui_new(const AskPasswordRequest *request, OpenSSLAskPasswordUI **ret) {
        assert(request);
        assert(ret);

        if (!openssl_ui_supported()) {
                log_debug("OpenSSL UI API is not supported.");
                *ret = NULL;
                return 0;
        }

#ifndef OPENSSL_NO_UI_CONSOLE
        _cleanup_(UI_destroy_methodp) UI_METHOD *method = sym_UI_create_method("systemd-ask-password");
        if (!method)
                return log_openssl_errors(LOG_DEBUG, "Failed to initialize openssl user interface");

        if (sym_UI_method_set_reader(method, openssl_ask_password_ui_read) != 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to set openssl user interface reader");

        OpenSSLAskPasswordUI *ui = new(OpenSSLAskPasswordUI, 1);
        if (!ui)
                return log_oom_debug();

        *ui = (OpenSSLAskPasswordUI) {
                .method = TAKE_PTR(method),
                .request = *request,
                .previous_method = sym_UI_get_default_method(),
        };

        sym_UI_set_default_method(ui->method);

        if (sym_UI_method_set_ex_data(ui->method, /* idx= */ 0, &ui->request) == 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to set extra data for UI method");

        *ret = TAKE_PTR(ui);
        return 0;
#else
        assert_not_reached();
#endif
}

int openssl_load_private_key(
                KeySourceType private_key_source_type,
                const char *private_key_source,
                const char *private_key,
                const AskPasswordRequest *request,
                EVP_PKEY **ret_private_key,
                OpenSSLAskPasswordUI **ret_user_interface) {

        int r;

        /* The caller must keep the OpenSSLAskPasswordUI object alive as long as the EVP_PKEY object so that
         * the user can enter any needed hardware token pin to unlock the private key when needed. */

        assert(private_key);
        assert(request);
        assert(ret_private_key);
        assert(ret_user_interface);

        r = dlopen_libcrypto(LOG_DEBUG);
        if (r < 0)
                return r;

        _cleanup_(openssl_ask_password_ui_freep) OpenSSLAskPasswordUI *ui = NULL;

        switch (private_key_source_type) {
        case OPENSSL_KEY_SOURCE_FILE:
                r = openssl_load_private_key_from_file(private_key, ret_private_key);
                break;
        case OPENSSL_KEY_SOURCE_ENGINE:
                r = openssl_ask_password_ui_new(request, &ui);
                if (r < 0)
                        return r;

                r = load_key_from_engine(private_key_source, private_key, ui ? ui->method : NULL, ret_private_key);
                break;
        case OPENSSL_KEY_SOURCE_PROVIDER:
                r = openssl_ask_password_ui_new(request, &ui);
                if (r < 0)
                        return r;

                r = load_key_from_provider(private_key_source, private_key, ui ? ui->method : NULL, ret_private_key);
                break;
        default:
                assert_not_reached();
        }
        if (r < 0)
                return r;

        *ret_user_interface = TAKE_PTR(ui);
        return 0;
}

int openssl_extract_public_key(EVP_PKEY *private_key, EVP_PKEY **ret) {
        int r;

        assert(private_key);
        assert(ret);

        r = dlopen_libcrypto(LOG_DEBUG);
        if (r < 0)
                return r;

        _cleanup_(OPENSSL_freep) void *buf = NULL;
        int len = sym_i2d_PUBKEY(private_key, (unsigned char**) &buf);
        if (len < 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to extract public key in DER format");

        const unsigned char *t = buf;
        if (!sym_d2i_PUBKEY(ret, &t, len))
                return log_openssl_errors(LOG_DEBUG, "Failed to parse public key in DER format");

        return 0;
}

static int load_x509_certificate_from_file(const char *path, X509 **ret) {
        _cleanup_free_ char *rawcert = NULL;
        _cleanup_(X509_freep) X509 *cert = NULL;
        _cleanup_(BIO_freep) BIO *cb = NULL;
        size_t rawcertsz;
        int r;

        assert(path);
        assert(ret);

        r = read_full_file_full(
                        AT_FDCWD, path, UINT64_MAX, SIZE_MAX,
                        READ_FULL_FILE_CONNECT_SOCKET,
                        /* bind_name= */ NULL,
                        &rawcert, &rawcertsz);
        if (r < 0)
                return log_debug_errno(r, "Failed to read certificate file '%s': %m", path);

        cb = sym_BIO_new_mem_buf(rawcert, rawcertsz);
        if (!cb)
                return log_oom_debug();

        cert = sym_PEM_read_bio_X509(cb, NULL, /* cb= */ NULL, NULL);
        if (!cert)
                return log_debug_errno(SYNTHETIC_ERRNO(EBADMSG), "Failed to parse X.509 certificate: %s",
                                       sym_ERR_error_string(sym_ERR_get_error(), /* buf= */ NULL));

        *ret = TAKE_PTR(cert);

        return 0;
}

static int load_x509_certificate_from_provider(const char *provider, const char *certificate_uri, X509 **ret) {
        assert(provider);
        assert(certificate_uri);
        assert(ret);

        /* Load the provider so that this can work without any custom written configuration in /etc/.
         * Also load the 'default' as that seems to be the recommendation. */
        if (!sym_OSSL_PROVIDER_try_load(/* ctx= */ NULL, provider, /* retain_fallbacks= */ true))
                return log_openssl_errors(LOG_DEBUG, "Failed to load OpenSSL provider '%s'", provider);
        if (!sym_OSSL_PROVIDER_try_load(/* ctx= */ NULL, "default", /* retain_fallbacks= */ true))
                return log_openssl_errors(LOG_DEBUG, "Failed to load OpenSSL provider 'default'");

        _cleanup_(OSSL_STORE_closep) OSSL_STORE_CTX *store = sym_OSSL_STORE_open(
                        certificate_uri,
                        /* ui_method= */ NULL,
                        /* ui_data= */ NULL,
                        /* post_process= */ NULL,
                        /* post_process_data= */ NULL);
        if (!store)
                return log_openssl_errors(LOG_DEBUG, "Failed to open OpenSSL store via '%s'", certificate_uri);

        if (sym_OSSL_STORE_expect(store, OSSL_STORE_INFO_CERT) == 0)
                return log_openssl_errors(LOG_DEBUG, "Failed to filter store by X.509 certificates");

        _cleanup_(OSSL_STORE_INFO_freep) OSSL_STORE_INFO *info = sym_OSSL_STORE_load(store);
        if (!info)
                return log_openssl_errors(LOG_DEBUG, "Failed to load OpenSSL store via '%s'", certificate_uri);

        _cleanup_(X509_freep) X509 *cert = sym_OSSL_STORE_INFO_get1_CERT(info);
        if (!cert)
                return log_openssl_errors(LOG_DEBUG, "Failed to load certificate via '%s'", certificate_uri);

        *ret = TAKE_PTR(cert);

        return 0;
}

int x509_fingerprint(X509 *cert, uint8_t buffer[static SHA256_DIGEST_SIZE]) {
        _cleanup_(OPENSSL_freep) void *der = NULL;
        int dersz, r;

        assert(cert);

        r = dlopen_libcrypto(LOG_DEBUG);
        if (r < 0)
                return r;

        dersz = sym_i2d_X509(cert, (unsigned char**) &der);
        if (dersz < 0)
                return log_openssl_errors(LOG_DEBUG, "Unable to convert PEM certificate to DER format");

        sha256_direct(der, dersz, buffer);
        return 0;
}

/* Parses the first CERTIFICATE block of a PEM blob, skipping anything before it, e.g. OpenSSL's "Bag
 * Attributes". Tells via ret_more whether further certificates follow. */
int openssl_load_x509_certificate_from_pem(const struct iovec *pem, X509 **ret, bool *ret_more) {
        int r;

        assert(pem);
        assert(ret);

        if (pem->iov_len == 0)
                return -EBADMSG;
        if (pem->iov_len > INT_MAX) /* BIO_new_mem_buf() takes an int */
                return -E2BIG;

        r = dlopen_libcrypto(LOG_DEBUG);
        if (r < 0)
                return r;

        _cleanup_(BIO_freep) BIO *bio = sym_BIO_new_mem_buf(pem->iov_base, pem->iov_len);
        if (!bio)
                return -ENOMEM;

        _cleanup_(X509_freep) X509 *x = sym_PEM_read_bio_X509(bio, /* x= */ NULL, /* cb= */ NULL,
                                                              /* u= */ NULL);
        if (!x)
                return log_openssl_errors(LOG_DEBUG, "Failed to parse PEM certificate");

        if (ret_more) {
                _cleanup_(X509_freep) X509 *more = sym_PEM_read_bio_X509(bio, /* x= */ NULL, /* cb= */ NULL,
                                                                         /* u= */ NULL);
                *ret_more = !!more;
                sym_ERR_clear_error();
        }

        *ret = TAKE_PTR(x);
        return 0;
}

int openssl_load_x509_certificate(
                CertificateSourceType certificate_source_type,
                const char *certificate_source,
                const char *certificate,
                X509 **ret) {

        int r;

        assert(certificate);

        r = dlopen_libcrypto(LOG_DEBUG);
        if (r < 0)
                return r;

        switch (certificate_source_type) {

        case OPENSSL_CERTIFICATE_SOURCE_FILE:
                r = load_x509_certificate_from_file(certificate, ret);
                break;
        case OPENSSL_CERTIFICATE_SOURCE_PROVIDER:
                r = load_x509_certificate_from_provider(certificate_source, certificate, ret);
                break;
        default:
                assert_not_reached();
        }
        if (r < 0)
                return log_debug_errno(
                                r,
                                "Failed to load certificate '%s' from OpenSSL certificate source %s: %m",
                                certificate,
                                certificate_source);

        return 0;
}

int openssl_load_key_pair(
                KeySourceType private_key_source_type,
                const char *private_key_source,
                const char *private_key,
                CertificateSourceType certificate_source_type,
                const char *certificate_source,
                const char *certificate,
                const char *public_key,
                const AskPasswordRequest *request,
                EVP_PKEY **ret_private_key,
                X509 **ret_certificate,
                EVP_PKEY **ret_public_key,
                OpenSSLAskPasswordUI **ret_user_interface) {

        _cleanup_(openssl_ask_password_ui_freep) OpenSSLAskPasswordUI *ui = NULL;
        _cleanup_(EVP_PKEY_freep) EVP_PKEY *privkey = NULL, *pubkey = NULL;
        _cleanup_(X509_freep) X509 *cert = NULL;
        int r;

        assert(!private_key || (request && ret_private_key && ret_user_interface));

        /* Tools call this with the keys from their command line, which may all be unset. Some of them, like
         * systemd-repart, run without libcrypto, so we only load it when there is a key to load. */
        if (private_key || certificate || public_key) {
                r = dlopen_libcrypto(LOG_ERR);
                if (r < 0)
                        return r;
        }

        /* With a PKCS#11 token behind an engine or provider, the private key only works with the
         * certificate if the certificate was loaded first. Otherwise signing with the key hangs later. */
        if (certificate) {
                r = openssl_load_x509_certificate(certificate_source_type, certificate_source, certificate, &cert);
                if (r < 0)
                        return log_error_errno(r, "Failed to load X.509 certificate from %s: %m", certificate);
        }

        if (private_key) {
                r = openssl_load_private_key(
                                private_key_source_type,
                                private_key_source,
                                private_key,
                                request,
                                &privkey,
                                &ui);
                if (r < 0)
                        return log_error_errno(r, "Failed to load private key from %s: %m", private_key);
        }

        if (ret_public_key && public_key) {
                _cleanup_free_ char *pem = NULL;
                size_t pem_size;

                r = read_full_file(public_key, &pem, &pem_size);
                if (r < 0)
                        return log_error_errno(r, "Failed to read public key %s: %m", public_key);

                r = openssl_pubkey_from_pem(pem, pem_size, &pubkey);
                if (r < 0)
                        return log_error_errno(r, "Failed to parse public key %s: %m", public_key);
        } else if (ret_public_key && cert) {
                pubkey = sym_X509_get_pubkey(cert);
                if (!pubkey)
                        return log_openssl_errors(LOG_ERR, "Failed to extract public key from certificate %s", certificate);
        } else if (ret_public_key && privkey) {
                r = openssl_extract_public_key(privkey, &pubkey);
                if (r < 0)
                        return log_error_errno(r, "Failed to extract public key from private key %s: %m", private_key);
        }

        if (ret_private_key)
                *ret_private_key = TAKE_PTR(privkey);
        if (ret_certificate)
                *ret_certificate = TAKE_PTR(cert);
        if (ret_public_key)
                *ret_public_key = TAKE_PTR(pubkey);
        if (ret_user_interface)
                *ret_user_interface = TAKE_PTR(ui);
        return 0;
}
#endif

#if !HAVE_OPENSSL
int kdf_argon2id_derive(
                const struct iovec *password,
                const struct iovec *salt,
                const Argon2IdParameters *params,
                size_t derive_size,
                struct iovec *ret) {

        return -EOPNOTSUPP;
}

int kdf_hkdf_sha256(
                const struct iovec *key,
                const struct iovec *salt,
                const struct iovec *info,
                size_t derive_size,
                struct iovec *ret) {

        return -EOPNOTSUPP;
}
#endif

int parse_openssl_certificate_source_argument(
                const char *argument,
                char **certificate_source,
                CertificateSourceType *certificate_source_type) {

        CertificateSourceType type;
        const char *e = NULL;
        int r;

        assert(argument);
        assert(certificate_source);
        assert(certificate_source_type);

        if (streq(argument, "file"))
                type = OPENSSL_CERTIFICATE_SOURCE_FILE;
        else if ((e = startswith(argument, "provider:")))
                type = OPENSSL_CERTIFICATE_SOURCE_PROVIDER;
        else
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Invalid certificate source '%s'", argument);

        r = free_and_strdup_warn(certificate_source, e);
        if (r < 0)
                return r;

        *certificate_source_type = type;

        return 0;
}

int parse_openssl_key_source_argument(
                const char *argument,
                char **private_key_source,
                KeySourceType *private_key_source_type) {

        KeySourceType type;
        const char *e = NULL;
        int r;

        assert(argument);
        assert(private_key_source);
        assert(private_key_source_type);

        if (streq(argument, "file"))
                type = OPENSSL_KEY_SOURCE_FILE;
        else if ((e = startswith(argument, "engine:")))
                type = OPENSSL_KEY_SOURCE_ENGINE;
        else if ((e = startswith(argument, "provider:")))
                type = OPENSSL_KEY_SOURCE_PROVIDER;
        else
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Invalid private key source '%s'", argument);

        r = free_and_strdup_warn(private_key_source, e);
        if (r < 0)
                return r;

        *private_key_source_type = type;

        return 0;
}

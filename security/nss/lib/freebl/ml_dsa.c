/*
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifdef FREEBL_NO_DEPEND
#include "stubs.h"
#endif

#include "prerror.h"
#include "secerr.h"

#include "prtypes.h"
#include "prinit.h"
#include "blapi.h"
#include "secitem.h"
#include "blapit.h"
#include "secport.h"
#include "secrng.h"
#include "ml_dsat.h"

#include <dlfcn.h>
#include <string.h>

/* OpenSSL 3.5 opaque types accessed via dlopen */
typedef void OSSL_LIB_CTX;
typedef void EVP_PKEY;
typedef void EVP_MD_CTX;
typedef void EVP_PKEY_CTX;
typedef void OSSL_PARAM;

typedef EVP_PKEY *(*p_EVP_PKEY_new_raw_public_key_ex_t)(OSSL_LIB_CTX *, const char *, const char *, const unsigned char *, size_t);
typedef void      (*p_EVP_PKEY_free_t)(EVP_PKEY *);
typedef EVP_MD_CTX *(*p_EVP_MD_CTX_new_t)(void);
typedef void        (*p_EVP_MD_CTX_free_t)(EVP_MD_CTX *);
typedef int (*p_EVP_DigestVerifyInit_ex_t)(EVP_MD_CTX *, EVP_PKEY_CTX **, const char *, OSSL_LIB_CTX *, const char *, EVP_PKEY *, const OSSL_PARAM *);
/* OpenSSL 3.5 ML-DSA only supports the one-shot EVP_DigestVerify; the streaming
 * EVP_DigestVerifyUpdate/Final calls fail, so we don't bind them. */
typedef int (*p_EVP_DigestVerify_t)(EVP_MD_CTX *, const unsigned char *, size_t, const unsigned char *, size_t);

static void *s_libcrypto = NULL;
static p_EVP_PKEY_new_raw_public_key_ex_t fn_new_raw_pubkey = NULL;
static p_EVP_PKEY_free_t                  fn_pkey_free      = NULL;
static p_EVP_MD_CTX_new_t                 fn_mdctx_new      = NULL;
static p_EVP_MD_CTX_free_t                fn_mdctx_free     = NULL;
static p_EVP_DigestVerifyInit_ex_t        fn_vfy_init       = NULL;
static p_EVP_DigestVerify_t               fn_vfy_oneshot    = NULL;

static PRBool s_loaded = PR_FALSE;
static PRBool s_load_failed = PR_FALSE;

static PRCallOnceType s_load_once;

static PRStatus
mldsa_load_openssl_once(void)
{
    s_libcrypto = dlopen("libcrypto.so.3", RTLD_LAZY | RTLD_LOCAL);
    if (!s_libcrypto) {
        s_load_failed = PR_TRUE;
        return PR_FAILURE;
    }
    fn_new_raw_pubkey = (p_EVP_PKEY_new_raw_public_key_ex_t)dlsym(s_libcrypto, "EVP_PKEY_new_raw_public_key_ex");
    fn_pkey_free      = (p_EVP_PKEY_free_t)dlsym(s_libcrypto, "EVP_PKEY_free");
    fn_mdctx_new      = (p_EVP_MD_CTX_new_t)dlsym(s_libcrypto, "EVP_MD_CTX_new");
    fn_mdctx_free     = (p_EVP_MD_CTX_free_t)dlsym(s_libcrypto, "EVP_MD_CTX_free");
    fn_vfy_init       = (p_EVP_DigestVerifyInit_ex_t)dlsym(s_libcrypto, "EVP_DigestVerifyInit_ex");
    fn_vfy_oneshot    = (p_EVP_DigestVerify_t)dlsym(s_libcrypto, "EVP_DigestVerify");

    if (!fn_new_raw_pubkey || !fn_pkey_free || !fn_mdctx_new || !fn_mdctx_free ||
        !fn_vfy_init || !fn_vfy_oneshot) {
        s_load_failed = PR_TRUE;
        return PR_FAILURE;
    }
    s_loaded = PR_TRUE;
    return PR_SUCCESS;
}

static SECStatus
mldsa_ensure_openssl(void)
{
    PR_CallOnce(&s_load_once, mldsa_load_openssl_once);
    if (!s_loaded) {
        PORT_SetError(SEC_ERROR_LIBRARY_FAILURE);
        return SECFailure;
    }
    return SECSuccess;
}

/* MLDSAContext is opaque outside freebl. OpenSSL 3.5 ML-DSA only supports
 * one-shot verification, but NSS drives this through a streaming
 * Init/Update/Final interface, so we accumulate the message here and verify it
 * in a single EVP_DigestVerify call at Final. */
struct MLDSAContextStr {
    CK_ML_DSA_PARAMETER_SET_TYPE paramSet;
    void *evp_pkey;     /* EVP_PKEY* — public key */
    void *evp_mdctx;    /* EVP_MD_CTX* — verify context, finalized one-shot */
    unsigned char *msg; /* buffered message to verify */
    unsigned int msgLen;
    unsigned int msgCap;
};

static const char *
mldsa_keytype(CK_ML_DSA_PARAMETER_SET_TYPE paramSet)
{
    switch (paramSet) {
        case CKP_ML_DSA_44: return "ML-DSA-44";
        case CKP_ML_DSA_65: return "ML-DSA-65";
        case CKP_ML_DSA_87: return "ML-DSA-87";
        default: return NULL;
    }
}

SECStatus
MLDSA_NewKey(CK_ML_DSA_PARAMETER_SET_TYPE paramSet, SECItem *seed,
             MLDSAPrivateKey *privKey, MLDSAPublicKey *pubKey)
{
    PORT_SetError(SEC_ERROR_INVALID_ARGS);
    return SECFailure;
}

SECStatus
MLDSA_SignInit(MLDSAPrivateKey *key, CK_HEDGE_TYPE hedgeType,
               const SECItem *sgnCtx, MLDSAContext **ctx)
{
    PORT_SetError(SEC_ERROR_INVALID_ARGS);
    return SECFailure;
}

SECStatus
MLDSA_SignUpdate(MLDSAContext *ctx, const SECItem *data)
{
    PORT_SetError(SEC_ERROR_INVALID_ARGS);
    return SECFailure;
}

SECStatus
MLDSA_SignFinal(MLDSAContext *ctx, SECItem *signature)
{
    PORT_SetError(SEC_ERROR_INVALID_ARGS);
    return SECFailure;
}

SECStatus
MLDSA_VerifyInit(MLDSAPublicKey *key, const SECItem *sgnCtx, MLDSAContext **ctx)
{
    const char *keytype;
    MLDSAContext *c;
    void *pkey = NULL;
    void *mdctx = NULL;

    if (!key || !ctx) {
        PORT_SetError(SEC_ERROR_INVALID_ARGS);
        return SECFailure;
    }
    if (mldsa_ensure_openssl() != SECSuccess) return SECFailure;

    keytype = mldsa_keytype(key->paramSet);
    if (!keytype) {
        PORT_SetError(SEC_ERROR_INVALID_ARGS);
        return SECFailure;
    }

    pkey = fn_new_raw_pubkey(NULL, keytype, NULL, key->keyVal, key->keyValLen);
    if (!pkey) {
        PORT_SetError(SEC_ERROR_BAD_KEY);
        return SECFailure;
    }

    mdctx = fn_mdctx_new();
    if (!mdctx) {
        fn_pkey_free(pkey);
        PORT_SetError(SEC_ERROR_NO_MEMORY);
        return SECFailure;
    }

    /* NULL mdname = pure signature (no pre-hash), as required by ML-DSA */
    if (fn_vfy_init(mdctx, NULL, NULL, NULL, NULL, pkey, NULL) <= 0) {
        fn_mdctx_free(mdctx);
        fn_pkey_free(pkey);
        PORT_SetError(SEC_ERROR_LIBRARY_FAILURE);
        return SECFailure;
    }

    c = PORT_ZNew(MLDSAContext);
    if (!c) {
        fn_mdctx_free(mdctx);
        fn_pkey_free(pkey);
        PORT_SetError(SEC_ERROR_NO_MEMORY);
        return SECFailure;
    }
    c->paramSet  = key->paramSet;
    c->evp_pkey  = pkey;
    c->evp_mdctx = mdctx;
    *ctx = c;
    return SECSuccess;
}

SECStatus
MLDSA_VerifyUpdate(MLDSAContext *ctx, const SECItem *data)
{
    if (!ctx || !ctx->evp_mdctx || !data) {
        PORT_SetError(SEC_ERROR_INVALID_ARGS);
        return SECFailure;
    }
    if (data->len == 0) {
        return SECSuccess;
    }
    /* Guard against unsigned overflow of the running length. */
    if (ctx->msgLen + data->len < ctx->msgLen) {
        PORT_SetError(SEC_ERROR_INVALID_ARGS);
        return SECFailure;
    }
    if (ctx->msgLen + data->len > ctx->msgCap) {
        unsigned int newCap = ctx->msgCap ? ctx->msgCap : 1024;
        unsigned char *newMsg;
        while (newCap < ctx->msgLen + data->len) {
            newCap *= 2;
        }
        /* freebl does not export PORT_Realloc; grow by hand. */
        newMsg = (unsigned char *)PORT_Alloc(newCap);
        if (!newMsg) {
            PORT_SetError(SEC_ERROR_NO_MEMORY);
            return SECFailure;
        }
        if (ctx->msgLen) {
            memcpy(newMsg, ctx->msg, ctx->msgLen);
        }
        if (ctx->msg) {
            PORT_ZFree(ctx->msg, ctx->msgCap);
        }
        ctx->msg = newMsg;
        ctx->msgCap = newCap;
    }
    memcpy(ctx->msg + ctx->msgLen, data->data, data->len);
    ctx->msgLen += data->len;
    return SECSuccess;
}

SECStatus
MLDSA_VerifyFinal(MLDSAContext *ctx, const SECItem *signature)
{
    int rv;
    if (!ctx || !ctx->evp_mdctx || !signature) {
        PORT_SetError(SEC_ERROR_INVALID_ARGS);
        return SECFailure;
    }
    /* OpenSSL ML-DSA requires the whole message in one EVP_DigestVerify call. */
    rv = fn_vfy_oneshot(ctx->evp_mdctx, signature->data, signature->len,
                        ctx->msg, ctx->msgLen);
    fn_mdctx_free(ctx->evp_mdctx);
    fn_pkey_free(ctx->evp_pkey);
    ctx->evp_mdctx = NULL;
    ctx->evp_pkey = NULL;
    if (ctx->msg) {
        PORT_ZFree(ctx->msg, ctx->msgCap);
        ctx->msg = NULL;
    }
    PORT_ZFree(ctx, sizeof(*ctx));
    if (rv <= 0) {
        PORT_SetError(SEC_ERROR_BAD_SIGNATURE);
        return SECFailure;
    }
    return SECSuccess;
}

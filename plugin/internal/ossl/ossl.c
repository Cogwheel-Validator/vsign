#include "ossl.h"

#include <stdlib.h>
#include <string.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#define SEED_LEN 32

/* The smallest block of the secure heap */
#define HEAP_MIN_BLOCK 32

/* While this is set, everything OpenSSL allocates on this thread comes from the
 * secure heap. By itself OpenSSL puts only parts of a key there: the K of an
 * ML-DSA key, which is enough to recover the whole key from one signature,
 * stays in ordinary memory. */
static _Thread_local int use_secure_heap;

static void *hook_malloc(size_t size, const char *file, int line)
{
    void *p;

    if (!use_secure_heap)
        return malloc(size);
    /* If it fails, reporting the error allocates too */
    use_secure_heap = 0;
    p = CRYPTO_secure_malloc(size, file, line);
    use_secure_heap = 1;
    return p;
}

static void hook_free(void *p, const char *file, int line)
{
    if (CRYPTO_secure_allocated(p))
        CRYPTO_secure_clear_free(p, CRYPTO_secure_actual_size(p), file, line);
    else
        free(p);
}

static void *hook_realloc(void *p, size_t size, const char *file, int line)
{
    size_t old_size;
    void *bigger;

    if (p == NULL)
        return hook_malloc(size, file, line);
    if (!CRYPTO_secure_allocated(p))
        return realloc(p, size);
    old_size = CRYPTO_secure_actual_size(p);
    if (size <= old_size)
        return p;
    bigger = CRYPTO_secure_malloc(size, file, line);
    if (bigger != NULL) {
        memcpy(bigger, p, old_size);
        hook_free(p, file, line);
    }
    return bigger;
}

/* The error of the call that just failed; never 0. Also empties the queue. */
static unsigned long failure(void)
{
    unsigned long code = ERR_peek_last_error();

    ERR_clear_error();
    return code != 0 ? code : ERR_PACK(ERR_LIB_CRYPTO, 0, ERR_R_INTERNAL_ERROR);
}

int vsign_heap_start(size_t size)
{
    /* Only possible before OpenSSL's first allocation */
    if (CRYPTO_set_mem_functions(hook_malloc, hook_realloc, hook_free) != 1)
        return 0;
    return CRYPTO_secure_malloc_init(size, HEAP_MIN_BLOCK);
}

size_t vsign_heap_used(void)
{
    return CRYPTO_secure_used();
}

static EVP_PKEY *load_ml_dsa_65(const unsigned char *bytes, size_t len)
{
    const char *form = len == SEED_LEN ? OSSL_PKEY_PARAM_ML_DSA_SEED : OSSL_PKEY_PARAM_PRIV_KEY;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(form, (void *)bytes, len),
        OSSL_PARAM_construct_end(),
    };
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-65", NULL);

    if (ctx == NULL || EVP_PKEY_fromdata_init(ctx) != 1
        || EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_KEYPAIR, params) != 1)
        key = NULL;
    EVP_PKEY_CTX_free(ctx);
    return key;
}

unsigned long vsign_key_load(int type, const unsigned char *bytes, size_t len, EVP_PKEY **out)
{
    *out = NULL;
    use_secure_heap = 1;
    if (type == VSIGN_ED25519 && len == SEED_LEN)
        *out = EVP_PKEY_new_raw_private_key_ex(NULL, "ED25519", NULL, bytes, len);
    else if (type == VSIGN_ML_DSA_65)
        *out = load_ml_dsa_65(bytes, len);
    use_secure_heap = 0;
    return *out != NULL ? 0 : failure();
}

unsigned long vsign_key_public(const EVP_PKEY *key, unsigned char *pub, size_t *pub_len)
{
    return EVP_PKEY_get_raw_public_key(key, pub, pub_len) == 1 ? 0 : failure();
}

unsigned long vsign_key_sign(EVP_PKEY *key, const unsigned char *msg, size_t msg_len,
                             unsigned char *sig, size_t *sig_len)
{
    int deterministic = 1;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &deterministic),
        OSSL_PARAM_construct_end(),
    };
    const OSSL_PARAM *use = EVP_PKEY_is_a(key, "ML-DSA-65") ? params : NULL;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int ok = ctx != NULL
        && EVP_DigestSignInit_ex(ctx, NULL, NULL, NULL, NULL, key, use) == 1
        && EVP_DigestSign(ctx, sig, sig_len, msg, msg_len) == 1;
    unsigned long code = ok ? 0 : failure();

    EVP_MD_CTX_free(ctx);
    return code;
}

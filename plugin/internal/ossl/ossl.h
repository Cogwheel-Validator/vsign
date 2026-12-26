/* Signing keys held by OpenSSL, in its secure heap: memory that is locked,
 * left out of core dumps, surrounded by guard pages and wiped when freed. */
#ifndef VSIGN_OSSL_H
#define VSIGN_OSSL_H

#include <stddef.h>
#include <openssl/types.h>

enum { VSIGN_ED25519 = 1, VSIGN_ML_DSA_65 = 2 };

/* Starts the secure heap. Returns 0 on failure, 1 if its memory is locked and
 * 2 if it is not. */
int vsign_heap_start(size_t size);

/* Bytes of the secure heap in use. */
size_t vsign_heap_used(void);

/* The functions below return 0 on success and an OpenSSL error code otherwise. */

/* Loads a private key: a 32-byte seed, or for ML-DSA-65 also the 4032-byte
 * packed private key. Free it with EVP_PKEY_free. */
unsigned long vsign_key_load(int type, const unsigned char *key, size_t key_len, EVP_PKEY **out);

/* Writes the raw public key. *pub_len is the size of pub, then what was written. */
unsigned long vsign_key_public(const EVP_PKEY *key, unsigned char *pub, size_t *pub_len);

/* Signs msg: Ed25519, or deterministic ML-DSA-65 with an empty context.
 * *sig_len is the size of sig, then what was written. */
unsigned long vsign_key_sign(EVP_PKEY *key, const unsigned char *msg, size_t msg_len,
                             unsigned char *sig, size_t *sig_len);

#endif

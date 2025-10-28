#ifndef CRYPTO_UTILS_H
#define CRYPTO_UTILS_H

#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>

// Crypto utilities library for Kuyil
// Version: 1.0.0
// Author: KuyilTeam
// Dependencies: openssl>=1.1.0

#ifdef __cplusplus
extern "C" {
#endif

// Hash Functions
char* crypto_md5(const char* data, size_t length);
char* crypto_sha1(const char* data, size_t length);
char* crypto_sha256(const char* data, size_t length);
char* crypto_sha512(const char* data, size_t length);
char* crypto_blake2b(const char* data, size_t length);

// Symmetric Encryption (AES)
typedef struct {
    unsigned char key[32];    // 256-bit key
    unsigned char iv[16];     // 128-bit IV
    size_t key_length;
    size_t iv_length;
} CryptoAESContext;

CryptoAESContext* crypto_aes_create_context(const char* password, const char* salt);
void crypto_aes_free_context(CryptoAESContext* ctx);
char* crypto_aes_encrypt(CryptoAESContext* ctx, const char* plaintext, size_t* output_length);
char* crypto_aes_decrypt(CryptoAESContext* ctx, const char* ciphertext, size_t input_length, size_t* output_length);

// Base64 Encoding/Decoding
char* crypto_base64_encode(const char* data, size_t length);
char* crypto_base64_decode(const char* encoded, size_t* output_length);

// HMAC (Hash-based Message Authentication Code)
char* crypto_hmac_sha256(const char* key, size_t key_length, const char* data, size_t data_length);
char* crypto_hmac_sha512(const char* key, size_t key_length, const char* data, size_t data_length);

// Password Hashing (PBKDF2)
char* crypto_pbkdf2_sha256(const char* password, const char* salt, int iterations, size_t key_length);

// Random Number Generation
void crypto_random_init(void);
void crypto_random_bytes(unsigned char* buffer, size_t length);
char* crypto_random_hex(size_t length);
int crypto_random_int(int min, int max);

// Digital Signatures (RSA)
typedef struct {
    void* public_key;
    void* private_key;
} CryptoRSAKeyPair;

CryptoRSAKeyPair* crypto_rsa_generate_keypair(int key_size);
void crypto_rsa_free_keypair(CryptoRSAKeyPair* keypair);
char* crypto_rsa_sign(CryptoRSAKeyPair* keypair, const char* data, size_t data_length);
bool crypto_rsa_verify(CryptoRSAKeyPair* keypair, const char* signature, const char* data, size_t data_length);
char* crypto_rsa_encrypt(CryptoRSAKeyPair* keypair, const char* plaintext);
char* crypto_rsa_decrypt(CryptoRSAKeyPair* keypair, const char* ciphertext);

// Utility Functions
bool crypto_constant_time_compare(const char* a, const char* b, size_t length);
void crypto_secure_zero(void* ptr, size_t length);
char* crypto_generate_uuid(void);
char* crypto_generate_token(size_t length);

// Error Handling
const char* crypto_get_last_error(void);
void crypto_clear_error(void);

#ifdef __cplusplus
}
#endif

#endif // CRYPTO_UTILS_H
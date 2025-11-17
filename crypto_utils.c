#include "crypto_utils.h"
#include <string.h>
#include <stdio.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/pem.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>
#include <openssl/md5.h>
#include <openssl/aes.h>
#include <openssl/err.h>
#include <time.h>
#include <uuid/uuid.h>

// Global error state
static char g_crypto_error[512] = {0};

// Helper function to set error message
static void set_crypto_error(const char* message) {
    snprintf(g_crypto_error, sizeof(g_crypto_error), "%s", message);
}

// Helper function to convert bytes to hex string
static char* bytes_to_hex(const unsigned char* bytes, size_t length) {
    char* hex = malloc(length * 2 + 1);
    if (!hex) return NULL;
    
    for (size_t i = 0; i < length; i++) {
        sprintf(hex + i * 2, "%02x", bytes[i]);
    }
    hex[length * 2] = '\0';
    return hex;
}

// Helper function to convert hex string to bytes
static int hex_to_bytes(const char* hex, unsigned char* bytes, size_t max_length) {
    size_t hex_length = strlen(hex);
    if (hex_length % 2 != 0 || hex_length / 2 > max_length) {
        return -1;
    }
    
    for (size_t i = 0; i < hex_length; i += 2) {
        sscanf(hex + i, "%2hhx", &bytes[i / 2]);
    }
    return hex_length / 2;
}

// Hash Functions Implementation
char* kyl_crypto_md5_native(const char* data, size_t length) {
    unsigned char hash[MD5_DIGEST_LENGTH];
    MD5_CTX md5;
    
    if (MD5_Init(&md5) != 1 ||
        MD5_Update(&md5, data, length) != 1 ||
        MD5_Final(hash, &md5) != 1) {
        set_crypto_error("MD5 hash computation failed");
        return NULL;
    }
    
    return bytes_to_hex(hash, MD5_DIGEST_LENGTH);
}

char* crypto_sha1(const char* data, size_t length) {
    unsigned char hash[SHA_DIGEST_LENGTH];
    SHA_CTX sha1;
    
    if (SHA1_Init(&sha1) != 1 ||
        SHA1_Update(&sha1, data, length) != 1 ||
        SHA1_Final(hash, &sha1) != 1) {
        set_crypto_error("SHA1 hash computation failed");
        return NULL;
    }
    
    return bytes_to_hex(hash, SHA_DIGEST_LENGTH);
}

char* kyl_crypto_sha256_native(const char* data, size_t length) {
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256_CTX sha256;
    
    if (SHA256_Init(&sha256) != 1 ||
        SHA256_Update(&sha256, data, length) != 1 ||
        SHA256_Final(hash, &sha256) != 1) {
        set_crypto_error("SHA256 hash computation failed");
        return NULL;
    }
    
    return bytes_to_hex(hash, SHA256_DIGEST_LENGTH);
}

char* kyl_crypto_sha512_native(const char* data, size_t length) {
    unsigned char hash[SHA512_DIGEST_LENGTH];
    SHA512_CTX sha512;
    
    if (SHA512_Init(&sha512) != 1 ||
        SHA512_Update(&sha512, data, length) != 1 ||
        SHA512_Final(hash, &sha512) != 1) {
        set_crypto_error("SHA512 hash computation failed");
        return NULL;
    }
    
    return bytes_to_hex(hash, SHA512_DIGEST_LENGTH);
}

char* kyl_crypto_blake2b_native(const char* data, size_t length) {
    // For now, use SHA256 as a fallback since BLAKE2b requires additional library
    // In production, you would use the blake2 library
    return kyl_crypto_sha256_native(data, length);
}

// AES Encryption Implementation
CryptoAESContext* crypto_aes_create_context(const char* password, const char* salt) {
    CryptoAESContext* ctx = malloc(sizeof(CryptoAESContext));
    if (!ctx) {
        set_crypto_error("Memory allocation failed for AES context");
        return NULL;
    }
    
    // Derive key from password using PBKDF2
    if (PKCS5_PBKDF2_HMAC(password, strlen(password),
                          (unsigned char*)salt, strlen(salt),
                          10000, EVP_sha256(),
                          32, ctx->key) != 1) {
        set_crypto_error("Key derivation failed");
        free(ctx);
        return NULL;
    }
    
    // Generate random IV
    if (RAND_bytes(ctx->iv, 16) != 1) {
        set_crypto_error("IV generation failed");
        free(ctx);
        return NULL;
    }
    
    ctx->key_length = 32;
    ctx->iv_length = 16;
    
    return ctx;
}

void crypto_aes_free_context(CryptoAESContext* ctx) {
    if (ctx) {
        crypto_secure_zero(ctx, sizeof(CryptoAESContext));
        free(ctx);
    }
}

char* crypto_aes_encrypt(CryptoAESContext* ctx, const char* plaintext, size_t* output_length) {
    if (!ctx || !plaintext || !output_length) {
        set_crypto_error("Invalid parameters for AES encryption");
        return NULL;
    }
    
    EVP_CIPHER_CTX* cipher_ctx = EVP_CIPHER_CTX_new();
    if (!cipher_ctx) {
        set_crypto_error("Failed to create cipher context");
        return NULL;
    }
    
    size_t plaintext_length = strlen(plaintext);
    size_t max_ciphertext_length = plaintext_length + AES_BLOCK_SIZE;
    unsigned char* ciphertext = malloc(max_ciphertext_length);
    if (!ciphertext) {
        EVP_CIPHER_CTX_free(cipher_ctx);
        set_crypto_error("Memory allocation failed for ciphertext");
        return NULL;
    }
    
    int len, ciphertext_length;
    
    if (EVP_EncryptInit_ex(cipher_ctx, EVP_aes_256_cbc(), NULL, ctx->key, ctx->iv) != 1 ||
        EVP_EncryptUpdate(cipher_ctx, ciphertext, &len, (unsigned char*)plaintext, plaintext_length) != 1) {
        EVP_CIPHER_CTX_free(cipher_ctx);
        free(ciphertext);
        set_crypto_error("AES encryption failed");
        return NULL;
    }
    ciphertext_length = len;
    
    if (EVP_EncryptFinal_ex(cipher_ctx, ciphertext + len, &len) != 1) {
        EVP_CIPHER_CTX_free(cipher_ctx);
        free(ciphertext);
        set_crypto_error("AES encryption finalization failed");
        return NULL;
    }
    ciphertext_length += len;
    
    EVP_CIPHER_CTX_free(cipher_ctx);
    
    // Convert to base64 for easier handling
    char* encoded = kyl_crypto_base64_encode_native((char*)ciphertext, ciphertext_length);
    free(ciphertext);
    
    if (encoded) {
        *output_length = strlen(encoded);
    }
    
    return encoded;
}

char* crypto_aes_decrypt(CryptoAESContext* ctx, const char* ciphertext, size_t input_length, size_t* output_length) {
    if (!ctx || !ciphertext || !output_length) {
        set_crypto_error("Invalid parameters for AES decryption");
        return NULL;
    }
    
    // Decode from base64
    size_t decoded_length;
    char* decoded = kyl_crypto_base64_decode_native(ciphertext, &decoded_length);
    if (!decoded) {
        return NULL;
    }
    
    EVP_CIPHER_CTX* cipher_ctx = EVP_CIPHER_CTX_new();
    if (!cipher_ctx) {
        free(decoded);
        set_crypto_error("Failed to create cipher context");
        return NULL;
    }
    
    unsigned char* plaintext = malloc(decoded_length + AES_BLOCK_SIZE);
    if (!plaintext) {
        EVP_CIPHER_CTX_free(cipher_ctx);
        free(decoded);
        set_crypto_error("Memory allocation failed for plaintext");
        return NULL;
    }
    
    int len, plaintext_length;
    
    if (EVP_DecryptInit_ex(cipher_ctx, EVP_aes_256_cbc(), NULL, ctx->key, ctx->iv) != 1 ||
        EVP_DecryptUpdate(cipher_ctx, plaintext, &len, (unsigned char*)decoded, decoded_length) != 1) {
        EVP_CIPHER_CTX_free(cipher_ctx);
        free(decoded);
        free(plaintext);
        set_crypto_error("AES decryption failed");
        return NULL;
    }
    plaintext_length = len;
    
    if (EVP_DecryptFinal_ex(cipher_ctx, plaintext + len, &len) != 1) {
        EVP_CIPHER_CTX_free(cipher_ctx);
        free(decoded);
        free(plaintext);
        set_crypto_error("AES decryption finalization failed");
        return NULL;
    }
    plaintext_length += len;
    
    EVP_CIPHER_CTX_free(cipher_ctx);
    free(decoded);
    
    // Null-terminate the result
    plaintext[plaintext_length] = '\0';
    *output_length = plaintext_length;
    
    return (char*)plaintext;
}

// Base64 Implementation
char* kyl_crypto_base64_encode_native(const char* data, size_t length) {
    BIO* bio = BIO_new(BIO_s_mem());
    BIO* b64 = BIO_new(BIO_f_base64());
    bio = BIO_push(b64, bio);
    
    BIO_set_flags(bio, BIO_FLAGS_BASE64_NO_NL);
    BIO_write(bio, data, length);
    BIO_flush(bio);
    
    BUF_MEM* buffer_ptr;
    BIO_get_mem_ptr(bio, &buffer_ptr);
    
    char* encoded = malloc(buffer_ptr->length + 1);
    if (encoded) {
        memcpy(encoded, buffer_ptr->data, buffer_ptr->length);
        encoded[buffer_ptr->length] = '\0';
    }
    
    BIO_free_all(bio);
    return encoded;
}

unsigned char* kyl_crypto_base64_decode_native(const char* encoded, size_t* output_length) {
    BIO* bio = BIO_new_mem_buf(encoded, -1);
    BIO* b64 = BIO_new(BIO_f_base64());
    bio = BIO_push(b64, bio);
    
    BIO_set_flags(bio, BIO_FLAGS_BASE64_NO_NL);
    
    size_t max_length = strlen(encoded) * 3 / 4;
    unsigned char* decoded = malloc(max_length + 1);
    if (!decoded) {
        BIO_free_all(bio);
        set_crypto_error("Memory allocation failed for base64 decode");
        return NULL;
    }
    
    int decoded_length = BIO_read(bio, decoded, max_length);
    if (decoded_length < 0) {
        free(decoded);
        BIO_free_all(bio);
        set_crypto_error("Base64 decoding failed");
        return NULL;
    }
    
    decoded[decoded_length] = '\0';
    *output_length = decoded_length;
    
    BIO_free_all(bio);
    return decoded;
}

// HMAC Implementation
char* crypto_hmac_sha256(const char* key, size_t key_length, const char* data, size_t data_length) {
    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int hash_length;
    
    unsigned char* result = HMAC(EVP_sha256(), key, key_length,
                                (unsigned char*)data, data_length,
                                hash, &hash_length);
    
    if (!result) {
        set_crypto_error("HMAC-SHA256 computation failed");
        return NULL;
    }
    
    return bytes_to_hex(hash, hash_length);
}

char* crypto_hmac_sha512(const char* key, size_t key_length, const char* data, size_t data_length) {
    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int hash_length;
    
    unsigned char* result = HMAC(EVP_sha512(), key, key_length,
                                (unsigned char*)data, data_length,
                                hash, &hash_length);
    
    if (!result) {
        set_crypto_error("HMAC-SHA512 computation failed");
        return NULL;
    }
    
    return bytes_to_hex(hash, hash_length);
}

// PBKDF2 Implementation
char* crypto_pbkdf2_sha256(const char* password, const char* salt, int iterations, size_t key_length) {
    unsigned char* key = malloc(key_length);
    if (!key) {
        set_crypto_error("Memory allocation failed for PBKDF2");
        return NULL;
    }
    
    if (PKCS5_PBKDF2_HMAC(password, strlen(password),
                          (unsigned char*)salt, strlen(salt),
                          iterations, EVP_sha256(),
                          key_length, key) != 1) {
        free(key);
        set_crypto_error("PBKDF2 key derivation failed");
        return NULL;
    }
    
    char* hex_key = bytes_to_hex(key, key_length);
    free(key);
    return hex_key;
}

// Random Number Generation Implementation
void kyl_crypto_random_init_native(void) {
    // OpenSSL's RAND_* functions are automatically seeded in modern versions
    RAND_poll();
}

void crypto_random_bytes(unsigned char* buffer, size_t length) {
    if (RAND_bytes(buffer, length) != 1) {
        set_crypto_error("Random number generation failed");
    }
}

char* kyl_crypto_random_hex_native(size_t length) {
    unsigned char* bytes = malloc(length);
    if (!bytes) {
        set_crypto_error("Memory allocation failed for random bytes");
        return NULL;
    }
    
    crypto_random_bytes(bytes, length);
    char* hex = bytes_to_hex(bytes, length);
    free(bytes);
    return hex;
}

int kyl_crypto_random_int_native(int min, int max) {
    if (min >= max) return min;
    
    unsigned int range = max - min;
    unsigned int random_value;
    
    if (RAND_bytes((unsigned char*)&random_value, sizeof(random_value)) != 1) {
        set_crypto_error("Random number generation failed");
        return min;
    }
    
    return min + (random_value % range);
}

// Utility Functions
bool crypto_constant_time_compare(const char* a, const char* b, size_t length) {
    return CRYPTO_memcmp(a, b, length) == 0;
}

void crypto_secure_zero(void* ptr, size_t length) {
    OPENSSL_cleanse(ptr, length);
}

char* kyl_crypto_generate_uuid_native(void) {
    uuid_t uuid;
    uuid_generate_random(uuid);
    
    char* uuid_str = malloc(37);  // 36 chars + null terminator
    if (!uuid_str) {
        set_crypto_error("Memory allocation failed for UUID");
        return NULL;
    }
    
    uuid_unparse_lower(uuid, uuid_str);
    return uuid_str;
}

char* kyl_crypto_generate_token_native(size_t length) {
    return kyl_crypto_random_hex_native(length);
}

// Error Handling
const char* kyl_crypto_get_last_error_native(void) {
    return g_crypto_error;
}

void kyl_crypto_clear_error_native(void) {
    g_crypto_error[0] = '\0';
}

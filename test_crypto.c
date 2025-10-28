#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include "crypto_utils.h"

void test_hash_functions() {
    printf("Testing hash functions...\n");
    
    const char* test_data = "Hello, Crypto World!";
    size_t data_length = strlen(test_data);
    
    // Test MD5
    char* md5_hash = crypto_md5(test_data, data_length);
    printf("MD5: %s\n", md5_hash);
    assert(md5_hash != NULL);
    assert(strlen(md5_hash) == 32);
    free(md5_hash);
    
    // Test SHA256
    char* sha256_hash = crypto_sha256(test_data, data_length);
    printf("SHA256: %s\n", sha256_hash);
    assert(sha256_hash != NULL);
    assert(strlen(sha256_hash) == 64);
    free(sha256_hash);
    
    // Test SHA512
    char* sha512_hash = crypto_sha512(test_data, data_length);
    printf("SHA512: %s\n", sha512_hash);
    assert(sha512_hash != NULL);
    assert(strlen(sha512_hash) == 128);
    free(sha512_hash);
    
    printf("✓ Hash functions test passed\n\n");
}

void test_base64_encoding() {
    printf("Testing Base64 encoding/decoding...\n");
    
    const char* test_data = "Hello, Base64 World!";
    size_t original_length = strlen(test_data);
    
    // Encode
    char* encoded = crypto_base64_encode(test_data, original_length);
    printf("Original: %s\n", test_data);
    printf("Encoded: %s\n", encoded);
    assert(encoded != NULL);
    
    // Decode
    size_t decoded_length;
    char* decoded = crypto_base64_decode(encoded, &decoded_length);
    printf("Decoded: %s\n", decoded);
    assert(decoded != NULL);
    assert(decoded_length == original_length);
    assert(strcmp(test_data, decoded) == 0);
    
    free(encoded);
    free(decoded);
    
    printf("✓ Base64 encoding test passed\n\n");
}

void test_aes_encryption() {
    printf("Testing AES encryption/decryption...\n");
    
    const char* password = "supersecretpassword";
    const char* salt = "randomsalt123456";
    const char* plaintext = "This is a secret message that needs encryption!";
    
    // Create AES context
    CryptoAESContext* ctx = crypto_aes_create_context(password, salt);
    assert(ctx != NULL);
    
    // Encrypt
    size_t encrypted_length;
    char* encrypted = crypto_aes_encrypt(ctx, plaintext, &encrypted_length);
    printf("Original: %s\n", plaintext);
    printf("Encrypted (base64): %s\n", encrypted);
    assert(encrypted != NULL);
    
    // Decrypt
    size_t decrypted_length;
    char* decrypted = crypto_aes_decrypt(ctx, encrypted, encrypted_length, &decrypted_length);
    printf("Decrypted: %s\n", decrypted);
    assert(decrypted != NULL);
    assert(strcmp(plaintext, decrypted) == 0);
    
    crypto_aes_free_context(ctx);
    free(encrypted);
    free(decrypted);
    
    printf("✓ AES encryption test passed\n\n");
}

void test_hmac() {
    printf("Testing HMAC...\n");
    
    const char* key = "secret_key";
    const char* data = "message to authenticate";
    
    // Test HMAC-SHA256
    char* hmac256 = crypto_hmac_sha256(key, strlen(key), data, strlen(data));
    printf("HMAC-SHA256: %s\n", hmac256);
    assert(hmac256 != NULL);
    assert(strlen(hmac256) == 64);  // SHA256 produces 32 bytes = 64 hex chars
    free(hmac256);
    
    // Test HMAC-SHA512
    char* hmac512 = crypto_hmac_sha512(key, strlen(key), data, strlen(data));
    printf("HMAC-SHA512: %s\n", hmac512);
    assert(hmac512 != NULL);
    assert(strlen(hmac512) == 128);  // SHA512 produces 64 bytes = 128 hex chars
    free(hmac512);
    
    printf("✓ HMAC test passed\n\n");
}

void test_pbkdf2() {
    printf("Testing PBKDF2...\n");
    
    const char* password = "userpassword";
    const char* salt = "randomsalt";
    int iterations = 10000;
    size_t key_length = 32;  // 256 bits
    
    char* derived_key = crypto_pbkdf2_sha256(password, salt, iterations, key_length);
    printf("PBKDF2 derived key: %s\n", derived_key);
    assert(derived_key != NULL);
    assert(strlen(derived_key) == key_length * 2);  // hex representation
    free(derived_key);
    
    printf("✓ PBKDF2 test passed\n\n");
}

void test_random_generation() {
    printf("Testing random number generation...\n");
    
    crypto_random_init();
    
    // Test random bytes
    unsigned char buffer[16];
    crypto_random_bytes(buffer, sizeof(buffer));
    printf("Random bytes: ");
    for (int i = 0; i < 16; i++) {
        printf("%02x", buffer[i]);
    }
    printf("\n");
    
    // Test random hex
    char* hex = crypto_random_hex(16);
    printf("Random hex: %s\n", hex);
    assert(hex != NULL);
    assert(strlen(hex) == 32);  // 16 bytes = 32 hex chars
    free(hex);
    
    // Test random integers
    for (int i = 0; i < 10; i++) {
        int random_int = crypto_random_int(1, 100);
        printf("Random int %d: %d\n", i + 1, random_int);
        assert(random_int >= 1 && random_int < 100);
    }
    
    printf("✓ Random generation test passed\n\n");
}

void test_utility_functions() {
    printf("Testing utility functions...\n");
    
    // Test UUID generation
    char* uuid = crypto_generate_uuid();
    printf("Generated UUID: %s\n", uuid);
    assert(uuid != NULL);
    assert(strlen(uuid) == 36);  // Standard UUID length
    free(uuid);
    
    // Test token generation
    char* token = crypto_generate_token(16);
    printf("Generated token: %s\n", token);
    assert(token != NULL);
    assert(strlen(token) == 32);  // 16 bytes = 32 hex chars
    free(token);
    
    // Test constant time comparison
    const char* str1 = "hello";
    const char* str2 = "hello";
    const char* str3 = "world";
    
    assert(crypto_constant_time_compare(str1, str2, 5) == true);
    assert(crypto_constant_time_compare(str1, str3, 5) == false);
    
    printf("✓ Utility functions test passed\n\n");
}

int main() {
    printf("=== Crypto Utils Library Test Suite ===\n\n");
    
    test_hash_functions();
    test_base64_encoding();
    test_aes_encryption();
    test_hmac();
    test_pbkdf2();
    test_random_generation();
    test_utility_functions();
    
    printf("=== All Tests Passed! ===\n");
    printf("Crypto Utils library is working correctly.\n");
    
    return 0;
}
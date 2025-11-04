#include "../../shared_libs/c_interface.h"
#include "../../shared_libs/kuyil_types.h"
#include <stdlib.h>
#include <string.h>

// Forward declarations of the original crypto functions
extern void kyl_crypto_random_init_native(void);
extern void kyl_crypto_random_bytes_native(unsigned char* buffer, size_t length);
extern char* kyl_crypto_random_hex_native(size_t length);
extern int kyl_crypto_random_int_native(int min, int max);
extern char* kyl_crypto_generate_uuid_native(void);
extern char* kyl_crypto_generate_token_native(size_t length);
extern char* kyl_crypto_md5_native(const char* data, size_t length);
extern char* kyl_crypto_sha256_native(const char* data, size_t length);
extern char* kyl_crypto_sha512_native(const char* data, size_t length);
extern char* kyl_crypto_blake2b_native(const char* data, size_t length);
extern char* kyl_crypto_base64_encode_native(const char* data, size_t length);
extern unsigned char* kyl_crypto_base64_decode_native(const char* encoded, size_t* output_length);
extern const char* kyl_crypto_get_last_error_native(void);
extern void kyl_crypto_clear_error_native(void);

// Wrapper for crypto_random_init
Value crypto_random_init(int arg_count, Value* args) {
    kyl_crypto_random_init_native();
    Value ret;
    ret.type = VALUE_BOOL;
    ret.as.boolean = true;
    return ret;
}

// Wrapper for crypto_random_hex
Value crypto_random_hex(int arg_count, Value* args) {
    if (arg_count != 1 || args[0].type != VALUE_NUMBER) {
        Value ret = {VALUE_NIL};
        return ret;
    }
    
    size_t length = (size_t)args[0].as.number;
    char* hex = kyl_crypto_random_hex_native(length);
    
    Value ret;
    if (hex) {
        ret.type = VALUE_STRING;
        ret.as.string = hex;
    } else {
        ret.type = VALUE_NIL;
    }
    return ret;
}

// Wrapper for crypto_random_int
Value crypto_random_int(int arg_count, Value* args) {
    if (arg_count != 2 || args[0].type != VALUE_NUMBER || args[1].type != VALUE_NUMBER) {
        Value ret = {VALUE_NIL};
        return ret;
    }
    
    int min = (int)args[0].as.number;
    int max = (int)args[1].as.number;
    int result = kyl_crypto_random_int_native(min, max);
    
    Value ret;
    ret.type = VALUE_NUMBER;
    ret.as.number = (double)result;
    return ret;
}

// Wrapper for crypto_generate_uuid
Value crypto_generate_uuid(int arg_count, Value* args) {
    char* uuid = kyl_crypto_generate_uuid_native();
    
    Value ret;
    if (uuid) {
        ret.type = VALUE_STRING;
        ret.as.string = uuid;
    } else {
        ret.type = VALUE_NIL;
    }
    return ret;
}

// Wrapper for crypto_generate_token
Value crypto_generate_token(int arg_count, Value* args) {
    if (arg_count != 1 || args[0].type != VALUE_NUMBER) {
        Value ret = {VALUE_NIL};
        return ret;
    }
    
    size_t length = (size_t)args[0].as.number;
    char* token = kyl_crypto_generate_token_native(length);
    
    Value ret;
    if (token) {
        ret.type = VALUE_STRING;
        ret.as.string = token;
    } else {
        ret.type = VALUE_NIL;
    }
    return ret;
}

// Wrapper for crypto_md5
Value crypto_md5(int arg_count, Value* args) {
    if (arg_count != 1 || args[0].type != VALUE_STRING) {
        Value ret = {VALUE_NIL};
        return ret;
    }
    
    const char* input = args[0].as.string;
    char* hash = kyl_crypto_md5_native(input, strlen(input));
    
    Value ret;
    if (hash) {
        ret.type = VALUE_STRING;
        ret.as.string = hash;
    } else {
        ret.type = VALUE_NIL;
    }
    return ret;
}

// Wrapper for crypto_sha256
Value crypto_sha256(int arg_count, Value* args) {
    if (arg_count != 1 || args[0].type != VALUE_STRING) {
        Value ret = {VALUE_NIL};
        return ret;
    }
    
    const char* input = args[0].as.string;
    char* hash = kyl_crypto_sha256_native(input, strlen(input));
    
    Value ret;
    if (hash) {
        ret.type = VALUE_STRING;
        ret.as.string = hash;
    } else {
        ret.type = VALUE_NIL;
    }
    return ret;
}

// Wrapper for crypto_sha512
Value crypto_sha512(int arg_count, Value* args) {
    if (arg_count != 1 || args[0].type != VALUE_STRING) {
        Value ret = {VALUE_NIL};
        return ret;
    }
    
    const char* input = args[0].as.string;
    char* hash = kyl_crypto_sha512_native(input, strlen(input));
    
    Value ret;
    if (hash) {
        ret.type = VALUE_STRING;
        ret.as.string = hash;
    } else {
        ret.type = VALUE_NIL;
    }
    return ret;
}

// Wrapper for crypto_blake2b
Value crypto_blake2b(int arg_count, Value* args) {
    if (arg_count != 1 || args[0].type != VALUE_STRING) {
        Value ret = {VALUE_NIL};
        return ret;
    }
    
    const char* input = args[0].as.string;
    char* hash = kyl_crypto_blake2b_native(input, strlen(input));
    
    Value ret;
    if (hash) {
        ret.type = VALUE_STRING;
        ret.as.string = hash;
    } else {
        ret.type = VALUE_NIL;
    }
    return ret;
}

// Wrapper for crypto_base64_encode
Value crypto_base64_encode(int arg_count, Value* args) {
    if (arg_count != 1 || args[0].type != VALUE_STRING) {
        Value ret = {VALUE_NIL};
        return ret;
    }
    
    const char* input = args[0].as.string;
    char* encoded = kyl_crypto_base64_encode_native(input, strlen(input));
    
    Value ret;
    if (encoded) {
        ret.type = VALUE_STRING;
        ret.as.string = encoded;
    } else {
        ret.type = VALUE_NIL;
    }
    return ret;
}

// Wrapper for crypto_base64_decode
Value crypto_base64_decode(int arg_count, Value* args) {
    if (arg_count != 1 || args[0].type != VALUE_STRING) {
        Value ret = {VALUE_NIL};
        return ret;
    }
    
    const char* input = args[0].as.string;
    size_t out_len;
    unsigned char* decoded = kyl_crypto_base64_decode_native(input, &out_len);
    
    Value ret;
    if (decoded) {
        // Return as string (null-terminated)
        char* str = malloc(out_len + 1);
        memcpy(str, decoded, out_len);
        str[out_len] = '\0';
        free(decoded);
        ret.type = VALUE_STRING;
        ret.as.string = str;
    } else {
        ret.type = VALUE_NIL;
    }
    return ret;
}

// Wrapper for crypto_get_last_error
Value crypto_get_last_error(int arg_count, Value* args) {
    const char* error = kyl_crypto_get_last_error_native();
    
    Value ret;
    if (error) {
        ret.type = VALUE_STRING;
        ret.as.string = strdup(error);
    } else {
        ret.type = VALUE_NIL;
    }
    return ret;
}

// Wrapper for crypto_clear_error
Value crypto_clear_error(int arg_count, Value* args) {
    kyl_crypto_clear_error_native();
    Value ret;
    ret.type = VALUE_NIL;
    return ret;
}

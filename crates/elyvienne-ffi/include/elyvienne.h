#ifndef ELYVIENNE_H
#define ELYVIENNE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ELYVIENNE_OK 0
#define ELYVIENNE_ERR_NULL_POINTER -1
#define ELYVIENNE_ERR_INVALID_UTF8 -2
#define ELYVIENNE_ERR_INVALID_CONFIG -3
#define ELYVIENNE_ERR_FILE_NOT_FOUND -4
#define ELYVIENNE_ERR_CLIENT_ID_MISMATCH -5
#define ELYVIENNE_ERR_RESOURCE_ID_MISMATCH -6
#define ELYVIENNE_ERR_AUTHORIZATION_DENIED -7
#define ELYVIENNE_ERR_CORE_UNAVAILABLE -8
#define ELYVIENNE_ERR_DECRYPTION_FAILED -9
#define ELYVIENNE_ERR_INTERNAL -10

typedef struct ElyvienneClient ElyvienneClient;

typedef struct {
    uint8_t* data;
    size_t len;
    size_t cap;
} ElyvienneBuffer;

const char* elyvienne_version(void);

int32_t elyvienne_client_new(const char* config_json, ElyvienneClient** out_client);

int32_t elyvienne_decrypt_file(
    const ElyvienneClient* client,
    const char* enc_path,
    const char* expected_resource_id,
    ElyvienneBuffer* out_plaintext
);

int32_t elyvienne_decrypt_bytes(
    const ElyvienneClient* client,
    const uint8_t* enc_data,
    size_t enc_len,
    const char* expected_resource_id,
    ElyvienneBuffer* out_plaintext
);

void elyvienne_cache_clear(const ElyvienneClient* client);

void elyvienne_buffer_free(ElyvienneBuffer buf);

void elyvienne_client_free(ElyvienneClient* client);

#ifdef __cplusplus
}
#endif

#endif /* ELYVIENNE_H */

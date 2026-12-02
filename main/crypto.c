// SPDX-License-Identifier: GPL-3.0-or-later
#include "crypto.h"
#include <string.h>
#include "esp_log.h"
#include "crypto_vectors.h"

static const char *TAG = "crypto";

typedef struct {
    const uint8_t *p;
    size_t n;
} part_t;

static bool sha512(uint8_t out[64], const part_t *parts, int count)
{
    psa_hash_operation_t op = PSA_HASH_OPERATION_INIT;
    size_t len = 0;
    if (psa_hash_setup(&op, PSA_ALG_SHA_512) != PSA_SUCCESS) return false;
    for (int i = 0; i < count; i++)
        if (psa_hash_update(&op, parts[i].p, parts[i].n) != PSA_SUCCESS) {
            psa_hash_abort(&op);
            return false;
        }
    return psa_hash_finish(&op, out, 64, &len) == PSA_SUCCESS && len == 64;
}

// HMAC-SHA512 (blocco da 128 byte) della concatenazione delle parti.
static bool hmac_sha512(uint8_t out[64], const uint8_t *key, size_t klen, const part_t *parts, int count)
{
    uint8_t k[128] = {0}, pad[128], inner[64];
    if (klen > 128) {
        if (!sha512(k, (part_t[]){{key, klen}}, 1)) return false;
    } else {
        memcpy(k, key, klen);
    }
    part_t in[8];
    if (count > 7) return false;
    for (int i = 0; i < 128; i++) pad[i] = k[i] ^ 0x36;
    in[0] = (part_t){pad, 128};
    for (int i = 0; i < count; i++) in[i + 1] = parts[i];
    if (!sha512(inner, in, count + 1)) return false;
    for (int i = 0; i < 128; i++) pad[i] = k[i] ^ 0x5c;
    bool ok = sha512(out, (part_t[]){{pad, 128}, {inner, 64}}, 2);
    memset(k, 0, sizeof(k));
    return ok;
}

bool crypto_hkdf32(const uint8_t *secret, size_t secret_len, const char *salt, const char *info,
                   uint8_t out[32])
{
    uint8_t prk[64], t1[64];
    const uint8_t one = 1;
    if (!hmac_sha512(prk, (const uint8_t *)salt, strlen(salt), (part_t[]){{secret, secret_len}}, 1)) return false;
    bool ok = hmac_sha512(t1, prk, 64, (part_t[]){{(const uint8_t *)info, strlen(info)}, {&one, 1}}, 2);
    if (ok) memcpy(out, t1, 32);
    memset(prk, 0, sizeof(prk));
    memset(t1, 0, sizeof(t1));
    return ok;
}

bool crypto_aead_import(const uint8_t key[32], psa_key_id_t *id)
{
    psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&a, PSA_KEY_TYPE_CHACHA20);
    psa_set_key_bits(&a, 256);
    psa_set_key_usage_flags(&a, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);
    psa_set_key_algorithm(&a, PSA_ALG_CHACHA20_POLY1305);
    psa_status_t s = psa_import_key(&a, key, 32, id);
    if (s != PSA_SUCCESS) ESP_LOGE(TAG, "import chiave ChaCha20 fallito (%d)", (int)s);
    return s == PSA_SUCCESS;
}

void crypto_nonce(uint8_t nonce[12], uint64_t counter)
{
    memset(nonce, 0, 4);
    for (int i = 0; i < 8; i++) nonce[4 + i] = (uint8_t)(counter >> (8 * i));
}

bool crypto_aead_encrypt(psa_key_id_t key, const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                         const uint8_t *in, size_t n, uint8_t *out)
{
    size_t olen = 0;
    return psa_aead_encrypt(key, PSA_ALG_CHACHA20_POLY1305, nonce, 12, aad, aad_len, in, n, out, n + 16,
                            &olen) == PSA_SUCCESS && olen == n + 16;
}

bool crypto_aead_decrypt(psa_key_id_t key, const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                         const uint8_t *in, size_t n, uint8_t *out)
{
    size_t olen = 0;
    return psa_aead_decrypt(key, PSA_ALG_CHACHA20_POLY1305, nonce, 12, aad, aad_len, in, n + 16, out, n,
                            &olen) == PSA_SUCCESS && olen == n;
}

bool crypto_selftest(void)
{
    uint8_t secret[64], key[32], out[32], nonce[12];
    for (int i = 0; i < 64; i++) secret[i] = (uint8_t)i;
    for (int i = 0; i < 32; i++) key[i] = (uint8_t)i;

    bool okh = crypto_hkdf32(secret, 64, "Control-Salt", "Control-Write-Encryption-Key", out) &&
               memcmp(out, HKDF_EXPECTED, 32) == 0;
    ESP_LOGI(TAG, "HKDF-SHA512: %s", okh ? "OK" : "ERRORE");

    bool oka = false, okd = false;
    psa_key_id_t id;
    if (crypto_aead_import(key, &id)) {
        uint8_t ct[30], pt[14];
        const uint8_t aad[2] = {14, 0};
        crypto_nonce(nonce, 5);
        oka = crypto_aead_encrypt(id, nonce, aad, 2, (const uint8_t *)"hello pennetta", 14, ct) &&
              memcmp(ct, AEAD_EXPECTED, 30) == 0;
        okd = crypto_aead_decrypt(id, nonce, aad, 2, AEAD_EXPECTED, 14, pt) && memcmp(pt, "hello pennetta", 14) == 0;
        ct[3] ^= 1;  // un bit sbagliato deve essere rifiutato
        okd = okd && !crypto_aead_decrypt(id, nonce, aad, 2, ct, 14, pt);
        psa_destroy_key(id);
    }
    ESP_LOGI(TAG, "ChaCha20-Poly1305: cifra %s, decifra %s", oka ? "OK" : "ERRORE", okd ? "OK" : "ERRORE");
    return okh && oka && okd;
}

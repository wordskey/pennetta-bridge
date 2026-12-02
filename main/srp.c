// SPDX-License-Identifier: GPL-3.0-or-later
#include "srp.h"
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include "esp_log.h"
#include "esp_timer.h"
#include "mbedtls/bignum.h"
#include "psa/crypto.h"
#include "srp_prime.h"
#include "srp_vectors.h"

static const char *TAG = "srp";

typedef struct {
    const uint8_t *p;
    size_t n;
} part_t;

// SHA-512 della concatenazione delle parti.
static bool hash_parts(uint8_t out[SRP_HASH_LEN], const part_t *parts, int count)
{
    psa_hash_operation_t op = PSA_HASH_OPERATION_INIT;
    size_t len = 0;
    if (psa_hash_setup(&op, PSA_ALG_SHA_512) != PSA_SUCCESS) return false;
    for (int i = 0; i < count; i++)
        if (psa_hash_update(&op, parts[i].p, parts[i].n) != PSA_SUCCESS) {
            psa_hash_abort(&op);
            return false;
        }
    return psa_hash_finish(&op, out, SRP_HASH_LEN, &len) == PSA_SUCCESS && len == SRP_HASH_LEN;
}

// Toglie gli zeri iniziali, come int_to_bytes(int_from_bytes(x)) di srptools.
static part_t strip(const uint8_t *p, size_t n)
{
    while (n > 1 && *p == 0) {
        p++;
        n--;
    }
    return (part_t){p, n};
}

static int mpi_from_hash(mbedtls_mpi *x, const uint8_t h[SRP_HASH_LEN])
{
    return mbedtls_mpi_read_binary(x, h, SRP_HASH_LEN);
}

esp_err_t srp_client(const char *user, const char *pin, const uint8_t priv[32],
                     const uint8_t *salt, size_t salt_len, const uint8_t *B_bytes, size_t B_len,
                     srp_result_t *out)
{
    esp_err_t ret = ESP_FAIL;
    mbedtls_mpi N, g, a, A, B, k, u, x, v, t, S, e;
    mbedtls_mpi_init(&N); mbedtls_mpi_init(&g); mbedtls_mpi_init(&a); mbedtls_mpi_init(&A);
    mbedtls_mpi_init(&B); mbedtls_mpi_init(&k); mbedtls_mpi_init(&u); mbedtls_mpi_init(&x);
    mbedtls_mpi_init(&v); mbedtls_mpi_init(&t); mbedtls_mpi_init(&S); mbedtls_mpi_init(&e);

    static uint8_t padA[SRP_N_LEN], padB[SRP_N_LEN], padg[SRP_N_LEN], Sb[SRP_N_LEN], Bb[SRP_N_LEN];
    uint8_t h[SRP_HASH_LEN], h2[SRP_HASH_LEN], hN[SRP_HASH_LEN], hg[SRP_HASH_LEN], hu[SRP_HASH_LEN];
    uint8_t gb = 5;
    size_t ulen = strlen(user), plen = strlen(pin);

#define CHK(x) do { if ((x) != 0) { ESP_LOGE(TAG, "errore in %s:%d", __func__, __LINE__); goto done; } } while (0)
#define HASH(o, ...) do { part_t _p[] = {__VA_ARGS__}; if (!hash_parts(o, _p, sizeof(_p) / sizeof(_p[0]))) goto done; } while (0)

    if (B_len == 0 || B_len > SRP_N_LEN || salt_len == 0) goto done;

    CHK(mbedtls_mpi_read_binary(&N, SRP_N3072, SRP_N_LEN));
    CHK(mbedtls_mpi_lset(&g, 5));
    CHK(mbedtls_mpi_read_binary(&a, priv, 32));
    CHK(mbedtls_mpi_read_binary(&B, B_bytes, B_len));

    // B deve essere diverso da 0 modulo N
    CHK(mbedtls_mpi_mod_mpi(&t, &B, &N));
    if (mbedtls_mpi_cmp_int(&t, 0) == 0) {
        ESP_LOGE(TAG, "chiave pubblica del server non valida");
        goto done;
    }

    // A = g^a mod N
    CHK(mbedtls_mpi_exp_mod(&A, &g, &a, &N, NULL));

    // k = H(N | PAD(g))
    memset(padg, 0, sizeof(padg));
    padg[SRP_N_LEN - 1] = 5;
    HASH(h, {SRP_N3072, SRP_N_LEN}, {padg, SRP_N_LEN});
    CHK(mpi_from_hash(&k, h));

    // u = H(PAD(A) | PAD(B))
    CHK(mbedtls_mpi_write_binary(&A, padA, SRP_N_LEN));
    CHK(mbedtls_mpi_write_binary(&B, padB, SRP_N_LEN));
    HASH(h, {padA, SRP_N_LEN}, {padB, SRP_N_LEN});
    CHK(mpi_from_hash(&u, h));

    // x = H(salt | H(user ":" pin)). Il salt resta com'e' (srptools lo tiene come bytes,
    // gli zeri iniziali non si tolgono; vale solo per gli interi A, B, S e gli hash).
    part_t salt_s = {salt, salt_len};
    HASH(h, {(const uint8_t *)user, ulen}, {(const uint8_t *)":", 1}, {(const uint8_t *)pin, plen});
    HASH(h2, salt_s, {h, SRP_HASH_LEN});
    CHK(mpi_from_hash(&x, h2));

    // v = g^x mod N
    CHK(mbedtls_mpi_exp_mod(&v, &g, &x, &N, NULL));

    // S = (B - k*v) ^ (a + u*x) mod N
    CHK(mbedtls_mpi_mul_mpi(&t, &k, &v));
    CHK(mbedtls_mpi_mod_mpi(&t, &t, &N));
    CHK(mbedtls_mpi_sub_mpi(&t, &B, &t));
    CHK(mbedtls_mpi_mod_mpi(&t, &t, &N));
    CHK(mbedtls_mpi_mul_mpi(&e, &u, &x));
    CHK(mbedtls_mpi_add_mpi(&e, &e, &a));
    CHK(mbedtls_mpi_exp_mod(&S, &t, &e, &N, NULL));

    // K = H(S) con S senza zeri iniziali
    size_t slen = mbedtls_mpi_size(&S);
    CHK(mbedtls_mpi_write_binary(&S, Sb, slen));
    part_t S_s = strip(Sb, slen);
    HASH(out->K, S_s);

    // A e B senza zeri iniziali
    size_t alen = mbedtls_mpi_size(&A);
    CHK(mbedtls_mpi_write_binary(&A, out->A, alen));
    part_t A_s = strip(out->A, alen);
    if (A_s.p != out->A) memmove(out->A, A_s.p, A_s.n);
    out->A_len = A_s.n;
    size_t blen = mbedtls_mpi_size(&B);
    CHK(mbedtls_mpi_write_binary(&B, Bb, blen));
    part_t B_s = strip(Bb, blen);

    // M1 = H( strip(H(N) xor H(g)) | strip(H(user)) | salt | A | B | K )
    HASH(hN, {SRP_N3072, SRP_N_LEN});
    HASH(hg, {&gb, 1});
    for (int i = 0; i < SRP_HASH_LEN; i++) hN[i] ^= hg[i];
    part_t xor_s = strip(hN, SRP_HASH_LEN);
    HASH(hu, {(const uint8_t *)user, ulen});
    part_t hu_s = strip(hu, SRP_HASH_LEN);
    HASH(out->M1, xor_s, hu_s, salt_s, {out->A, out->A_len}, B_s, {out->K, SRP_HASH_LEN});

    // M2 atteso = H(A | M1 | K)
    HASH(out->M2, {out->A, out->A_len}, {out->M1, SRP_HASH_LEN}, {out->K, SRP_HASH_LEN});
    ret = ESP_OK;

done:
    mbedtls_mpi_free(&N); mbedtls_mpi_free(&g); mbedtls_mpi_free(&a); mbedtls_mpi_free(&A);
    mbedtls_mpi_free(&B); mbedtls_mpi_free(&k); mbedtls_mpi_free(&u); mbedtls_mpi_free(&x);
    mbedtls_mpi_free(&v); mbedtls_mpi_free(&t); mbedtls_mpi_free(&S); mbedtls_mpi_free(&e);
    memset(Sb, 0, sizeof(Sb));
    return ret;
}

bool srp_selftest(void)
{
    bool all = true;
    static srp_result_t r;
    for (size_t i = 0; i < sizeof(SRP_VECTORS) / sizeof(SRP_VECTORS[0]); i++) {
        const srp_vector_t *v = &SRP_VECTORS[i];
        int64_t t0 = esp_timer_get_time();
        esp_err_t e = srp_client("Pair-Setup", "3939", v->a, v->salt, v->salt_len, v->B, v->B_len, &r);
        int ms = (int)((esp_timer_get_time() - t0) / 1000);
        bool okA = r.A_len == v->A_len && memcmp(r.A, v->A, v->A_len) == 0;
        bool okM1 = memcmp(r.M1, v->M1, SRP_HASH_LEN) == 0;
        bool okK = memcmp(r.K, v->K, SRP_HASH_LEN) == 0;
        bool okM2 = memcmp(r.M2, v->M2, SRP_HASH_LEN) == 0;
        bool ok = e == ESP_OK && okA && okM1 && okK && okM2;
        ESP_LOGI(TAG, "caso %u (%s): %s  [A %s, M1 %s, K %s, M2 %s] %d ms", (unsigned)i, v->label,
                 ok ? "OK" : "ERRORE", okA ? "ok" : "NO", okM1 ? "ok" : "NO", okK ? "ok" : "NO",
                 okM2 ? "ok" : "NO", ms);
        all = all && ok;
    }
    return all;
}

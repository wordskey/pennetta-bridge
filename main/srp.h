// SPDX-License-Identifier: GPL-3.0-or-later
// SRP-6a lato client per l'abbinamento transient AirPlay.
// Traduzione di srptools (SRPContext + SRPClientSession) con gruppo 3072 bit, g = 5, SHA-512.
// Come srptools, i numeri interi passati a un hash perdono gli zeri iniziali (int_to_bytes).
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

#define SRP_N_LEN 384
#define SRP_HASH_LEN 64

typedef struct {
    uint8_t A[SRP_N_LEN];  // chiave pubblica del client, senza zeri iniziali
    size_t A_len;
    uint8_t M1[SRP_HASH_LEN];  // prova del client
    uint8_t M2[SRP_HASH_LEN];  // prova che ci aspettiamo dal server
    uint8_t K[SRP_HASH_LEN];   // chiave di sessione
} srp_result_t;

// Calcola A, M1, M2 e K. `priv` e' il segreto casuale del client (32 byte).
// `salt` e `B` arrivano dal messaggio M2 del server.
esp_err_t srp_client(const char *user, const char *pin, const uint8_t priv[32],
                     const uint8_t *salt, size_t salt_len, const uint8_t *B, size_t B_len,
                     srp_result_t *out);

// Confronta i vettori generati da srptools con il calcolo in C. Ritorna true se tutti coincidono.
bool srp_selftest(void);

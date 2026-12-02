// SPDX-License-Identifier: GPL-3.0-or-later
// HKDF-SHA512 e ChaCha20-Poly1305 per i canali cifrati AirPlay.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "psa/crypto.h"

// HKDF-SHA512 con salt e info testuali: 32 byte, come hkdf() di homepod_ref.py.
bool crypto_hkdf32(const uint8_t *secret, size_t secret_len, const char *salt, const char *info,
                   uint8_t out[32]);

// Importa una chiave ChaCha20-Poly1305 da 32 byte. Va liberata con psa_destroy_key().
bool crypto_aead_import(const uint8_t key[32], psa_key_id_t *id);

// Nonce da 12 byte: 4 zeri + contatore a 8 byte little-endian.
void crypto_nonce(uint8_t nonce[12], uint64_t counter);

// Cifra: out = testo cifrato + tag da 16 byte (n + 16 byte).
bool crypto_aead_encrypt(psa_key_id_t key, const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                         const uint8_t *in, size_t n, uint8_t *out);
// Decifra: `in` = testo cifrato + tag (n + 16 byte), out = n byte. false se il tag non torna.
bool crypto_aead_decrypt(psa_key_id_t key, const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                         const uint8_t *in, size_t n, uint8_t *out);

bool crypto_selftest(void);

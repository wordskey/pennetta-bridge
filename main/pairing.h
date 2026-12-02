// SPDX-License-Identifier: GPL-3.0-or-later
// Abbinamento "transient" con l'HomePod: traduzione di pair_transient() di homepod_ref.py.
#pragma once
#include "esp_err.h"
#include <stdint.h>

#define PAIRING_KEY_LEN 64

// Esegue /pair-pin-start e /pair-setup (M1..M4) su un socket TCP gia' connesso alla
// porta 7000 dell'HomePod. In `key` mette la chiave di sessione SRP (64 byte).
esp_err_t pairing_transient(int sock, uint8_t key[PAIRING_KEY_LEN]);

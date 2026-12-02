// SPDX-License-Identifier: GPL-3.0-or-later
// Canale TCP HTTP/RTSP, in chiaro o cifrato (HAP): traduzione della classe Channel di homepod_ref.py.
// Dopo chan_enable() ogni frame e' [lunghezza 2 byte LE][dati cifrati][tag 16 byte], max 1024 byte di dati.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "psa/crypto.h"

#define CHAN_FRAME_MAX 1024
#define CHAN_RX_MAX 6144

typedef struct {
    int sock;
    bool enc;
    psa_key_id_t sk, rk;  // chiavi di invio e ricezione
    uint64_t sn, rn;      // contatori dei frame
    uint8_t rx[CHAN_RX_MAX];
    size_t rxlen;
    uint8_t ct[CHAN_FRAME_MAX + 16];
} chan_t;

void chan_init(chan_t *c, int sock);
bool chan_enable(chan_t *c, const uint8_t send_key[32], const uint8_t recv_key[32]);
void chan_free(chan_t *c);  // distrugge le chiavi (non chiude il socket)

bool chan_send(chan_t *c, const uint8_t *d, size_t n);

#define CHAN_OK 0
#define CHAN_ERR -1
#define CHAN_TIMEOUT -2

// Legge un messaggio HTTP/RTSP completo: prima riga, valore di CSeq (se c'e', altrimenti "0") e corpo.
int chan_read_msg(chan_t *c, char *first, size_t first_cap, char *cseq, size_t cseq_cap, uint8_t *body,
                  size_t body_cap, size_t *body_len);

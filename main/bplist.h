// SPDX-License-Identifier: GPL-3.0-or-later
// bplist.h - lettura minimale di plist binarie Apple (bplist00)
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    const uint8_t *b;
    size_t n;
    int osz, rsz;
    uint64_t nobj, top, otab;
} bplist_t;

bool bplist_open(bplist_t *p, const uint8_t *buf, size_t len);
// Leggono una chiave del dizionario principale.
bool bplist_get_str(bplist_t *p, const char *key, char *out, size_t outlen);
bool bplist_get_int(bplist_t *p, const char *key, int64_t *out);
// Legge un intero dal primo elemento dell'array "streams".
bool bplist_get_stream_int(bplist_t *p, const char *key, int64_t *out);

// ---- Scrittura di plist binarie (per SETUP) ----
// Ogni funzione aggiunge un oggetto e ne ritorna l'indice (-1 in errore); i contenitori
// (array e dizionari) si costruiscono dopo i loro elementi. Riferimenti da 2 byte, offset da 4.
#define BPW_MAX_OBJECTS 96
typedef struct {
    uint8_t *buf;
    size_t len, cap;
    uint32_t off[BPW_MAX_OBJECTS];
    int n;
    bool err;
} bpw_t;

void bpw_init(bpw_t *w, uint8_t *buf, size_t cap);
int bpw_bool(bpw_t *w, bool v);
int bpw_int(bpw_t *w, int64_t v);
int bpw_str(bpw_t *w, const char *s);
int bpw_data(bpw_t *w, const uint8_t *d, size_t n);
int bpw_array(bpw_t *w, const int *items, int n);
int bpw_dict(bpw_t *w, const int *keys, const int *vals, int n);
// Chiude la plist con `top` come oggetto principale. Ritorna la lunghezza totale, 0 in errore.
size_t bpw_finish(bpw_t *w, int top);

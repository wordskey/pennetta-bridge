// SPDX-License-Identifier: GPL-3.0-or-later
// bplist.c - lettura minimale di plist binarie Apple (bplist00).
// Basta per le risposte dell'HomePod: GET /info e SETUP.
#include "bplist.h"
#include <string.h>

static uint64_t be(const uint8_t *p, int sz)
{
    uint64_t v = 0;
    for (int i = 0; i < sz; i++) v = (v << 8) | p[i];
    return v;
}

bool bplist_open(bplist_t *p, const uint8_t *b, size_t n)
{
    if (n < 40 || memcmp(b, "bplist00", 8) != 0) return false;
    const uint8_t *t = b + n - 32;
    p->b = b;
    p->n = n;
    p->osz = t[6];
    p->rsz = t[7];
    p->nobj = be(t + 8, 8);
    p->top = be(t + 16, 8);
    p->otab = be(t + 24, 8);
    if (p->osz < 1 || p->osz > 8 || p->rsz < 1 || p->rsz > 8) return false;
    if (p->otab > n || p->nobj > (n - p->otab) / p->osz) return false;
    return true;
}

static const uint8_t *obj(bplist_t *p, uint64_t idx)
{
    if (idx >= p->nobj) return NULL;
    uint64_t off = be(p->b + p->otab + idx * p->osz, p->osz);
    return off < p->n - 32 ? p->b + off : NULL;
}

// Restituisce l'inizio del contenuto e il conteggio (byte, caratteri o elementi).
static const uint8_t *content(bplist_t *p, const uint8_t *o, uint64_t *len)
{
    int low = o[0] & 0x0F;
    if (low != 0x0F) {
        *len = low;
        return o + 1;
    }
    if ((o[1] >> 4) != 0x1) return NULL;
    int isz = 1 << (o[1] & 0x0F);
    if (isz > 8 || o + 2 + isz > p->b + p->n) return NULL;
    *len = be(o + 2, isz);
    return o + 2 + isz;
}

static const uint8_t *dict_get_in(bplist_t *p, const uint8_t *d, const char *key)
{
    if (!d || (d[0] >> 4) != 0xD) return NULL;
    uint64_t cnt;
    const uint8_t *refs = content(p, d, &cnt);
    if (!refs || refs + 2 * cnt * p->rsz > p->b + p->n) return NULL;
    size_t klen = strlen(key);
    for (uint64_t i = 0; i < cnt; i++) {
        const uint8_t *k = obj(p, be(refs + i * p->rsz, p->rsz));
        if (!k || (k[0] >> 4) != 0x5) continue;
        uint64_t l;
        const uint8_t *s = content(p, k, &l);
        if (s && l == klen && s + l <= p->b + p->n && memcmp(s, key, klen) == 0)
            return obj(p, be(refs + (cnt + i) * p->rsz, p->rsz));
    }
    return NULL;
}

static const uint8_t *dict_get(bplist_t *p, const char *key)
{
    return dict_get_in(p, obj(p, p->top), key);
}

static bool int_of(bplist_t *p, const uint8_t *o, int64_t *out)
{
    if (!o || (o[0] >> 4) != 0x1) return false;
    int sz = 1 << (o[0] & 0x0F);
    if (sz > 8 || o + 1 + sz > p->b + p->n) return false;
    *out = (int64_t)be(o + 1, sz);
    return true;
}

bool bplist_get_stream_int(bplist_t *p, const char *key, int64_t *out)
{
    const uint8_t *arr = dict_get(p, "streams");
    if (!arr || (arr[0] >> 4) != 0xA) return false;
    uint64_t cnt;
    const uint8_t *refs = content(p, arr, &cnt);
    if (!refs || cnt < 1 || refs + cnt * p->rsz > p->b + p->n) return false;
    return int_of(p, dict_get_in(p, obj(p, be(refs, p->rsz)), key), out);
}

bool bplist_get_str(bplist_t *p, const char *key, char *out, size_t outlen)
{
    const uint8_t *o = dict_get(p, key);
    if (!o || outlen == 0) return false;
    uint64_t l;
    const uint8_t *s = content(p, o, &l);
    if (!s) return false;
    size_t w = 0;
    if ((o[0] >> 4) == 0x5) {  // ASCII
        if (s + l > p->b + p->n) return false;
        for (uint64_t i = 0; i < l && w + 1 < outlen; i++) out[w++] = (char)s[i];
    } else if ((o[0] >> 4) == 0x6) {  // UTF-16: teniamo solo i caratteri ASCII
        if (s + 2 * l > p->b + p->n) return false;
        for (uint64_t i = 0; i < l && w + 1 < outlen; i++)
            out[w++] = s[2 * i] == 0 && s[2 * i + 1] < 0x80 ? (char)s[2 * i + 1] : '?';
    } else {
        return false;
    }
    out[w] = 0;
    return true;
}

bool bplist_get_int(bplist_t *p, const char *key, int64_t *out)
{
    const uint8_t *o = dict_get(p, key);
    if (!o || (o[0] >> 4) != 0x1) return false;
    int sz = 1 << (o[0] & 0x0F);
    if (sz > 8 || o + 1 + sz > p->b + p->n) return false;
    *out = (int64_t)be(o + 1, sz);
    return true;
}

// ------------------------------------------------------------ scrittura ----

static void put(bpw_t *w, const void *d, size_t n)
{
    if (w->len + n > w->cap) {
        w->err = true;
        return;
    }
    memcpy(w->buf + w->len, d, n);
    w->len += n;
}

static void put_be(bpw_t *w, uint64_t v, int sz)
{
    uint8_t t[8];
    for (int i = 0; i < sz; i++) t[i] = (uint8_t)(v >> (8 * (sz - 1 - i)));
    put(w, t, sz);
}

void bpw_init(bpw_t *w, uint8_t *buf, size_t cap)
{
    memset(w, 0, sizeof(*w));
    w->buf = buf;
    w->cap = cap;
    put(w, "bplist00", 8);
}

static int begin(bpw_t *w)
{
    if (w->n >= BPW_MAX_OBJECTS) {
        w->err = true;
        return -1;
    }
    w->off[w->n] = (uint32_t)w->len;
    return w->n++;
}

static int ilog(uint64_t v)  // numero di byte (1, 2, 4, 8) come potenza di due
{
    return v < 0x100 ? 0 : v < 0x10000 ? 1 : v < 0x100000000ULL ? 2 : 3;
}

// Marker con conteggio: i valori da 15 in su usano un intero dopo il marker.
static void marker(bpw_t *w, uint8_t high, uint64_t n)
{
    if (n < 15) {
        uint8_t m = (uint8_t)(high | n);
        put(w, &m, 1);
    } else {
        uint8_t m = high | 0x0F, im = (uint8_t)(0x10 | ilog(n));
        put(w, &m, 1);
        put(w, &im, 1);
        put_be(w, n, 1 << ilog(n));
    }
}

int bpw_bool(bpw_t *w, bool v)
{
    int i = begin(w);
    uint8_t m = v ? 0x09 : 0x08;
    put(w, &m, 1);
    return i;
}

int bpw_int(bpw_t *w, int64_t v)
{
    int i = begin(w);
    int l = v < 0 ? 3 : ilog((uint64_t)v);
    uint8_t m = (uint8_t)(0x10 | l);
    put(w, &m, 1);
    put_be(w, (uint64_t)v, 1 << l);
    return i;
}

int bpw_str(bpw_t *w, const char *s)
{
    int i = begin(w);
    size_t n = strlen(s);
    marker(w, 0x50, n);
    put(w, s, n);
    return i;
}

int bpw_data(bpw_t *w, const uint8_t *d, size_t n)
{
    int i = begin(w);
    marker(w, 0x40, n);
    put(w, d, n);
    return i;
}

int bpw_array(bpw_t *w, const int *items, int n)
{
    int i = begin(w);
    marker(w, 0xA0, n);
    for (int k = 0; k < n; k++) put_be(w, (uint64_t)items[k], 2);
    return i;
}

int bpw_dict(bpw_t *w, const int *keys, const int *vals, int n)
{
    int i = begin(w);
    marker(w, 0xD0, n);
    for (int k = 0; k < n; k++) put_be(w, (uint64_t)keys[k], 2);
    for (int k = 0; k < n; k++) put_be(w, (uint64_t)vals[k], 2);
    return i;
}

size_t bpw_finish(bpw_t *w, int top)
{
    if (w->err || top < 0) return 0;
    uint32_t table = (uint32_t)w->len;
    for (int k = 0; k < w->n; k++) put_be(w, w->off[k], 4);
    uint8_t zeros[6] = {0};
    put(w, zeros, 6);
    put_be(w, 4, 1);  // dimensione degli offset
    put_be(w, 2, 1);  // dimensione dei riferimenti
    put_be(w, (uint64_t)w->n, 8);
    put_be(w, (uint64_t)top, 8);
    put_be(w, table, 8);
    return w->err ? 0 : w->len;
}

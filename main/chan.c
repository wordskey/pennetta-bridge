// SPDX-License-Identifier: GPL-3.0-or-later
#include "chan.h"
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "crypto.h"
#include "esp_log.h"
#include "lwip/sockets.h"

static const char *TAG = "chan";

void chan_init(chan_t *c, int sock)
{
    memset(c, 0, sizeof(*c));
    c->sock = sock;
}

bool chan_enable(chan_t *c, const uint8_t send_key[32], const uint8_t recv_key[32])
{
    if (!crypto_aead_import(send_key, &c->sk)) return false;
    if (!crypto_aead_import(recv_key, &c->rk)) {
        psa_destroy_key(c->sk);
        return false;
    }
    c->enc = true;
    c->sn = c->rn = 0;
    return true;
}

void chan_free(chan_t *c)
{
    if (c->enc) {
        psa_destroy_key(c->sk);
        psa_destroy_key(c->rk);
        c->enc = false;
    }
}

static bool send_all(int sock, const uint8_t *d, size_t n)
{
    while (n) {
        int r = send(sock, d, n, 0);
        if (r <= 0) return false;
        d += r;
        n -= r;
    }
    return true;
}

bool chan_send(chan_t *c, const uint8_t *d, size_t n)
{
    if (!c->enc) return send_all(c->sock, d, n);
    uint8_t frame[2 + CHAN_FRAME_MAX + 16], nonce[12];
    for (size_t off = 0; off < n; off += CHAN_FRAME_MAX) {
        size_t len = n - off > CHAN_FRAME_MAX ? CHAN_FRAME_MAX : n - off;
        frame[0] = (uint8_t)len;
        frame[1] = (uint8_t)(len >> 8);
        crypto_nonce(nonce, c->sn++);
        if (!crypto_aead_encrypt(c->sk, nonce, frame, 2, d + off, len, frame + 2)) return false;
        if (!send_all(c->sock, frame, 2 + len + 16)) return false;
    }
    return true;
}

// Legge esattamente n byte.
static int read_exact(int sock, uint8_t *p, size_t n)
{
    while (n) {
        int r = recv(sock, p, n, 0);
        if (r == 0) return CHAN_ERR;
        if (r < 0) return (errno == EAGAIN || errno == EWOULDBLOCK) ? CHAN_TIMEOUT : CHAN_ERR;
        p += r;
        n -= r;
    }
    return CHAN_OK;
}

// Aggiunge a rx altri dati in chiaro (un frame decifrato, oppure quello che arriva dal socket).
static int fill(chan_t *c)
{
    if (!c->enc) {
        if (c->rxlen >= CHAN_RX_MAX) return CHAN_ERR;
        int r = recv(c->sock, c->rx + c->rxlen, CHAN_RX_MAX - c->rxlen, 0);
        if (r == 0) return CHAN_ERR;
        if (r < 0) return (errno == EAGAIN || errno == EWOULDBLOCK) ? CHAN_TIMEOUT : CHAN_ERR;
        c->rxlen += r;
        return CHAN_OK;
    }
    uint8_t aad[2], nonce[12];
    int e = read_exact(c->sock, aad, 2);
    if (e != CHAN_OK) return e;
    size_t len = aad[0] | (aad[1] << 8);
    if (len > CHAN_FRAME_MAX || c->rxlen + len > CHAN_RX_MAX) {
        ESP_LOGE(TAG, "frame troppo grande (%u byte)", (unsigned)len);
        return CHAN_ERR;
    }
    if ((e = read_exact(c->sock, c->ct, len + 16)) != CHAN_OK) return e == CHAN_TIMEOUT ? CHAN_ERR : e;
    crypto_nonce(nonce, c->rn);
    if (!crypto_aead_decrypt(c->rk, nonce, aad, 2, c->ct, len, c->rx + c->rxlen)) {
        ESP_LOGE(TAG, "frame %llu: tag non valido", (unsigned long long)c->rn);
        return CHAN_ERR;
    }
    c->rn++;
    c->rxlen += len;
    return CHAN_OK;
}

static int find_end(const uint8_t *b, size_t n)
{
    for (size_t i = 0; i + 3 < n; i++)
        if (b[i] == '\r' && b[i + 1] == '\n' && b[i + 2] == '\r' && b[i + 3] == '\n') return (int)(i + 4);
    return -1;
}

int chan_read_msg(chan_t *c, char *first, size_t first_cap, char *cseq, size_t cseq_cap, uint8_t *body,
                  size_t body_cap, size_t *body_len)
{
    int hdr, e;
    while ((hdr = find_end(c->rx, c->rxlen)) < 0)
        if ((e = fill(c)) != CHAN_OK) return e;

    // Prima riga, CSeq e Content-Length dalle intestazioni
    size_t fl = 0;
    while (fl < (size_t)hdr && c->rx[fl] != '\r') fl++;
    snprintf(first, first_cap, "%.*s", (int)fl, (const char *)c->rx);
    long clen = 0;
    if (cseq && cseq_cap) snprintf(cseq, cseq_cap, "0");
    for (size_t i = fl + 2; i < (size_t)hdr;) {
        size_t j = i;
        while (j < (size_t)hdr && c->rx[j] != '\r') j++;
        char line[160];
        size_t ll = j - i < sizeof(line) - 1 ? j - i : sizeof(line) - 1;
        for (size_t k = 0; k < ll; k++) line[k] = (char)tolower(c->rx[i + k]);
        line[ll] = 0;
        if (strncmp(line, "content-length:", 15) == 0) clen = strtol(line + 15, NULL, 10);
        if (cseq && cseq_cap && strncmp(line, "cseq:", 5) == 0) {
            const char *v = line + 5;
            while (*v == ' ') v++;
            snprintf(cseq, cseq_cap, "%s", v);
        }
        i = j + 2;
    }
    if (clen < 0 || (size_t)clen > body_cap || (size_t)hdr + clen > CHAN_RX_MAX) {
        ESP_LOGE(TAG, "messaggio troppo grande: \"%s\", corpo %ld byte (max %u)", first, clen, (unsigned)body_cap);
        return CHAN_ERR;
    }
    while (c->rxlen < (size_t)hdr + clen)
        if ((e = fill(c)) != CHAN_OK) return e == CHAN_TIMEOUT ? CHAN_ERR : e;

    if (body_len) *body_len = (size_t)clen;
    if (clen) memcpy(body, c->rx + hdr, clen);
    c->rxlen -= hdr + clen;
    memmove(c->rx, c->rx + hdr + clen, c->rxlen);
    return CHAN_OK;
}

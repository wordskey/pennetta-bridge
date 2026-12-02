// SPDX-License-Identifier: GPL-3.0-or-later
#include "pairing.h"
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "lwip/sockets.h"
#include "srp.h"

static const char *TAG = "pairing";

#define TLV_METHOD 0x00
#define TLV_SALT 0x02
#define TLV_PUBKEY 0x03
#define TLV_PROOF 0x04
#define TLV_STATE 0x06
#define TLV_ERROR 0x07
#define TLV_FLAGS 0x13

#define RESP_MAX 2048

// ---------------------------------------------------------------- TLV8 ----

// Aggiunge un elemento; i valori oltre 255 byte vengono spezzati in piu' frammenti.
static bool tlv_put(uint8_t *buf, size_t cap, size_t *len, uint8_t type, const uint8_t *v, size_t n)
{
    size_t off = 0;
    do {
        size_t c = n - off > 255 ? 255 : n - off;
        if (*len + 2 + c > cap) return false;
        buf[(*len)++] = type;
        buf[(*len)++] = (uint8_t)c;
        if (c) memcpy(buf + *len, v + off, c);
        *len += c;
        off += c;
    } while (off < n);
    return true;
}

// Cerca `type` e concatena i frammenti consecutivi dello stesso tipo. Ritorna la lunghezza, -1 se manca.
static int tlv_get(const uint8_t *d, size_t n, uint8_t type, uint8_t *out, size_t cap)
{
    int total = -1;
    for (size_t i = 0; i + 2 <= n;) {
        uint8_t t = d[i], l = d[i + 1];
        if (i + 2 + l > n) break;
        if (t == type) {
            if (total < 0) total = 0;
            if ((size_t)total + l > cap) return -1;
            memcpy(out + total, d + i + 2, l);
            total += l;
        } else if (total >= 0) {
            break;  // finiti i frammenti consecutivi
        }
        i += 2 + l;
    }
    return total;
}

// ---------------------------------------------------------------- HTTP ----

static int find_header_end(const uint8_t *b, size_t n)
{
    for (size_t i = 0; i + 3 < n; i++)
        if (b[i] == '\r' && b[i + 1] == '\n' && b[i + 2] == '\r' && b[i + 3] == '\n') return (int)(i + 4);
    return -1;
}

static long content_length(const uint8_t *b, int hdr_len)
{
    char h[1024];
    int n = hdr_len < (int)sizeof(h) - 1 ? hdr_len : (int)sizeof(h) - 1;
    for (int i = 0; i < n; i++) h[i] = (char)tolower(b[i]);
    h[n] = 0;
    char *p = strstr(h, "content-length:");
    return p ? strtol(p + 15, NULL, 10) : 0;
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

// POST con X-Apple-HKP: 4. Mette il corpo della risposta in `resp`. Ritorna la sua lunghezza, -1 in errore.
static int http_post(int sock, const char *path, const uint8_t *body, size_t blen, uint8_t *resp, size_t cap)
{
    char head[256];
    int hl = snprintf(head, sizeof(head),
                      "POST %s HTTP/1.1\r\n"
                      "User-Agent: AirPlay/320.20\r\n"
                      "Connection: keep-alive\r\n"
                      "X-Apple-HKP: 4\r\n"
                      "Content-Type: application/octet-stream\r\n"
                      "Content-Length: %u\r\n\r\n",
                      path, (unsigned)blen);
    if (!send_all(sock, (uint8_t *)head, hl) || (blen && !send_all(sock, body, blen))) {
        ESP_LOGE(TAG, "%s: invio fallito (errno %d)", path, errno);
        return -1;
    }

    static uint8_t buf[RESP_MAX + 1024];
    size_t got = 0;
    int hdr = -1;
    long clen = 0;
    while (got < sizeof(buf)) {
        int r = recv(sock, buf + got, sizeof(buf) - got, 0);
        if (r <= 0) break;
        got += r;
        if (hdr < 0 && (hdr = find_header_end(buf, got)) >= 0) clen = content_length(buf, hdr);
        if (hdr >= 0 && got >= (size_t)hdr + clen) break;
    }
    if (hdr < 0 || got < (size_t)hdr + clen) {
        ESP_LOGE(TAG, "%s: risposta incompleta (%u byte)", path, (unsigned)got);
        return -1;
    }
    if (strncmp((char *)buf, "HTTP/1.1 200", 12) != 0) {
        char st[64] = {0};
        for (int i = 0; i < 63 && i < hdr && buf[i] != '\r'; i++) st[i] = (char)buf[i];
        ESP_LOGE(TAG, "%s rifiutato: %s", path, st);
        return -1;
    }
    if ((size_t)clen > cap) return -1;
    memcpy(resp, buf + hdr, clen);
    return (int)clen;
}

// --------------------------------------------------------- abbinamento ----

esp_err_t pairing_transient(int sock, uint8_t key[PAIRING_KEY_LEN])
{
    static uint8_t resp[RESP_MAX], req[640];
    uint8_t salt[64], server_pub[SRP_N_LEN + 16], proof4[SRP_HASH_LEN + 16];
    static srp_result_t r;
    size_t n;
    int rl;

    if (http_post(sock, "/pair-pin-start", NULL, 0, resp, sizeof(resp)) < 0) return ESP_FAIL;

    // M1: metodo 0, stato 1, flag 0x10 = transient
    n = 0;
    tlv_put(req, sizeof(req), &n, TLV_METHOD, (const uint8_t[]){0}, 1);
    tlv_put(req, sizeof(req), &n, TLV_STATE, (const uint8_t[]){1}, 1);
    tlv_put(req, sizeof(req), &n, TLV_FLAGS, (const uint8_t[]){0x10}, 1);
    rl = http_post(sock, "/pair-setup", req, n, resp, sizeof(resp));
    if (rl < 0) return ESP_FAIL;

    uint8_t err[4];
    if (tlv_get(resp, rl, TLV_ERROR, err, sizeof(err)) >= 0) {
        ESP_LOGE(TAG, "pair-setup M2: errore %02x", err[0]);
        return ESP_FAIL;
    }
    int salt_len = tlv_get(resp, rl, TLV_SALT, salt, sizeof(salt));
    int pub_len = tlv_get(resp, rl, TLV_PUBKEY, server_pub, sizeof(server_pub));
    if (salt_len <= 0 || pub_len <= 0 || pub_len > SRP_N_LEN) {
        ESP_LOGE(TAG, "M2 non valido (salt %d, chiave %d)", salt_len, pub_len);
        return ESP_FAIL;
    }
    ESP_LOGI(TAG, "M2 ricevuto: salt %d byte, chiave pubblica %d byte", salt_len, pub_len);

    uint8_t priv[32];
    esp_fill_random(priv, sizeof(priv));
    int64_t t0 = esp_timer_get_time();
    esp_err_t e = srp_client("Pair-Setup", "3939", priv, salt, salt_len, server_pub, pub_len, &r);
    memset(priv, 0, sizeof(priv));
    if (e != ESP_OK) return e;
    ESP_LOGI(TAG, "calcolo SRP fatto in %d ms", (int)((esp_timer_get_time() - t0) / 1000));

    // M3: stato 3, chiave pubblica A, prova M1
    n = 0;
    tlv_put(req, sizeof(req), &n, TLV_STATE, (const uint8_t[]){3}, 1);
    tlv_put(req, sizeof(req), &n, TLV_PUBKEY, r.A, r.A_len);
    if (!tlv_put(req, sizeof(req), &n, TLV_PROOF, r.M1, SRP_HASH_LEN)) return ESP_FAIL;
    rl = http_post(sock, "/pair-setup", req, n, resp, sizeof(resp));
    if (rl < 0) return ESP_FAIL;

    if (tlv_get(resp, rl, TLV_ERROR, err, sizeof(err)) >= 0) {
        ESP_LOGE(TAG, "pair-setup M4: errore %02x (PIN o calcolo SRP errato)", err[0]);
        return ESP_FAIL;
    }
    int pl = tlv_get(resp, rl, TLV_PROOF, proof4, sizeof(proof4));
    if (pl != SRP_HASH_LEN || memcmp(proof4, r.M2, SRP_HASH_LEN) != 0)
        ESP_LOGW(TAG, "ATTENZIONE: la prova dell'HomePod non coincide, provo comunque");
    else
        ESP_LOGI(TAG, "la prova dell'HomePod (M2) coincide");

    memcpy(key, r.K, PAIRING_KEY_LEN);
    memset(&r, 0, sizeof(r));
    return ESP_OK;
}

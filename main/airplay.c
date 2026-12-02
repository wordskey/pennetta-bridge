// SPDX-License-Identifier: GPL-3.0-or-later
#include "airplay.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "bplist.h"
#include "crypto.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_random.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/inet.h"
#include "lwip/sockets.h"
#include "pairing.h"
#include "timing.h"

static const char *TAG = "airplay";

static int tcp_connect(const char *ip, int port, int timeout_s)
{
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
    inet_pton(AF_INET, ip, &a.sin_addr);
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return -1;
    struct timeval tv = {.tv_sec = timeout_s};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (connect(s, (struct sockaddr *)&a, sizeof(a)) != 0) {
        ESP_LOGE(TAG, "connessione a %s:%d fallita (errno %d)", ip, port, errno);
        close(s);
        return -1;
    }
    return s;
}

esp_err_t airplay_rtsp(airplay_t *s, const char *method, const char *uri, const uint8_t *body, size_t blen,
                       const char *content_type, const char *extra, uint8_t *resp, size_t resp_cap,
                       size_t *resp_len)
{
    static uint8_t msg[1536];
    int n = snprintf((char *)msg, sizeof(msg),
                     "%s %s RTSP/1.0\r\n"
                     "User-Agent: AirPlay/550.10\r\n"
                     "CSeq: %d\r\n"
                     "DACP-ID: %s\r\n"
                     "Active-Remote: %s\r\n"
                     "Client-Instance: %s\r\n",
                     method, uri ? uri : s->url, s->cseq++, s->dacp, s->active_remote, s->dacp);
    if (content_type) n += snprintf((char *)msg + n, sizeof(msg) - n, "Content-Type: %s\r\n", content_type);
    if (extra) n += snprintf((char *)msg + n, sizeof(msg) - n, "%s", extra);
    n += snprintf((char *)msg + n, sizeof(msg) - n, "Content-Length: %u\r\n\r\n", (unsigned)blen);
    if (n < 0 || (size_t)n + blen > sizeof(msg)) return ESP_ERR_NO_MEM;
    if (blen) memcpy(msg + n, body, blen);
    if (!chan_send(s->ctl, msg, n + blen)) {
        ESP_LOGE(TAG, "%s: invio fallito", method);
        return ESP_FAIL;
    }

    char first[96];
    size_t rl = 0;
    if (chan_read_msg(s->ctl, first, sizeof(first), NULL, 0, resp, resp_cap, &rl) != CHAN_OK) {
        ESP_LOGE(TAG, "%s: nessuna risposta valida", method);
        return ESP_FAIL;
    }
    if (!strstr(first, " 200")) {
        ESP_LOGE(TAG, "%s rifiutato: %s", method, first);
        return ESP_FAIL;
    }
    if (resp_len) *resp_len = rl;
    return ESP_OK;
}

// ------------------------------------------------------- canale event ----

static void event_task(void *arg)
{
    airplay_t *s = arg;
    static uint8_t body[4096];
    while (s->evt_run) {
        char first[96], cseq[16];
        size_t bl;
        int r = chan_read_msg(s->evt, first, sizeof(first), cseq, sizeof(cseq), body, sizeof(body), &bl);
        if (r == CHAN_TIMEOUT) continue;
        if (r != CHAN_OK) {
            if (s->evt_run) ESP_LOGW(TAG, "canale event chiuso (errno %d, esito %d)", errno, r);
            break;
        }
        s->evt_count++;
        ESP_LOGI(TAG, "event: %s (%u byte)", first, (unsigned)bl);
        char reply[160];
        int n = snprintf(reply, sizeof(reply),
                         "RTSP/1.0 200 OK\r\nContent-Length: 0\r\nAudio-Latency: 0\r\nCSeq: %s\r\n\r\n", cseq);
        if (!chan_send(s->evt, (uint8_t *)reply, n)) break;
    }
    s->evt_done = true;
    vTaskDelete(NULL);
}

// ------------------------------------------------------------ sessione ----

static void make_uuid(char out[37])
{
    uint8_t u[16];
    esp_fill_random(u, sizeof(u));
    u[6] = (u[6] & 0x0F) | 0x40;
    u[8] = (u[8] & 0x3F) | 0x80;
    snprintf(out, 37, "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X", u[0], u[1], u[2],
             u[3], u[4], u[5], u[6], u[7], u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
}

static esp_err_t setup_session(airplay_t *s)
{
    static uint8_t buf[1024], resp[1024];
    uint8_t mac[6];
    char macs[18], uuid[37];
    esp_read_mac(mac, ESP_MAC_WIFI_STA);
    snprintf(macs, sizeof(macs), "%02X:%02X:%02X:%02X:%02X:%02X", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    make_uuid(uuid);

    bpw_t w;
    bpw_init(&w, buf, sizeof(buf));
    int keys[20], vals[20], n = 0;
#define ADD(k, v) do { keys[n] = bpw_str(&w, k); vals[n] = (v); n++; } while (0)
    ADD("deviceID", bpw_str(&w, macs));
    ADD("groupContainsGroupLeader", bpw_bool(&w, false));
    ADD("isMultiSelectAirPlay", bpw_bool(&w, true));
    ADD("macAddress", bpw_str(&w, macs));
    ADD("model", bpw_str(&w, "iPhone14,3"));
    ADD("name", bpw_str(&w, "pennetta"));
    ADD("osBuildVersion", bpw_str(&w, "20F66"));
    ADD("osName", bpw_str(&w, "iPhone OS"));
    ADD("osVersion", bpw_str(&w, "16.5"));
    ADD("senderSupportsRelay", bpw_bool(&w, false));
    ADD("sessionUUID", bpw_str(&w, uuid));
    ADD("sourceVersion", bpw_str(&w, "690.7.1"));
    ADD("statsCollectionEnabled", bpw_bool(&w, false));
    ADD("timingPort", bpw_int(&w, s->timing_port));
    ADD("timingProtocol", bpw_str(&w, "NTP"));
#undef ADD
    size_t len = bpw_finish(&w, bpw_dict(&w, keys, vals, n));
    if (!len) return ESP_ERR_NO_MEM;

    size_t rl = 0;
    esp_err_t e = airplay_rtsp(s, "SETUP", NULL, buf, len, "application/x-apple-binary-plist", NULL, resp, sizeof(resp), &rl);
    if (e != ESP_OK) return e;
    bplist_t p;
    int64_t port = 0;
    if (!bplist_open(&p, resp, rl) || !bplist_get_int(&p, "eventPort", &port) || port <= 0 || port > 65535) {
        ESP_LOGE(TAG, "risposta al SETUP senza eventPort");
        return ESP_FAIL;
    }
    s->event_port = (int)port;
    ESP_LOGI(TAG, "sessione aperta: eventPort %d, timingPort nostro %d", s->event_port, s->timing_port);
    return ESP_OK;
}

esp_err_t airplay_open(airplay_t *s, const char *ip)
{
    memset(s, 0, sizeof(*s));
    s->ctl_sock = s->evt_sock = s->data_sock = s->ctrl_sock = -1;
    snprintf(s->ip, sizeof(s->ip), "%s", ip);
    uint64_t r64 = ((uint64_t)esp_random() << 32) | esp_random();
    snprintf(s->dacp, sizeof(s->dacp), "%016llX", (unsigned long long)r64);
    snprintf(s->active_remote, sizeof(s->active_remote), "%u", (unsigned)(esp_random() % 0xFFFFFFF0u + 1));
    s->session_id = esp_random() % 0x7FFFFFF0u + 1;

    s->ctl = calloc(1, sizeof(chan_t));
    s->evt = calloc(1, sizeof(chan_t));
    if (!s->ctl || !s->evt) goto fail;

    s->ctl_sock = tcp_connect(ip, 7000, 10);
    if (s->ctl_sock < 0) goto fail;
    struct sockaddr_in me;
    socklen_t ml = sizeof(me);
    getsockname(s->ctl_sock, (struct sockaddr *)&me, &ml);
    char myip[16];
    inet_ntop(AF_INET, &me.sin_addr, myip, sizeof(myip));
    snprintf(s->url, sizeof(s->url), "rtsp://%s/%u", myip, (unsigned)s->session_id);

    // Passo 2: abbinamento (in chiaro)
    if (pairing_transient(s->ctl_sock, s->shared) != ESP_OK) goto fail;

    // Passo 3a: canale di controllo cifrato
    uint8_t wk[32], rk[32];
    if (!crypto_hkdf32(s->shared, 64, "Control-Salt", "Control-Write-Encryption-Key", wk) ||
        !crypto_hkdf32(s->shared, 64, "Control-Salt", "Control-Read-Encryption-Key", rk))
        goto fail;
    chan_init(s->ctl, s->ctl_sock);
    if (!chan_enable(s->ctl, wk, rk)) goto fail;
    memset(wk, 0, sizeof(wk));
    memset(rk, 0, sizeof(rk));
    ESP_LOGI(TAG, "canale di controllo cifrato");

    // Passo 3b: SETUP della sessione (serve prima il server timing)
    s->timing_port = timing_start();
    if (!s->timing_port) goto fail;
    if (setup_session(s) != ESP_OK) goto fail;

    // Passo 3c: canale event, cifrato con le chiavi "Events-*" (ruoli invertiti rispetto al controllo)
    s->evt_sock = tcp_connect(ip, s->event_port, 2);
    if (s->evt_sock < 0) goto fail;
    if (!crypto_hkdf32(s->shared, 64, "Events-Salt", "Events-Read-Encryption-Key", wk) ||
        !crypto_hkdf32(s->shared, 64, "Events-Salt", "Events-Write-Encryption-Key", rk))
        goto fail;
    chan_init(s->evt, s->evt_sock);
    if (!chan_enable(s->evt, wk, rk)) goto fail;
    memset(wk, 0, sizeof(wk));
    memset(rk, 0, sizeof(rk));
    s->evt_run = true;
    if (xTaskCreate(event_task, "event", 6144, s, 5, NULL) != pdPASS) {
        s->evt_run = false;
        goto fail;
    }
    ESP_LOGI(TAG, "canale event collegato (porta %d)", s->event_port);
    return ESP_OK;

fail:
    airplay_close(s);
    return ESP_FAIL;
}

void airplay_close(airplay_t *s)
{
    if (s->evt_run) {
        s->evt_run = false;
        for (int i = 0; i < 40 && !s->evt_done; i++) vTaskDelay(pdMS_TO_TICKS(100));
    }
    timing_stop();
    if (s->evt) {
        chan_free(s->evt);
        free(s->evt);
        s->evt = NULL;
    }
    if (s->ctl) {
        chan_free(s->ctl);
        free(s->ctl);
        s->ctl = NULL;
    }
    if (s->shk_ok) psa_destroy_key(s->shk_key);
    s->shk_ok = false;
    memset(s->shk, 0, sizeof(s->shk));
    if (s->data_sock >= 0) close(s->data_sock);
    if (s->ctrl_sock >= 0) close(s->ctrl_sock);
    s->data_sock = s->ctrl_sock = -1;
    if (s->evt_sock >= 0) close(s->evt_sock);
    if (s->ctl_sock >= 0) close(s->ctl_sock);
    s->evt_sock = s->ctl_sock = -1;
    memset(s->shared, 0, sizeof(s->shared));
}

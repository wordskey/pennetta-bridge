// SPDX-License-Identifier: GPL-3.0-or-later
// Stream audio verso l'HomePod: SETUP stream, volume, sync, RECORD, pacchetti RTP cifrati,
// feedback, FLUSH e TEARDOWN. Traduzione dei passi 5-8 di homepod_ref.py.
#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "airplay.h"
#include "bplist.h"
#include "crypto.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/inet.h"
#include "lwip/sockets.h"
#include "timing.h"

static const char *TAG = "stream";

#define SAMPLE_RATE 44100
#define FRAMES_PER_PACKET 352
#define BYTES_PER_PACKET (FRAMES_PER_PACKET * 4)  // stereo, 16 bit
// Anticipo con cui l'HomePod suona l'audio rispetto al timestamp dei pacchetti, in campioni.
// pyatv usa 66150 (1,5 s); l'HomePod accetta da latencyMin (11025) a latencyMax (88200).
#ifndef AIRPLAY_LATENCY_SAMPLES
#define AIRPLAY_LATENCY_SAMPLES 11025  // 0,25 s: margine contro il jitter del Wi-Fi
#endif
#define LATENCY AIRPLAY_LATENCY_SAMPLES
#define LATENCY_MIN 11025  // dichiarato nel SETUP dello stream (0,25 s)

static int udp_socket(int *port)
{
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_ANY), .sin_port = 0};
    socklen_t l = sizeof(a);
    if (s < 0 || bind(s, (struct sockaddr *)&a, sizeof(a)) != 0 || getsockname(s, (struct sockaddr *)&a, &l) != 0) {
        if (s >= 0) close(s);
        return -1;
    }
    if (port) *port = ntohs(a.sin_port);
    return s;
}

esp_err_t airplay_stream_setup(airplay_t *s)
{
    static uint8_t buf[1024], resp[1024];
    int ctrl_port = 0;
    s->data_sock = udp_socket(NULL);
    s->ctrl_sock = udp_socket(&ctrl_port);
    if (s->data_sock < 0 || s->ctrl_sock < 0) {
        ESP_LOGE(TAG, "socket UDP non disponibili");
        return ESP_FAIL;
    }
    esp_fill_random(s->shk, sizeof(s->shk));
    if (!crypto_aead_import(s->shk, &s->shk_key)) return ESP_FAIL;
    s->shk_ok = true;

    bpw_t w;
    bpw_init(&w, buf, sizeof(buf));
    int keys[16], vals[16], n = 0;
#define ADD(k, v) do { keys[n] = bpw_str(&w, k); vals[n] = (v); n++; } while (0)
    ADD("audioFormat", bpw_int(&w, 0x800));  // PCM 44100/16/2
    ADD("audioMode", bpw_str(&w, "default"));
    ADD("controlPort", bpw_int(&w, ctrl_port));
    ADD("ct", bpw_int(&w, 1));
    ADD("isMedia", bpw_bool(&w, true));
    ADD("latencyMax", bpw_int(&w, 88200));
    ADD("latencyMin", bpw_int(&w, LATENCY_MIN));
    ADD("shk", bpw_data(&w, s->shk, sizeof(s->shk)));
    ADD("spf", bpw_int(&w, FRAMES_PER_PACKET));
    ADD("sr", bpw_int(&w, SAMPLE_RATE));
    ADD("streamConnectionID", bpw_int(&w, s->session_id));
    ADD("supportsDynamicStreamID", bpw_bool(&w, false));
    ADD("type", bpw_int(&w, 96));
#undef ADD
    int stream = bpw_dict(&w, keys, vals, n);
    int arr = bpw_array(&w, &stream, 1);
    int k = bpw_str(&w, "streams");
    size_t len = bpw_finish(&w, bpw_dict(&w, &k, &arr, 1));
    if (!len) return ESP_ERR_NO_MEM;

    size_t rl = 0;
    esp_err_t e = airplay_rtsp(s, "SETUP", NULL, buf, len, "application/x-apple-binary-plist", NULL, resp, sizeof(resp), &rl);
    if (e != ESP_OK) return e;
    bplist_t p;
    int64_t dp = 0, cp = 0;
    if (!bplist_open(&p, resp, rl) || !bplist_get_stream_int(&p, "dataPort", &dp) ||
        !bplist_get_stream_int(&p, "controlPort", &cp)) {
        ESP_LOGE(TAG, "risposta al SETUP stream senza dataPort/controlPort");
        return ESP_FAIL;
    }
    s->data_port = (int)dp;
    s->remote_ctrl_port = (int)cp;
    s->seq = (uint16_t)esp_random();
    s->ts = LATENCY;
    int64_t render = -1;
    bplist_get_stream_int(&p, "arrivalToRenderLatencyMs", &render);
    ESP_LOGI(TAG, "stream pronto: dati UDP %d, controllo UDP %d, latenza dichiarata dall'HomePod %d ms", s->data_port,
             s->remote_ctrl_port, (int)render);
    return ESP_OK;
}

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static struct sockaddr_in addr_of(const char *ip, int port)
{
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
    inet_pton(AF_INET, ip, &a.sin_addr);
    return a;
}

// Pacchetto di sync (tipo 0xD4), 20 byte.
static void send_sync(airplay_t *s, bool first)
{
    uint8_t p[20];
    uint32_t sec, frac;
    ntp_now(&sec, &frac);
    p[0] = first ? 0x90 : 0x80;
    p[1] = 0xD4;
    p[2] = 0x00;
    p[3] = 0x07;
    put32(p + 4, s->ts - LATENCY);
    put32(p + 8, sec);
    put32(p + 12, frac);
    put32(p + 16, s->ts);
    struct sockaddr_in a = addr_of(s->ip, s->remote_ctrl_port);
    sendto(s->ctrl_sock, p, sizeof(p), 0, (struct sockaddr *)&a, sizeof(a));
}

esp_err_t airplay_stream_begin(airplay_t *s, float volume_db)
{
    static uint8_t resp[512];
    // volume, sync, RECORD, feedback, FLUSH
    char vol[32];
    int vl = snprintf(vol, sizeof(vol), "volume: %.2f", volume_db);
    if (airplay_rtsp(s, "SET_PARAMETER", NULL, (uint8_t *)vol, vl, "text/parameters", NULL, resp, sizeof(resp), NULL) != ESP_OK)
        return ESP_FAIL;
    send_sync(s, true);
    if (airplay_rtsp(s, "RECORD", NULL, NULL, 0, NULL, NULL, resp, sizeof(resp), NULL) != ESP_OK) return ESP_FAIL;
    if (airplay_rtsp(s, "POST", "/feedback", NULL, 0, NULL, NULL, resp, sizeof(resp), NULL) != ESP_OK) return ESP_FAIL;
    char flush[96];
    snprintf(flush, sizeof(flush), "Range: npt=0-\r\nSession: 0\r\nRTP-Info: seq=%u;rtptime=%u\r\n", (unsigned)s->seq,
             (unsigned)s->ts);
    if (airplay_rtsp(s, "FLUSH", NULL, NULL, 0, NULL, flush, resp, sizeof(resp), NULL) != ESP_OK) return ESP_FAIL;
    s->pkt_index = 0;
    s->last_sync_us = s->last_fb_us = esp_timer_get_time();
    return ESP_OK;
}

esp_err_t airplay_stream_set_volume(airplay_t *s, float volume_db)
{
    static uint8_t resp[512];
    char vol[32];
    int vl = snprintf(vol, sizeof(vol), "volume: %.2f", volume_db);
    return airplay_rtsp(s, "SET_PARAMETER", NULL, (uint8_t *)vol, vl, "text/parameters", NULL, resp, sizeof(resp), NULL);
}

// POST /feedback: va chiamata da un task a parte (puo' bloccare per centinaia di ms).
esp_err_t airplay_stream_feedback(airplay_t *s)
{
    static uint8_t resp[512];
    int64_t t0 = esp_timer_get_time();
    esp_err_t e = airplay_rtsp(s, "POST", "/feedback", NULL, 0, NULL, NULL, resp, sizeof(resp), NULL);
    int64_t d = esp_timer_get_time() - t0;
    if (d > 100000) ESP_LOGW(TAG, "feedback lento: %d ms (non blocca l'audio)", (int)(d / 1000));
    return e;
}

// Ultimi pacchetti inviati, per rispondere alle richieste di ritrasmissione (0xD5) dell'HomePod.
#define RING_N 64
#define PKT_LEN (12 + AIRPLAY_PCM_BYTES + 16 + 8)
static uint8_t *s_ring;  // RING_N * PKT_LEN, indice = numero di sequenza % RING_N
static uint32_t s_rt_sent, s_rt_miss;

esp_err_t airplay_stream_send(airplay_t *s, const uint8_t pcm[AIRPLAY_PCM_BYTES])
{
    static uint8_t pkt[PKT_LEN];
    if (!s_ring) {
        s_ring = malloc(RING_N * PKT_LEN);
        ESP_LOGI(TAG, "buffer di ritrasmissione: %s (%d pacchetti)", s_ring ? "ok" : "NON disponibile", RING_N);
    }
    int64_t now = esp_timer_get_time();
    if (now - s->last_sync_us >= 1000000) {
        send_sync(s, false);
        s->last_sync_us = now;
    }
    // intestazione RTP: 0x80, 0xE0 sul primo pacchetto poi 0x60, seq, timestamp, SSRC = id sessione
    pkt[0] = 0x80;
    pkt[1] = s->pkt_index == 0 ? 0xE0 : 0x60;
    pkt[2] = (uint8_t)(s->seq >> 8);
    pkt[3] = (uint8_t)s->seq;
    put32(pkt + 4, s->ts);
    put32(pkt + 8, s->session_id);
    uint8_t nonce[12];
    crypto_nonce(nonce, s->pkt_index);
    // AAD = header[4:12]; in coda i primi 16 byte sono il tag, poi gli ultimi 8 byte del nonce
    if (!crypto_aead_encrypt(s->shk_key, nonce, pkt + 4, 8, pcm, AIRPLAY_PCM_BYTES, pkt + 12)) return ESP_FAIL;
    memcpy(pkt + 12 + AIRPLAY_PCM_BYTES + 16, nonce + 4, 8);
    if (s_ring) memcpy(s_ring + (s->seq % RING_N) * PKT_LEN, pkt, PKT_LEN);
    struct sockaddr_in da = addr_of(s->ip, s->data_port);
    int r = sendto(s->data_sock, pkt, sizeof(pkt), 0, (struct sockaddr *)&da, sizeof(da));
    // Buffer di trasmissione Wi-Fi pieni (ENOMEM): aspetta 1 tick e riprova, al massimo 3 volte
    for (int k = 0; k < 3 && r < 0 && errno == ENOMEM; k++) {
        vTaskDelay(1);
        r = sendto(s->data_sock, pkt, sizeof(pkt), 0, (struct sockaddr *)&da, sizeof(da));
    }
    if (r < 0) {
        static uint32_t fails;
        if ((fails++ % 50) == 0) ESP_LOGW(TAG, "sendto fallita (errno %d), totale %u", errno, (unsigned)fails);
    }
    // Richieste dell'HomePod sul nostro controlPort: 0xD5 = "rimanda questi pacchetti"
    for (int k = 0; k < 16; k++) {
        uint8_t rb[64];
        struct sockaddr_in from;
        socklen_t fl = sizeof(from);
        int n = recvfrom(s->ctrl_sock, rb, sizeof(rb), MSG_DONTWAIT, (struct sockaddr *)&from, &fl);
        if (n <= 0) break;
        if (n >= 8 && rb[1] == 0xD5 && s_ring) {
            uint16_t first = (uint16_t)((rb[4] << 8) | rb[5]), cnt = (uint16_t)((rb[6] << 8) | rb[7]);
            for (uint16_t c = 0; c < cnt && c < 16; c++) {
                uint16_t q = (uint16_t)(first + c);
                const uint8_t *src = s_ring + (q % RING_N) * PKT_LEN;
                if ((uint16_t)((src[2] << 8) | src[3]) != q) { s_rt_miss++; continue; }  // gia' sovrascritto
                static uint8_t rt[4 + PKT_LEN];
                rt[0] = 0x80; rt[1] = 0xD6; rt[2] = rb[2]; rt[3] = rb[3];
                memcpy(rt + 4, src, PKT_LEN);
                sendto(s->ctrl_sock, rt, sizeof(rt), 0, (struct sockaddr *)&from, sizeof(from));
                s_rt_sent++;
            }
            if (((s_rt_sent + s_rt_miss) % 20) < cnt)
                ESP_LOGI(TAG, "ritrasmissioni: rimandati %u, non piu' disponibili %u", (unsigned)s_rt_sent, (unsigned)s_rt_miss);
        } else {
            ESP_LOGI(TAG, "controllo: ricevuti %d byte, tipo 0x%02x", n, n > 1 ? rb[1] : 0);
        }
    }
    s->pkt_index++;
    s->seq++;
    s->ts += AIRPLAY_FRAMES_PER_PACKET;
    return ESP_OK;  // un invio fallito = pacchetto perso, non fatale
}

esp_err_t airplay_stream_end(airplay_t *s)
{
    static uint8_t resp[512];
    return airplay_rtsp(s, "TEARDOWN", NULL, NULL, 0, NULL, "Session: 0\r\n", resp, sizeof(resp), NULL);
}

esp_err_t airplay_play_tone(airplay_t *s, int seconds, float volume_db)
{
    static uint8_t pcm[AIRPLAY_PCM_BYTES];
    static int16_t sine[4096];
    for (int i = 0; i < 4096; i++) sine[i] = (int16_t)(0.3f * 32767.0f * sinf(6.2831853f * i / 4096.0f));

    if (airplay_stream_begin(s, volume_db) != ESP_OK) return ESP_FAIL;
    int total = seconds * SAMPLE_RATE / FRAMES_PER_PACKET;
    ESP_LOGI(TAG, "invio %d pacchetti (tono 440 Hz, %d s, volume %.0f dB)...", total, seconds, volume_db);

    uint32_t phase = 0, inc = (uint32_t)(440.0 * 4294967296.0 / SAMPLE_RATE);
    int64_t start = esp_timer_get_time();
    int failed = 0;
    for (int i = 0; i < total; i++) {
        int64_t target = start + (int64_t)i * FRAMES_PER_PACKET * 1000000 / SAMPLE_RATE;
        while (esp_timer_get_time() < target) vTaskDelay(1);
        // campioni big-endian (L16), stesso valore a sinistra e a destra
        for (int f = 0; f < FRAMES_PER_PACKET; f++) {
            int16_t v = sine[phase >> 20];
            phase += inc;
            pcm[4 * f] = pcm[4 * f + 2] = (uint8_t)((uint16_t)v >> 8);
            pcm[4 * f + 1] = pcm[4 * f + 3] = (uint8_t)v;
        }
        if (airplay_stream_send(s, pcm) != ESP_OK) failed++;
    }
    ESP_LOGI(TAG, "audio inviato in %.1f s (%d invii falliti), attendo la fine...",
             (esp_timer_get_time() - start) / 1e6, failed);
    vTaskDelay(pdMS_TO_TICKS(2000));
    if (airplay_stream_end(s) != ESP_OK) return ESP_FAIL;
    ESP_LOGI(TAG, "TEARDOWN ok");
    return ESP_OK;
}

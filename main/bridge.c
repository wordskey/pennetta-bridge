// SPDX-License-Identifier: GPL-3.0-or-later
#include "bridge.h"
#include <stdlib.h>
#include <string.h>
#include "airplay.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/stream_buffer.h"
#include "freertos/task.h"
#include "usb_device_uac.h"

static const char *TAG = "bridge";

#define FRAME_BYTES 4                                   // stereo, 16 bit
#define PKT_FRAMES AIRPLAY_FRAMES_PER_PACKET            // 352
#define PKT_BYTES (PKT_FRAMES * FRAME_BYTES)
#define SAMPLE_RATE 44100
#define MS_BYTES(ms) ((ms) * SAMPLE_RATE / 1000 * FRAME_BYTES)
#define BUF_BYTES MS_BYTES(300)       // capacita' del buffer
#define PREFILL_BYTES MS_BYTES(80)    // si parte quando ce n'e' almeno questo
#define HIGH_BYTES MS_BYTES(140)      // sopra: scarta 1 campione per pacchetto
#define LOW_BYTES MS_BYTES(45)        // sotto: ripete 1 campione per pacchetto
#define IDLE_US (10 * 1000000LL)      // 10 s senza audio: chiude la sessione
#define ACTIVE_US (1000000LL)         // audio visto nell'ultimo secondo = "sta suonando"
#define SILENCE_LEVEL 16              // ampiezza sotto la quale un campione conta come silenzio

static StreamBufferHandle_t s_buf;
static char s_ip[16];
static volatile int64_t s_last_active_us;
static volatile bool s_streaming;
static volatile float s_volume_db = -20.0f;
static volatile bool s_mute;
static volatile bool s_vol_dirty;
static volatile uint32_t s_overruns;
static volatile uint32_t s_rx_bytes, s_rx_calls;  // statistiche dall'USB

// Chiamata dal driver UAC con i campioni dal PC (stereo, 16 bit little-endian).
static esp_err_t on_output(uint8_t *buf, size_t len, void *ctx)
{
    const int16_t *p = (const int16_t *)buf;
    s_rx_bytes += len;
    s_rx_calls++;
    for (size_t i = 0; i < len / 2; i++) {
        if (p[i] > SILENCE_LEVEL || p[i] < -SILENCE_LEVEL) {
            s_last_active_us = esp_timer_get_time();
            break;
        }
    }
    if (s_streaming && xStreamBufferSend(s_buf, buf, len, 0) != len) s_overruns++;
    return ESP_OK;
}

// Volume del PC (0..100) -> volume AirPlay (-30..0 dB, 0 = muto)
static void on_volume(uint32_t pct, void *ctx)
{
    s_volume_db = pct == 0 ? -144.0f : -30.0f + 0.3f * (float)(pct > 100 ? 100 : pct);
    s_vol_dirty = true;
    ESP_LOGI(TAG, "volume del PC %u%% -> %.1f dB", (unsigned)pct, (double)s_volume_db);
}

static void on_mute(uint32_t mute, void *ctx)
{
    s_mute = mute != 0;
    s_vol_dirty = true;
    ESP_LOGI(TAG, "muto del PC: %s", s_mute ? "si" : "no");
}

static float current_volume(void)
{
    return s_mute ? -144.0f : s_volume_db;
}

static bool playing(void)
{
    return esp_timer_get_time() - s_last_active_us < ACTIVE_US;
}

// Task di controllo: volume e feedback usano il canale TCP, che puo' rispondere in centinaia di ms.
// Stanno qui, lontano dal ciclo che manda i pacchetti audio, cosi' non lo bloccano.
static volatile bool s_ctl_run, s_ctl_fail, s_ctl_done;

static void ctl_task(void *arg)
{
    airplay_t *ap = arg;
    int64_t last_fb = esp_timer_get_time();
    while (s_ctl_run) {
        if (s_vol_dirty) {
            s_vol_dirty = false;
            if (airplay_stream_set_volume(ap, current_volume()) != ESP_OK) s_ctl_fail = true;
        }
        if (esp_timer_get_time() - last_fb >= 2000000) {
            last_fb = esp_timer_get_time();
            if (airplay_stream_feedback(ap) != ESP_OK) s_ctl_fail = true;
        }
        vTaskDelay(pdMS_TO_TICKS(20));
    }
    s_ctl_done = true;
    vTaskDelete(NULL);
}

// Manda audio all'HomePod finche' il PC suona. Ritorna quando la sessione va chiusa.
static void stream_loop(airplay_t *ap)
{
    static uint8_t raw[(PKT_FRAMES + 1) * FRAME_BYTES], pcm[PKT_BYTES];
    uint32_t underruns = 0, sent = 0, slow = 0, fast = 0;
    int64_t max_send_us = 0;

    // aspetta un po' di audio nel buffer prima di cominciare
    for (int i = 0; i < 50 && xStreamBufferBytesAvailable(s_buf) < PREFILL_BYTES; i++) vTaskDelay(pdMS_TO_TICKS(10));

    uint32_t last_rb = s_rx_bytes, last_rc = s_rx_calls;
    int64_t t0 = esp_timer_get_time(), last_log = t0, last_audio = t0;
    for (uint64_t k = 0;; k++) {
        int64_t target = t0 + (int64_t)k * PKT_FRAMES * 1000000 / SAMPLE_RATE;
        while (esp_timer_get_time() < target) vTaskDelay(1);
        int64_t now = esp_timer_get_time();

        if (playing()) last_audio = now;
        if (now - last_audio > IDLE_US) {
            ESP_LOGI(TAG, "il PC non suona da 10 s: chiudo la sessione");
            return;
        }
        if (s_ctl_fail) {
            ESP_LOGW(TAG, "errore sul canale di controllo: chiudo la sessione");
            return;
        }

        // Prende dal buffer 351, 352 o 353 campioni a seconda di quanto e' pieno, e ne manda sempre 352:
        // cosi' il buffer segue il clock del PC senza salti udibili.
        size_t avail = xStreamBufferBytesAvailable(s_buf);
        size_t frames = PKT_FRAMES;
        if (avail > HIGH_BYTES) { frames = PKT_FRAMES + 1; fast++; }
        else if (avail < LOW_BYTES) { frames = PKT_FRAMES - 1; slow++; }

        if (avail >= frames * FRAME_BYTES) {
            xStreamBufferReceive(s_buf, raw, frames * FRAME_BYTES, 0);
            if (frames == PKT_FRAMES - 1) memcpy(raw + frames * FRAME_BYTES, raw + (frames - 1) * FRAME_BYTES, FRAME_BYTES);
            // little-endian (USB) -> big-endian (RTP L16)
            for (int i = 0; i < PKT_FRAMES * 2; i++) {
                pcm[2 * i] = raw[2 * i + 1];
                pcm[2 * i + 1] = raw[2 * i];
            }
        } else {
            memset(pcm, 0, sizeof(pcm));  // buffer vuoto: silenzio
            underruns++;
        }
        int64_t t_send = esp_timer_get_time();
        esp_err_t se = airplay_stream_send(ap, pcm);
        int64_t dur = esp_timer_get_time() - t_send;
        if (dur > max_send_us) max_send_us = dur;
        if (se != ESP_OK) {
            ESP_LOGW(TAG, "invio all'HomePod fallito: chiudo la sessione");
            return;
        }
        sent++;

        if (now - last_log >= 5000000) {
            uint32_t rb = s_rx_bytes, rc = s_rx_calls;
            ESP_LOGI(TAG, "pacchetti %u, buffer %u ms, vuoto %u, pieno %u, correzioni -%u/+%u | da USB %u B/s (atteso 176400), %u chiamate/s, %u B ciascuna",
                     (unsigned)sent, (unsigned)(xStreamBufferBytesAvailable(s_buf) * 1000 / (SAMPLE_RATE * FRAME_BYTES)),
                     (unsigned)underruns, (unsigned)s_overruns, (unsigned)fast, (unsigned)slow,
                     (unsigned)((rb - last_rb) * 1000000LL / (now - last_log)), (unsigned)((rc - last_rc) * 1000000LL / (now - last_log)),
                     (unsigned)(rc != last_rc ? (rb - last_rb) / (rc - last_rc) : 0));
            ESP_LOGI(TAG, "invio piu' lento negli ultimi 5 s: %d ms", (int)(max_send_us / 1000));
            max_send_us = 0;
            last_rb = rb;
            last_rc = rc;
            last_log = now;
        }
    }
}

static void bridge_task(void *arg)
{
    static airplay_t ap;
    for (;;) {
        while (!playing()) vTaskDelay(pdMS_TO_TICKS(100));
        ESP_LOGI(TAG, "il PC sta suonando: apro la sessione con l'HomePod %s", s_ip);

        if (airplay_open(&ap, s_ip) != ESP_OK || airplay_stream_setup(&ap) != ESP_OK ||
            airplay_stream_begin(&ap, current_volume()) != ESP_OK) {
            ESP_LOGE(TAG, "sessione AirPlay non aperta, riprovo tra 3 s");
            airplay_close(&ap);
            vTaskDelay(pdMS_TO_TICKS(3000));
            continue;
        }
        s_vol_dirty = false;
        xStreamBufferReset(s_buf);  // scarta l'audio arrivato mentre si apriva la sessione
        s_overruns = 0;
        s_streaming = true;
        ESP_LOGI(TAG, "sessione aperta: l'audio del PC va all'HomePod");

        s_ctl_fail = false;
        s_ctl_done = false;
        s_ctl_run = true;
        xTaskCreate(ctl_task, "ap_ctl", 6144, &ap, 5, NULL);

        stream_loop(&ap);

        s_ctl_run = false;
        while (!s_ctl_done) vTaskDelay(pdMS_TO_TICKS(20));  // il TEARDOWN deve aspettare l'ultima richiesta

        s_streaming = false;
        airplay_stream_end(&ap);
        airplay_close(&ap);
        ESP_LOGI(TAG, "sessione chiusa");
        vTaskDelay(pdMS_TO_TICKS(500));
    }
}

esp_err_t bridge_start(const char *homepod_ip)
{
    snprintf(s_ip, sizeof(s_ip), "%s", homepod_ip);
    s_buf = xStreamBufferCreate(BUF_BYTES, 1);
    if (!s_buf) return ESP_ERR_NO_MEM;

    uac_device_config_t cfg = {
        .output_cb = on_output,
        .set_volume_cb = on_volume,
        .set_mute_cb = on_mute,
    };
    esp_err_t e = uac_device_init(&cfg);
    if (e != ESP_OK) {
        ESP_LOGE(TAG, "scheda audio USB non avviata (%s)", esp_err_to_name(e));
        return e;
    }
    if (xTaskCreate(bridge_task, "bridge", 12288, NULL, 6, NULL) != pdPASS) return ESP_ERR_NO_MEM;
    ESP_LOGI(TAG, "scheda audio USB pronta: collega la porta USB nativa al PC e scegli \"Pennetta AirPlay\" come uscita audio");
    return ESP_OK;
}

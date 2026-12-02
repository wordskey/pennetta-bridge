// SPDX-License-Identifier: GPL-3.0-or-later
// Sessione AirPlay 2 con l'HomePod: abbinamento, canale di controllo cifrato (RTSP),
// SETUP della sessione, server timing e canale event. Traduzione dei passi 2-4 di homepod_ref.py.
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "chan.h"
#include "psa/crypto.h"
#include "esp_err.h"

typedef struct {
    chan_t *ctl, *evt;
    int ctl_sock, evt_sock;
    uint8_t shared[64];  // chiave di sessione SRP
    int cseq;
    char dacp[17], active_remote[12];
    uint32_t session_id;
    char url[64];
    int timing_port;  // nostra porta UDP per il timing
    int event_port;   // porta del canale event sull'HomePod
    volatile bool evt_run, evt_done;
    volatile int evt_count;  // messaggi ricevuti sul canale event
    char ip[16];
    // stream audio
    int data_sock, ctrl_sock;
    int data_port, remote_ctrl_port;  // porte UDP dell'HomePod
    uint8_t shk[32];
    psa_key_id_t shk_key;
    bool shk_ok;
    uint16_t seq;
    uint32_t ts;
    uint64_t pkt_index;  // contatore dei pacchetti (nonce)
    int64_t last_sync_us, last_fb_us;
} airplay_t;

// Apre la sessione fino al canale event incluso.
esp_err_t airplay_open(airplay_t *s, const char *homepod_ip);
void airplay_close(airplay_t *s);

// Richiesta RTSP sul canale di controllo cifrato (`extra`: intestazioni aggiuntive, ognuna con \r\n); ritorna ESP_OK se la risposta e' 200.
esp_err_t airplay_rtsp(airplay_t *s, const char *method, const char *uri, const uint8_t *body, size_t blen,
                       const char *content_type, const char *extra, uint8_t *resp, size_t resp_cap,
                       size_t *resp_len);

// SETUP dello stream audio (PCM 44100/16/2): apre i socket UDP e ottiene dataPort e controlPort.
esp_err_t airplay_stream_setup(airplay_t *s);
#define AIRPLAY_FRAMES_PER_PACKET 352
#define AIRPLAY_PCM_BYTES (AIRPLAY_FRAMES_PER_PACKET * 4)  // stereo, 16 bit, big-endian

// Avvio della riproduzione: volume (dB, da -30 a 0, -144 = muto), sync, RECORD, feedback, FLUSH.
esp_err_t airplay_stream_begin(airplay_t *s, float volume_db);
// Cifra e manda un pacchetto da 352 campioni stereo big-endian; gestisce sync (1 s) e feedback (2 s).
esp_err_t airplay_stream_send(airplay_t *s, const uint8_t pcm[AIRPLAY_PCM_BYTES]);
esp_err_t airplay_stream_feedback(airplay_t *s);  // POST /feedback (da un task a parte)
esp_err_t airplay_stream_set_volume(airplay_t *s, float volume_db);
esp_err_t airplay_stream_end(airplay_t *s);  // TEARDOWN

// Prova: tono a 440 Hz per `seconds` secondi, poi TEARDOWN.
esp_err_t airplay_play_tone(airplay_t *s, int seconds, float volume_db);

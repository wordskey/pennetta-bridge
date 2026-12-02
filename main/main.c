// SPDX-License-Identifier: GPL-3.0-or-later
// Pennetta AirPlay - passo 1: Wi-Fi + GET /info all'HomePod.
// Corrisponde ai primi passaggi di homepod_ref.py.
#include <ctype.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_wifi.h"
#include "nvs_flash.h"
#include "lwip/inet.h"
#include "lwip/sockets.h"
#include "bplist.h"
#include "airplay.h"
#include "bridge.h"
#include "crypto.h"
#include "psa/crypto.h"
#include "srp.h"
#include "wifi_profiles.h"

static const char *TAG = "pennetta";

#ifndef PENNETTA_BOOT_BEEP
#define PENNETTA_BOOT_BEEP 0
#endif

#ifndef PENNETTA_SRP_SELFTEST
#define PENNETTA_SRP_SELFTEST 0
#endif
static EventGroupHandle_t s_wifi;
#define GOT_IP BIT0
static volatile bool s_reconnect;  // vero dopo il primo collegamento riuscito

static void on_event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        wifi_event_sta_disconnected_t *d = data;
        xEventGroupClearBits(s_wifi, GOT_IP);
        ESP_LOGW(TAG, "Wi-Fi non connesso (motivo %d)", d->reason);
        if (s_reconnect) {  // prima del primo collegamento decide wifi_connect_best()
            vTaskDelay(pdMS_TO_TICKS(1000));
            esp_wifi_connect();
        }
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t *e = data;
        ESP_LOGI(TAG, "Connesso al Wi-Fi, il mio IP: " IPSTR, IP2STR(&e->ip_info.ip));
        xEventGroupSetBits(s_wifi, GOT_IP);
    }
}

static void wifi_init(void)
{
    s_wifi = xEventGroupCreate();
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_sta();
    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, on_event, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, on_event, NULL));

    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_start());
    // Niente risparmio energetico: per lo streaming audio servira' la latenza minima.
    esp_wifi_set_ps(WIFI_PS_NONE);
}

// Sceglie la rete conosciuta con il segnale migliore e si collega.
static bool wifi_connect_best(void)
{
    for (int attempt = 1; attempt <= 6; attempt++) {
        if (!wifi_profiles_select_best()) {
            ESP_LOGW(TAG, "Nessuna rete conosciuta in vista (tentativo %d/6), riprovo tra 5 s", attempt);
            vTaskDelay(pdMS_TO_TICKS(5000));
            continue;
        }
        ESP_LOGI(TAG, "Mi collego a \"%s\"...", wifi_profiles_active()->ssid);
        esp_wifi_connect();
        if (xEventGroupWaitBits(s_wifi, GOT_IP, pdFALSE, pdTRUE, pdMS_TO_TICKS(15000)) & GOT_IP) {
            s_reconnect = true;
            return true;
        }
        ESP_LOGW(TAG, "Nessun IP da \"%s\" entro 15 s (password giusta? solo 2,4 GHz)", wifi_profiles_active()->ssid);
        esp_wifi_disconnect();
        vTaskDelay(pdMS_TO_TICKS(500));
    }
    return false;
}

static int find_header_end(const uint8_t *b, size_t n)
{
    for (size_t i = 0; i + 3 < n; i++)
        if (b[i] == '\r' && b[i + 1] == '\n' && b[i + 2] == '\r' && b[i + 3] == '\n')
            return (int)(i + 4);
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

static void homepod_info(void)
{
    static uint8_t buf[8192];
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(7000)};
    const char *ip = wifi_profiles_active()->homepod_ip;
    inet_pton(AF_INET, ip, &a.sin_addr);

    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct timeval tv = {.tv_sec = 5};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ESP_LOGI(TAG, "Mi collego all'HomePod %s:7000...", ip);
    if (connect(s, (struct sockaddr *)&a, sizeof(a)) != 0) {
        ESP_LOGE(TAG, "Connessione fallita (errno %d): l'IP e' giusto? Siete sulla stessa rete?", errno);
        close(s);
        return;
    }

    const char *req = "GET /info RTSP/1.0\r\n"
                      "CSeq: 0\r\n"
                      "User-Agent: AirPlay/550.10\r\n"
                      "Content-Length: 0\r\n\r\n";
    send(s, req, strlen(req), 0);

    size_t got = 0;
    int hdr = -1;
    long clen = 0;
    while (got < sizeof(buf)) {
        int r = recv(s, buf + got, sizeof(buf) - got, 0);
        if (r <= 0) break;
        got += r;
        if (hdr < 0 && (hdr = find_header_end(buf, got)) >= 0) clen = content_length(buf, hdr);
        if (hdr >= 0 && got >= (size_t)hdr + clen) break;
    }
    close(s);

    if (hdr < 0) {
        ESP_LOGE(TAG, "Nessuna risposta valida (%u byte ricevuti)", (unsigned)got);
        return;
    }
    char status[64];
    int sl = 0;
    while (sl < hdr && sl < (int)sizeof(status) - 1 && buf[sl] != '\r') { status[sl] = (char)buf[sl]; sl++; }
    status[sl] = 0;
    ESP_LOGI(TAG, "Risposta: %s, corpo %ld byte", status, clen);

    bplist_t pl;
    if ((size_t)hdr + clen > got || !bplist_open(&pl, buf + hdr, clen)) {
        ESP_LOGE(TAG, "Il corpo non e' una plist binaria leggibile");
        return;
    }
    char txt[64];
    if (bplist_get_str(&pl, "name", txt, sizeof(txt))) ESP_LOGI(TAG, ">>> nome: %s <<<", txt);
    if (bplist_get_str(&pl, "model", txt, sizeof(txt))) ESP_LOGI(TAG, "modello: %s", txt);
    if (bplist_get_str(&pl, "sourceVersion", txt, sizeof(txt))) ESP_LOGI(TAG, "versione AirPlay: %s", txt);
}

void app_main(void)
{
    esp_err_t e = nvs_flash_init();
    if (e == ESP_ERR_NVS_NO_FREE_PAGES || e == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        e = nvs_flash_init();
    }
    ESP_ERROR_CHECK(e);
    ESP_LOGI(TAG, "Pennetta AirPlay - passi 1-3: Wi-Fi, abbinamento, sessione");

    if (psa_crypto_init() != PSA_SUCCESS) {
        ESP_LOGE(TAG, "psa_crypto_init fallita");
        return;
    }
#if PENNETTA_SRP_SELFTEST
    // Confronta SRP, HKDF e ChaCha20-Poly1305 in C con i valori di srptools e cryptography (2 s all'avvio).
    if (!srp_selftest() || !crypto_selftest()) {
        ESP_LOGE(TAG, "Autotest fallito: mi fermo");
        return;
    }
    ESP_LOGI(TAG, "Autotest superato");
#endif
    if (wifi_profiles_init() != ESP_OK) return;
    wifi_init();
    if (!wifi_connect_best()) {
        ESP_LOGE(TAG, "Impossibile collegarsi a nessuna rete conosciuta: controlla i profili in config.h");
        return;
    }
    homepod_info();
    ESP_LOGI(TAG, "Passo 1 completato.");

#if PENNETTA_BOOT_BEEP
    // Prova senza PC: sessione AirPlay e beep a 440 Hz per 5 secondi.
    static airplay_t ap;
    if (airplay_open(&ap, wifi_profiles_active()->homepod_ip) != ESP_OK ||
        airplay_stream_setup(&ap) != ESP_OK || airplay_play_tone(&ap, 5, -20.0f) != ESP_OK)
        ESP_LOGE(TAG, "Prova beep fallita");
    airplay_close(&ap);
#endif

    // Scheda audio USB: da qui l'audio del PC va all'HomePod (vedi bridge.c)
    if (bridge_start(wifi_profiles_active()->homepod_ip) != ESP_OK) ESP_LOGE(TAG, "Ponte USB non avviato");
}

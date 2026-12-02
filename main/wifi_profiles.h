// SPDX-License-Identifier: GPL-3.0-or-later
// Profili Wi-Fi salvati in NVS: SSID, password e IP dell'HomePod di ogni rete.
#pragma once
#include <stdbool.h>
#include "esp_err.h"

#define WIFI_PROFILES_MAX 5

typedef struct {
    char ssid[33];
    char password[65];
    char homepod_ip[16];
} wifi_profile_t;

// Apre l'NVS e carica i profili. Se non ce n'e' nessuno, li copia da config.h.
// Va chiamata dopo nvs_flash_init().
esp_err_t wifi_profiles_init(void);

int wifi_profiles_count(void);
bool wifi_profiles_get(int index, wifi_profile_t *out);

// Aggiunge un profilo, o aggiorna quello con lo stesso SSID.
esp_err_t wifi_profiles_add(const wifi_profile_t *p);
esp_err_t wifi_profiles_remove(const char *ssid);

// Cerca le reti in vista, sceglie il profilo conosciuto con il segnale migliore
// e lo imposta come configurazione STA (non si collega). Il Wi-Fi deve essere avviato.
// Ritorna false se nessuna rete conosciuta e' in vista.
bool wifi_profiles_select_best(void);

// Profilo scelto da wifi_profiles_select_best(), NULL se ancora nessuno.
const wifi_profile_t *wifi_profiles_active(void);

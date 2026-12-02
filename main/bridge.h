// SPDX-License-Identifier: GPL-3.0-or-later
// Ponte scheda audio USB -> AirPlay: l'audio che il PC manda alla "scheda audio" va all'HomePod.
#pragma once
#include "esp_err.h"

// Avvia la scheda audio USB (UAC) e il task che apre la sessione AirPlay quando arriva audio.
// `homepod_ip` viene copiato. Va chiamata a Wi-Fi collegato.
esp_err_t bridge_start(const char *homepod_ip);

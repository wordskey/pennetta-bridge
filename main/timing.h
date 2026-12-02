// SPDX-License-Identifier: GPL-3.0-or-later
// Server timing NTP: l'HomePod manda richieste 0xD2 al nostro timingPort, noi rispondiamo 0xD3.
#pragma once
#include <stdbool.h>
#include <stdint.h>

// Orologio NTP (secondi dal 1900 + frazione a 32 bit), lo stesso per timing e sync.
void ntp_now(uint32_t *sec, uint32_t *frac);

// Apre un socket UDP su una porta libera e avvia il task che risponde. Ritorna la porta, 0 in errore.
int timing_start(void);
void timing_stop(void);

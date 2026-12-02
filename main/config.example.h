// SPDX-License-Identifier: GPL-3.0-or-later
// Copia questo file in config.h e inserisci i tuoi dati. config.h e' nel .gitignore: non pubblicarlo.
#pragma once

// Profili Wi-Fi iniziali: vengono copiati nell'NVS solo al primo avvio, quando l'NVS non
// contiene ancora nessun profilo (massimo 5). Ogni riga e':
//   { SSID, password, IP dell'HomePod }
// Un profilo con PASSWORD_DA_INSERIRE viene saltato.
// Dopo aver cambiato questo file serve `idf.py erase-flash` e poi `idf.py flash`,
// perche' l'NVS non viene riletto.
#define PASSWORD_DA_INSERIRE "INSERISCI_PASSWORD"

#define WIFI_PROFILES_INIZIALI \
    /* casa */ \
    { "NOME_DELLA_TUA_RETE", "PASSWORD_DELLA_TUA_RETE", "192.168.1.50" }, \
    /* ufficio */ \
    { "ALTRA_RETE", PASSWORD_DA_INSERIRE, "10.0.0.50" },

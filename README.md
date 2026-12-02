# Pennetta AirPlay

[Italiano](#italiano) · [English](#english)

## Italiano

Firmware per **ESP32-S3** che trasforma una pennetta USB in un **ponte verso AirPlay 2**:
si presenta al computer come una scheda audio USB ("Pennetta AirPlay") e manda l'audio, in
streaming cifrato, a un **HomePod** (in futuro anche ad altri ricevitori AirPlay 2).

> **Stato: sperimentale.** Funziona con un HomePod mini (firmware 27.x) da Windows. Non e' un
> prodotto di Apple, ne' e' affiliato o approvato da Apple. "AirPlay" e "HomePod" sono marchi di Apple Inc.
> Il protocollo e' stato ricostruito osservando il comportamento dei dispositivi.

### Cosa fa
- Si collega al Wi-Fi (fino a 5 reti salvate, sceglie quella col segnale migliore).
- Si abbina all'HomePod con l'abbinamento *transient* (SRP-6a 3072 bit, PIN `3939`), apre un canale
  di controllo cifrato (HKDF-SHA512, ChaCha20-Poly1305) e fa lo streaming PCM 44,1 kHz/16 bit/stereo.
- Fa da scheda audio USB (UAC2, stereo): la sessione AirPlay si apre quando il PC suona e si chiude
  dopo 10 s di silenzio. Il volume del PC diventa il volume dell'HomePod.
- Ritardo attuale: circa 1 s (in gran parte buffer interno dell'HomePod).

### Hardware di sviluppo
Freenove ESP32-S3-WROOM (flash 16 MB). Due porte USB-C: **UART** (programmazione e log) e **USB nativa**
(da collegare al PC: e' quella che diventa la scheda audio).

### Compilare
Serve [ESP-IDF](https://docs.espressif.com/projects/esp-idf/) **v6.1.1**.

```sh
cp main/config.example.h main/config.h   # poi inserisci SSID, password e IP del tuo HomePod
idf.py set-target esp32s3
idf.py -p <porta seriale> flash
```

`main/config.h` contiene dati privati ed e' nel `.gitignore`. I profili vengono letti solo al primo
avvio: dopo averlo cambiato esegui `idf.py erase-flash` e di nuovo `flash`.

### Struttura
| File | Contenuto |
|---|---|
| `main/srp.c` | SRP-6a (client) su mbedTLS, verificato contro `srptools` |
| `main/pairing.c` | Abbinamento transient (TLV8 su HTTP) |
| `main/crypto.c`, `chan.c` | HKDF, ChaCha20-Poly1305, canale cifrato |
| `main/airplay.c`, `stream.c`, `timing.c` | Sessione RTSP, SETUP, audio RTP, sync NTP |
| `main/bridge.c` | Scheda audio USB -> AirPlay |
| `main/wifi_profiles.c` | Profili Wi-Fi in NVS |
| `tools/homepod_ref.py` | Mittente di riferimento in Python (stesso protocollo) |
| `tools/gen_srp_vectors.py` | Genera i vettori di prova SRP con `srptools` |
| `third_party/usb_device_uac` | Driver UAC di Espressif (Apache-2.0), con modifiche: vedi `MODIFICATIONS.md` |

### Licenza
Firmware: **GPL-3.0-or-later** (vedi `LICENSE`). `third_party/usb_device_uac` e' Apache-2.0.
Il progetto hardware sara' rilasciato con licenza CERN-OHL-S.

---

## English

ESP32-S3 firmware that turns a USB stick into a **bridge to AirPlay 2**: it enumerates as a USB audio
device and streams the audio, encrypted, to a **HomePod**. **Experimental**: tested with a HomePod mini
(firmware 27.x) from Windows. Not affiliated with or endorsed by Apple; "AirPlay" and "HomePod" are
trademarks of Apple Inc.

Build with ESP-IDF v6.1.1: copy `main/config.example.h` to `main/config.h`, fill in your Wi-Fi and HomePod
IP, then `idf.py set-target esp32s3 && idf.py -p <port> flash`. Plug the board's **native USB** port into the
PC. Firmware licensed under GPL-3.0-or-later; `third_party/usb_device_uac` is Apache-2.0.

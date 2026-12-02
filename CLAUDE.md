# Pennetta Bridge

Firmware ESP32-S3 per una pennetta che si presenta come scheda audio USB e manda
l'audio a HomePod (e in futuro ad altri ricevitori AirPlay 2). Progetto destinato
all'open source (firmware GPLv3, hardware CERN-OHL-S) e poi alla vendita.
Rispondi all'utente in italiano, con spiegazioni chiare e passi uno alla volta.

## Hardware e ambiente
- Scheda di sviluppo: Freenove ESP32-S3 WROOM, flash 16 MB, PSRAM 8 MB, due porte USB-C.
- Porta seriale, IP e reti dell'utente: vedi `CLAUDE.local.md` (non pubblico).
- ESP-IDF v6.1.1 in `~/esp/esp-idf`. In ogni nuovo terminale serve prima `get_idf`.
- Compila e carica: `idf.py -p <porta seriale> flash`.
- `idf.py monitor` e' interattivo: per leggere i log in modo non interattivo usa uno
  script pyserial con un tempo massimo (dopo il flash la scheda si riavvia da sola).
- `main/config.h` contiene i profili Wi-Fi iniziali (SSID, password, IP dell'HomePod):
  e' privato, sta nel .gitignore, non va mai stampato, copiato altrove o pubblicato.

## Reti
- Gli indirizzi delle reti dell'utente stanno in `CLAUDE.local.md` (non pubblico).
- Reti multiple (`main/wifi_profiles.c/.h`): fino a 5 profili (SSID, password, IP HomePod)
  salvati in NVS (namespace `wifi_prof`). Al primo avvio, con NVS vuoto, vengono copiati
  da `WIFI_PROFILES_INIZIALI` in `config.h` (vedi `config.example.h`); i profili con
  `PASSWORD_DA_INSERIRE` sono saltati. All'avvio il firmware scansiona e si collega alla
  rete conosciuta col segnale migliore; l'IP dell'HomePod e' quello del profilo scelto.
- Dopo aver cambiato `config.h` l'NVS non viene riletto: serve `idf.py erase-flash` e poi `flash`.
- Il firmware usa l'IP diretto, senza mDNS. In futuro: scoperta via mDNS.

## Riferimento Python
- `tools/homepod_ref.py` e' il mittente AirPlay 2 minimale che FUNZIONA (beep pulito).
  Si lancia con `/usr/bin/python3 tools/homepod_ref.py --ip <IP dell'HomePod>`
  (pyatv, srptools e cryptography sono installati nel Python 3.9 di sistema).
- Il firmware e' la sua traduzione in C, un passo alla volta. Quando qualcosa non va,
  confronta byte per byte con quello che fa lo script.

## Protocollo verificato sull'HomePod mini (firmware 27.x)
1. GET /info (RTSP, in chiaro) -> plist binaria con name, model, sourceVersion.
2. POST /pair-pin-start, poi /pair-setup in TLV8 (HTTP/1.1, X-Apple-HKP: 4):
   M1 = method 0, state 1, flags 0x10 (transient). M3 = state 3, chiave pubblica A, prova M1.
   SRP-6a, gruppo 3072 bit, g=5, SHA-512, utente "Pair-Setup", PIN "3939".
   Nessun pair-verify e nessuna chiave Ed25519 per il transient.
3. Cifratura canale di controllo: HKDF-SHA512 sulla chiave di sessione SRP,
   salt "Control-Salt", info "Control-Write-Encryption-Key" (invio) /
   "Control-Read-Encryption-Key" (ricezione). Frame: lunghezza 2 byte LE (anche AAD),
   dati max 1024 byte, tag 16 byte. ChaCha20-Poly1305, nonce = 4 zeri + contatore 8 byte LE.
4. SETUP sessione (plist binaria) con timingProtocol "NTP" e timingPort -> eventPort.
   Canale event: salt "Events-Salt"; si invia con "Events-Read-Encryption-Key" e si
   riceve con "Events-Write-Encryption-Key". Alle richieste si risponde RTSP/1.0 200 OK.
5. SETUP stream: audioFormat 0x800 (PCM 44100/16/2), ct 1, type 96, spf 352,
   latencyMin 11025, latencyMax 88200, shk = 32 byte casuali -> dataPort, controlPort.
6. SET_PARAMETER volume, sync, RECORD, POST /feedback, FLUSH.
7. Audio: RTP (0x80, 0x60 o 0xE0 sul primo) + PCM big-endian, cifrato ChaCha20-Poly1305
   con shk, AAD = header[4:12], nonce = 4 zeri + contatore 8 byte LE; in coda tag e
   ultimi 8 byte del nonce. Sync (0x90 primo, poi 0x80; tipo 0xD4) ogni secondo al
   controlPort, latenza 66150 campioni. POST /feedback ogni 2 s.
   Server timing NTP: richieste 0xD2, risposte 0xD3.
8. TEARDOWN.

## Stato e prossimi passi
- [x] Passo 1: Wi-Fi + GET /info dall'ESP32 (main.c, bplist.c).
- [x] Reti multiple: profili in NVS, scelta della rete col segnale migliore (verificato a casa;
      il secondo profilo, di un'altra rete, non ancora provato sul posto).
- [x] Passo 2: abbinamento transient con SRP su mbedTLS 4.1.1 (srp.c, pairing.c). Verificato
      contro srptools con `tools/gen_srp_vectors.py` (autotest sulla scheda con
      `-DPENNETTA_SRP_SELFTEST=1` o `#define` in main.c, 4 casi, ~0,5 s per calcolo SRP con
      l'acceleratore MPI) e poi sull'HomePod: la prova M2 coincide. La chiave di sessione
      (64 byte) e' in `key` in app_main(), pronta per il Passo 3.
      Particolarita' di srptools da rispettare: gli interi passati a un hash (A, B, S, hash
      usati come numeri) perdono gli zeri iniziali, il salt NO (resta bytes interi).
      In mbedTLS 4 i bignum si includono con "mbedtls/bignum.h" della porta ESP-IDF e gli
      hash con PSA (serve psa_crypto_init()).
- [x] Passo 3: canale cifrato, SETUP sessione, canale event (airplay.c, chan.c, crypto.c,
      timing.c, bplist.c con scrittore di plist). Verificato sull'HomePod: SETUP risponde con
      eventPort e il canale event si collega. HKDF-SHA512 e ChaCha20-Poly1305 verificati con
      vettori di `cryptography` (autotest con `PENNETTA_SRP_SELFTEST` a 1 in main.c).
      Serve `CONFIG_MBEDTLS_CHACHA20_C` e `CONFIG_MBEDTLS_CHACHAPOLY_C` (in sdkconfig.defaults).
      Il server timing NTP gia' risponde (0xD3). L'HomePod non manda eventi finche' non c'e'
      audio: i messaggi sul canale event si vedranno dopo RECORD.
      Prossimo: SETUP stream (shk, dataPort, controlPort), volume, sync, RECORD, FLUSH.
- [x] Passo 4: beep 440 Hz generato dall'ESP32 (stream.c). Verificato a orecchio sull'HomePod
      (2026-12-01): SETUP stream, volume, sync, RECORD, FLUSH, 626 pacchetti RTP
      cifrati in 5,0 s, feedback ogni 2 s, TEARDOWN. Il canale event riceve `POST /command`
      (~2 KB): il buffer del corpo deve essere di almeno 4096 byte (con 1024 il canale si chiudeva).
      Alla chiusura del TEARDOWN l'HomePod chiude il canale event (errno 128): normale.
- [x] Scheda audio USB -> HomePod (bridge.c, stream.c, third_party/usb_device_uac): funziona da
      Windows (2026-12-01). Porta USB NATIVA al PC; la porta di programmazione (usbmodem) al Mac.
      Driver UAC2 di Espressif copiato in `third_party/` (override_path in main/idf_component.yml)
      con tre modifiche: nome uscita = "Pennetta Bridge" (stringhe 4 e 5), feedback a frequenza
      fissa (FIFO_COUNT faceva suonare il PC allo 0,6% troppo piano -> buffer vuoto -> gracchi),
      lettura di tutto il FIFO a ogni turno. Dopo la correzione: 176.4 KB/s esatti, buffer stabile
      a ~75 ms, zero silenzi inseriti. Il numero di serie USB (CONFIG_UAC_TUSB_SERIAL_NUM) va
      cambiato se Windows tiene in cache un nome vecchio. Sessione AirPlay su richiesta: si apre
      quando arriva audio non silenzioso, si chiude dopo 10 s di silenzio.
      Latenza: anticipo dei pacchetti AIRPLAY_LATENCY_SAMPLES = 4410 (0,1 s), latencyMin 2205:
      accettati dall'HomePod. Ritardo percepito: 3-4 s con 1,5 s, ~2 s con 0,5 s, ~1 s con 0,1 s
      (resta quasi un secondo che sembra del buffer interno dell'HomePod). Da fare: leggere
      `arrivalToRenderLatencyMs` dal log (stream.c lo stampa) per confermare.
      Nota: aprire la seriale dal Mac RIAVVIA la scheda (il convertitore CH343 resetta l'ESP32):
      per i log usa un registratore in background avviato PRIMA di suonare.
- [ ] Prodotto (chiarito dall'utente): NON e' una cassa, e' un PONTE/gateway che permette ad Android
      e agli altri dispositivi di usare gli HomePod. Il telefono si collega alla scheda (Wi-Fi o BLE),
      che gestisce AirPlay con gli HomePod. Android non puo' installare app da solo: QR code verso
      il Play Store. Ordine proposto: (1) chiudere il test del ritardo, (2) configurazione senza
      app: SoftAP "Pennetta-Setup" + captive portal (Wi-Fi, password, scelta HomePod), (3) app Android
      che cattura l'audio di sistema (AudioPlaybackCapture, Android 10+) e lo manda alla scheda via
      Wi-Fi, con provisioning via BLE. PC Windows/Linux: scheda audio USB (gia' fatta). iPhone/Mac
      non ne hanno bisogno. L'ESP32-S3 NON ha Bluetooth classico: niente A2DP.
- [ ] Sorgenti confermate: Android (app) e Windows (scheda audio USB).
- [ ] Domani: (A) pubblicare su GitHub, (B) pensare all'hardware. Prima di pubblicare:
      - repository git creato; controllare che nessun segreto finisca nel repo
        (main/config.h e' nel .gitignore; creare `main/config.example.h` con segnaposto);
      - (fatto) i dati privati sono in CLAUDE.local.md, escluso da git;
      - licenza GPLv3 (LICENSE), SPDX nei sorgenti; third_party/usb_device_uac e' Apache-2.0
        (tenere license.txt), TinyUSB e' MIT, mbedTLS Apache-2.0: compatibili con la GPLv3;
      - nome "Pennetta Bridge" (scelto il 2026-12-02, prima era "Pennetta AirPlay"): "AirPlay" e "HomePod" sono
        marchi Apple, da non usare nel nome del prodotto, solo per descrivere la compatibilita'
        ("non affiliato ne' approvato da Apple"); verificare il marchio "Pennetta" (UIBM/EUIPO) e il dominio;
      - VID/PID USB 0x303A:0x8000 sono di prova Espressif: per la vendita serve un PID proprio;
      - README con collegamenti, build, e il fatto che e' un'implementazione non ufficiale.
      Hardware: nella versione finale c'e' una sola USB (la nativa, usata da TinyUSB per l'audio):
      niente convertitore USB-seriale, quindi flash con ROM bootloader (pulsante BOOT) + OTA;
      log via UART su pad di servizio. Moduli da valutare: ESP32-S3-MINI-1 / WROOM-1 (la PSRAM
      oggi non serve), antenna, LDO 3,3 V, ESD su D+/D-, LED di stato, pulsante.
- [ ] Gracchi in ufficio (2026-12-02): nella rete dell'ufficio con un HomePod diverso l'audio in tempo reale
      (UDP, tipo 96) a scatti, sia dalla scheda sia da `tools/homepod_ref.py`; da Mac in AirPlay normale
      (bufferizzato, TCP) e' pulitissimo. Ping 1400 byte a ritmo audio: 0 perdite su 300, 5,6 ms medi.
      Corretto lato scheda (log pulito): feedback e volume in un task a parte (`ctl_task` in bridge.c: il
      feedback bloccava l'invio fino a 345 ms), invii falliti con ENOMEM riprovati e non piu' fatali,
      buffer Wi-Fi TX dinamici 64, buffer di ritrasmissione da 64 pacchetti per le richieste 0xD5 (rimandati con
      0xD6), margine AIRPLAY_LATENCY_SAMPLES/latencyMin 11025 (0,25 s). Prossimo test: stessa scheda a casa;
      se a casa e' pulita il problema e' la rete dell'ufficio, altrimenti passare allo streaming bufferizzato
      (tipo 103, ALAC/AAC su TCP).
- [ ] Altre idee: ritardo audio regolabile (video), aggiornamenti OTA, scoperta HomePod via mDNS,
      piu' HomePod insieme, secondo profilo Wi-Fi (altra rete) ancora da provare.

# Modifiche rispetto a espressif/usb_device_uac 1.3.2

Questo componente (Apache-2.0, vedi `license.txt`) e' una copia modificata di
`espressif/usb_device_uac` versione 1.3.2 (https://components.espressif.com/components/espressif/usb_device_uac).
Modifiche del progetto Pennetta:

1. `tusb/usb_descriptors.c`: le stringhe delle interfacce 4 e 5 ("usb uac", "speaker") usano
   `CONFIG_UAC_TUSB_PRODUCT`, cosi' Windows mostra il nome del prodotto come nome dell'uscita audio.
2. `usb_device_uac.c`, `tud_audio_feedback_params_cb()`: feedback a frequenza fissa
   (`AUDIO_FEEDBACK_METHOD_FREQUENCY_FIXED`) invece di `FIFO_COUNT`. Con FIFO_COUNT il PC si
   adeguava alla velocita' con cui il driver svuotava il buffer (176 invece di 176,4 byte/ms)
   e mandava l'audio troppo piano.
3. `usb_device_uac.c`, `tud_audio_rx_done_isr()`: legge tutto il FIFO disponibile a ogni turno
   (multiplo di un campione stereo) invece di un numero fisso di byte, e non sovrascrive un
   blocco non ancora consegnato alla callback.

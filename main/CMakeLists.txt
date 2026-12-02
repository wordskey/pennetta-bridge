idf_component_register(SRCS "main.c" "bplist.c" "wifi_profiles.c" "srp.c" "pairing.c" "crypto.c" "chan.c" "timing.c" "airplay.c" "stream.c" "bridge.c"
                       INCLUDE_DIRS "."
                       PRIV_REQUIRES espressif__usb_device_uac mbedtls esp_timer esp_wifi esp_netif esp_event nvs_flash lwip log)

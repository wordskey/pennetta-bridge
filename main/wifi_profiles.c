// SPDX-License-Identifier: GPL-3.0-or-later
#include "wifi_profiles.h"
#include <stdlib.h>
#include <string.h>
#include "esp_log.h"
#include "esp_wifi.h"
#include "nvs.h"
#include "config.h"

static const char *TAG = "wifi_prof";
#define NS "wifi_prof"
#define SCAN_MAX 24

static wifi_profile_t s_list[WIFI_PROFILES_MAX];
static int s_n;
static int s_active = -1;

static esp_err_t save(void)
{
    nvs_handle_t h;
    esp_err_t e = nvs_open(NS, NVS_READWRITE, &h);
    if (e != ESP_OK) return e;
    e = nvs_set_u8(h, "n", (uint8_t)s_n);
    if (e == ESP_OK) e = nvs_set_blob(h, "list", s_list, sizeof(s_list));
    if (e == ESP_OK) e = nvs_commit(h);
    nvs_close(h);
    return e;
}

static void load(void)
{
    s_n = 0;
    memset(s_list, 0, sizeof(s_list));
    nvs_handle_t h;
    if (nvs_open(NS, NVS_READONLY, &h) != ESP_OK) return;
    uint8_t n = 0;
    size_t len = sizeof(s_list);
    if (nvs_get_u8(h, "n", &n) == ESP_OK && n <= WIFI_PROFILES_MAX &&
        nvs_get_blob(h, "list", s_list, &len) == ESP_OK && len == sizeof(s_list)) {
        s_n = n;
    } else {
        memset(s_list, 0, sizeof(s_list));
    }
    nvs_close(h);
}

static bool valid(const wifi_profile_t *p)
{
    size_t a = strnlen(p->ssid, sizeof(p->ssid));
    size_t b = strnlen(p->password, sizeof(p->password));
    size_t c = strnlen(p->homepod_ip, sizeof(p->homepod_ip));
    return a > 0 && a < sizeof(p->ssid) && b < sizeof(p->password) && c > 0 && c < sizeof(p->homepod_ip);
}

static int find(const char *ssid)
{
    for (int i = 0; i < s_n; i++)
        if (strcmp(s_list[i].ssid, ssid) == 0) return i;
    return -1;
}

esp_err_t wifi_profiles_init(void)
{
    load();
    if (s_n > 0) {
        ESP_LOGI(TAG, "%d profili Wi-Fi in NVS", s_n);
        return ESP_OK;
    }

    static const struct { const char *ssid, *password, *ip; } defaults[] = { WIFI_PROFILES_INIZIALI };
    for (size_t i = 0; i < sizeof(defaults) / sizeof(defaults[0]) && s_n < WIFI_PROFILES_MAX; i++) {
        if (strcmp(defaults[i].password, PASSWORD_DA_INSERIRE) == 0) {
            ESP_LOGW(TAG, "Profilo \"%s\" saltato: password da inserire in config.h", defaults[i].ssid);
            continue;
        }
        wifi_profile_t p = {0};
        if (strlen(defaults[i].ssid) >= sizeof(p.ssid) || strlen(defaults[i].password) >= sizeof(p.password) ||
            strlen(defaults[i].ip) >= sizeof(p.homepod_ip)) {
            ESP_LOGW(TAG, "Profilo %u di config.h troppo lungo, saltato", (unsigned)i);
            continue;
        }
        strcpy(p.ssid, defaults[i].ssid);
        strcpy(p.password, defaults[i].password);
        strcpy(p.homepod_ip, defaults[i].ip);
        if (valid(&p)) s_list[s_n++] = p;
    }
    if (s_n == 0) {
        ESP_LOGE(TAG, "Nessun profilo Wi-Fi utilizzabile in config.h");
        return ESP_ERR_NOT_FOUND;
    }
    ESP_LOGI(TAG, "NVS vuoto: caricati %d profili da config.h", s_n);
    return save();
}

int wifi_profiles_count(void) { return s_n; }

bool wifi_profiles_get(int index, wifi_profile_t *out)
{
    if (index < 0 || index >= s_n) return false;
    *out = s_list[index];
    return true;
}

esp_err_t wifi_profiles_add(const wifi_profile_t *p)
{
    if (!valid(p)) return ESP_ERR_INVALID_ARG;
    int i = find(p->ssid);
    if (i < 0) {
        if (s_n >= WIFI_PROFILES_MAX) return ESP_ERR_NO_MEM;
        i = s_n++;
    }
    s_list[i] = *p;
    return save();
}

esp_err_t wifi_profiles_remove(const char *ssid)
{
    int i = find(ssid);
    if (i < 0) return ESP_ERR_NOT_FOUND;
    for (int k = i; k < s_n - 1; k++) s_list[k] = s_list[k + 1];
    memset(&s_list[--s_n], 0, sizeof(s_list[0]));
    s_active = -1;
    return save();
}

bool wifi_profiles_select_best(void)
{
    wifi_scan_config_t sc = {0};
    esp_err_t e = esp_wifi_scan_start(&sc, true);
    if (e != ESP_OK) {
        ESP_LOGW(TAG, "Scansione fallita: %s", esp_err_to_name(e));
        return false;
    }
    wifi_ap_record_t *recs = calloc(SCAN_MAX, sizeof(*recs));
    if (!recs) return false;
    uint16_t n = SCAN_MAX;
    esp_wifi_scan_get_ap_records(&n, recs);  // libera anche la lista interna del driver

    int best = -1, best_rssi = -1000;
    for (int i = 0; i < n; i++) {
        int k = find((const char *)recs[i].ssid);
        if (k < 0) continue;
        ESP_LOGI(TAG, "Rete conosciuta in vista: \"%s\" (%d dBm)", s_list[k].ssid, recs[i].rssi);
        if (recs[i].rssi > best_rssi) {
            best_rssi = recs[i].rssi;
            best = k;
        }
    }
    free(recs);
    if (best < 0) return false;

    wifi_config_t wc = {0};
    strlcpy((char *)wc.sta.ssid, s_list[best].ssid, sizeof(wc.sta.ssid));
    strlcpy((char *)wc.sta.password, s_list[best].password, sizeof(wc.sta.password));
    wc.sta.scan_method = WIFI_ALL_CHANNEL_SCAN;
    wc.sta.sort_method = WIFI_CONNECT_AP_BY_SIGNAL;
    e = esp_wifi_set_config(WIFI_IF_STA, &wc);
    if (e != ESP_OK) {
        ESP_LOGW(TAG, "set_config fallita: %s", esp_err_to_name(e));
        return false;
    }
    s_active = best;
    return true;
}

const wifi_profile_t *wifi_profiles_active(void)
{
    return s_active >= 0 ? &s_list[s_active] : NULL;
}

// SPDX-License-Identifier: GPL-3.0-or-later
#include "timing.h"
#include <string.h>
#include <sys/time.h>
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/sockets.h"

static const char *TAG = "timing";
#define NTP_EPOCH 2208988800UL

static int s_sock = -1;
static volatile bool s_stop;
static volatile bool s_running;

void ntp_now(uint32_t *sec, uint32_t *frac)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    *sec = (uint32_t)(tv.tv_sec + NTP_EPOCH);
    *frac = (uint32_t)(((uint64_t)tv.tv_usec << 32) / 1000000);
}

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static void task(void *arg)
{
    uint8_t req[128], rsp[32];
    while (!s_stop) {
        struct sockaddr_in from;
        socklen_t fl = sizeof(from);
        int n = recvfrom(s_sock, req, sizeof(req), 0, (struct sockaddr *)&from, &fl);
        if (n < 32) continue;  // timeout o pacchetto troppo corto
        uint32_t s, f;
        ntp_now(&s, &f);
        memset(rsp, 0, sizeof(rsp));
        rsp[0] = 0x80;
        rsp[1] = 0xD3;
        rsp[3] = 0x07;
        memcpy(rsp + 8, req + 24, 8);  // il tempo di invio del client torna indietro
        put32(rsp + 16, s);
        put32(rsp + 20, f);
        put32(rsp + 24, s);
        put32(rsp + 28, f);
        sendto(s_sock, rsp, sizeof(rsp), 0, (struct sockaddr *)&from, fl);
    }
    close(s_sock);
    s_sock = -1;
    s_running = false;
    vTaskDelete(NULL);
}

int timing_start(void)
{
    if (s_running) return 0;
    s_sock = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_ANY), .sin_port = 0};
    struct timeval tv = {.tv_sec = 1};
    setsockopt(s_sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    socklen_t l = sizeof(a);
    if (s_sock < 0 || bind(s_sock, (struct sockaddr *)&a, sizeof(a)) != 0 ||
        getsockname(s_sock, (struct sockaddr *)&a, &l) != 0) {
        ESP_LOGE(TAG, "socket UDP non disponibile");
        if (s_sock >= 0) close(s_sock);
        s_sock = -1;
        return 0;
    }
    s_stop = false;
    s_running = true;
    if (xTaskCreate(task, "timing", 4096, NULL, 5, NULL) != pdPASS) {
        close(s_sock);
        s_sock = -1;
        s_running = false;
        return 0;
    }
    return ntohs(a.sin_port);
}

void timing_stop(void)
{
    s_stop = true;
    for (int i = 0; i < 30 && s_running; i++) vTaskDelay(pdMS_TO_TICKS(100));
}

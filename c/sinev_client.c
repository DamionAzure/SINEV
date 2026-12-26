#ifdef _WIN32
#define _CRT_RAND_S
#include <windows.h>
#define pause_ms(ms) Sleep(ms)
#else
#define _POSIX_C_SOURCE 200809L
#include <time.h>
static void pause_ms(int ms) { struct timespec t = {0, ms * 1000000L}; nanosleep(&t, NULL); }
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ads.h"
#include "sinev_client.h"

#define REGION 5353

/* Only these characters go into the JSON, so nothing needs escaping. */
static int safe(const char *s) {
    size_t n = s ? strlen(s) : 0;
    return n > 0 && n <= 64 && strspn(s,
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_") == n;
}

static int random_id(char id[33]) {
    unsigned char b[16];
#ifdef _WIN32
    for (int i = 0; i < 16; i++) { unsigned int v; if (rand_s(&v)) return -1; b[i] = (unsigned char)v; }
#else
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) return -1;
    size_t n = fread(b, 1, sizeof b, f);
    fclose(f);
    if (n != sizeof b) return -1;
#endif
    for (int i = 0; i < 16; i++) snprintf(id + 2 * i, 3, "%02x", b[i]);
    return 0;
}

int sinev_get(const char *token, const char *const *groups, size_t ngroups,
              char *out, size_t out_size) {
    char req[4096], id[33];
    if (!safe(token) || !groups || !ngroups || ngroups > 32 || !out || !out_size) return -1;
    int len = snprintf(req, sizeof req, "{\"version\":1,\"token\":\"%s\",\"groups\":[", token);
    for (size_t i = 0; i < ngroups; i++) {
        if (!safe(groups[i])) return -1;
        len += snprintf(req + len, sizeof req - len, "%s\"%s\"", i ? "," : "", groups[i]);
    }
    len += snprintf(req + len, sizeof req - len, "]}");

    if (random_id(id) != 0) return -3;
    if (ADS_Attach(REGION) != ADS_OK) return -2;
    int result = -3;
    /* to 0 = SINEV, from 1 = client, address auto-assigned */
    if (ADS_Send(REGION, 0, 1, 0, 0, "call", "sinev", "json", id, req, (uint32_t)len) >= 0) {
        ADSMessage m;
        result = -4;
        for (int i = 0; i < 1500; i++) {
            if (ADS_ReceiveByKeyFiltered(REGION, id, "reply", NULL, &m) == ADS_OK) {
                result = m.value_len < out_size ? 0 : -5;
                if (result == 0) { memcpy(out, m.value, m.value_len); out[m.value_len] = '\0'; }
                ADS_FreeMessage(&m);
                break;
            }
            pause_ms(2);
        }
        if (result == -4 && ADS_ReceiveByKeyFiltered(REGION, id, "call", NULL, &m) == ADS_OK)
            ADS_FreeMessage(&m); /* do not leave the token behind */
    }
    ADS_Destroy(REGION);
    return result;
}

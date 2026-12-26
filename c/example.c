#include <stdio.h>
#include <stdlib.h>
#include "sinev_client.h"

int main(int argc, char **argv) {
    static char reply[65536];
    const char *token = getenv("SINEV_TOKEN");
    if (argc < 2 || !token) { fprintf(stderr, "usage: SINEV_TOKEN=... example <group>...\n"); return 1; }
    int r = sinev_get(token, (const char *const *)(argv + 1), (size_t)(argc - 1), reply, sizeof reply);
    if (r != 0) { fprintf(stderr, "sinev_get failed: %d\n", r); return 1; }
    puts(reply);
    return 0;
}

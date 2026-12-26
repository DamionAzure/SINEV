#ifndef SINEV_CLIENT_H
#define SINEV_CLIENT_H
#include <stddef.h>

/* Asks SINEV for `groups`. On 0, `out` holds the NUL-terminated JSON reply
 * (which may itself report an error or denied groups).
 * -1 bad argument, -2 not running, -3 send failed, -4 timeout,
 * -5 `out` too small. */
int sinev_get(const char *token, const char *const *groups, size_t ngroups,
              char *out, size_t out_size);
#endif

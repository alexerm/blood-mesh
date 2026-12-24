#ifndef BM_FALLBACK_H
#define BM_FALLBACK_H
#include <stddef.h>
#include <stdint.h>
int bm_fallback(uint32_t server, const uint8_t *host, size_t host_len,
                uint32_t tcp_port, uint32_t udp_port, uint32_t local_port);
#endif

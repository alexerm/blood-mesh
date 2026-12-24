/* Packet I/O in batches. One buffer holds the packets of a batch and four numbers describe each one:
   where it starts, its length, and the address and port on the other side (host byte order; unused
   for the tunnel device). `mn` counts numbers, so a batch holds at most mn / 4 packets. */
#ifndef BM_IO_H
#define BM_IO_H
#include <stddef.h>
#include <stdint.h>

enum { AT, LEN, IP, PORT, WORDS };

/* A packet from the tunnel device has this much free space around it, enough to encrypt it where it
   lies and to put a relay header in front. No other packet of the batch uses that space. */
#define HEAD 24
#define TAIL 32
/* The largest datagram or packet this program handles. */
#define PACKET 2048

/* Datagrams waiting on a socket. Returns their number, 0 when none waits. Never blocks. */
int bm_udp_read(int fd, uint8_t *b, size_t bn, uint32_t *m, size_t mn);

/* Sends datagrams in order. `connected` sockets ignore the addresses. Returns 0, or -1 when a
   connected socket no longer works. A datagram that finds a full queue is lost, as on any network. */
int bm_udp_write(int fd, uint32_t connected, const uint8_t *b, size_t bn, const uint32_t *m, size_t mn);

/* IPv4 packets that this machine sends into the mesh. Returns their number, 0 when none waits. */
int bm_tun_read(int fd, uint8_t *b, size_t bn, uint32_t *m, size_t mn);

/* Hands IPv4 packets to this machine, in order. */
void bm_tun_write(int fd, const uint8_t *b, size_t bn, const uint32_t *m, size_t mn);

/* Whether packet `m` lies inside a buffer of `bn` bytes. */
static inline int inside(const uint32_t *m, size_t bn) { return m[AT] <= bn && m[LEN] <= bn - m[AT]; }
#endif

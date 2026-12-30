/* What mesh changes on this system, apart from the tunnel device itself. */
#ifndef BM_SYSTEM_H
#define BM_SYSTEM_H
#include <stddef.h>
#include <stdint.h>

/* Starts a helper process that keeps root rights when mesh gives them up. Returns a descriptor for
   bm_system_apply, or -1. The helper trusts nothing it reads: it accepts only the lines below, only
   for the device `tun`, and runs programs with fixed paths and arguments, never a shell. When the
   descriptor closes, also after a crash of mesh, it takes back everything it changed and ends. Only
   the block of an exit stays: public traffic is refused until a new helper applied its first text, on
   Linux one for a device of the same name, or until bm_system_unblock. On Linux the helper also
   restores what others change in between. */
int bm_system_start(int tun);

/* Makes the system match `text`, the complete wanted state, and waits until that is done. Lines:
     address IP                  this device's address; also sets MTU 1280 and brings the device up
     address6 IP                 this device's IPv6 address under fd00::/8, with the /48 around it as
                                 a route into the device
     route RANGE                 traffic to RANGE goes into the device
     route6 RANGE                the same for the IPv6 /48 of another mesh
     exit                        public traffic goes into the device, and public IPv6 is refused;
                                 sockets marked with bm_bypass keep using the normal network.
                                 Without an address, public IPv4 is refused too
     dns IP DOMAIN...            names under these domains are asked at IP. The first is this
                                 mesh; another one is left out while a running mesh has it
     forward FROM TO             this system passes packets between the device and TO, for sources in
                                 FROM, and hides them behind its own address. Never leads to a mesh
     forward FROM exit           the same for public addresses
     forward6 FROM TO            passes packets both ways between the /48 of this mesh and that of
                                 another one on this system, and waits until that one runs. Linux only
   Returns 0, or -1 when a line was refused or a step failed. It then still tries the other lines,
   except that a failed `exit` leaves public traffic blocked, not outside the tunnel. More than 1024
   lines or 64 KB change nothing. */
int bm_system_apply(int fd, const uint8_t *text, size_t n);

/* Lifts the blocks of meshes that do not run any more. Needs root. Returns 0, also when there is
   nothing to lift, or -1 when a block is still there. */
int bm_system_unblock(void);

/* The ranges that this system's addresses and routes already use, two numbers each: network and
   prefix length. Leaves out the device `tun`, default routes, loopback, link-local and multicast.
   Returns how many ranges there are. */
int bm_system_ranges(int tun, uint32_t *out, size_t n);

/* This system's IPv4 addresses, without those of loopback and of tunnels, ours or others. Returns how
   many there are. */
int bm_system_addresses(uint32_t *out, size_t n);

/* Whether the packets of a socket stay outside the tunnel while `exit` is on. Linux: a mark, which
   needs root once and is then fixed. macOS: the interface of the default route, set again after a
   change of network. */
int bm_bypass(int fd, uint32_t on);
#endif

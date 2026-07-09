#ifndef ROUTER_TYPES_H
#define ROUTER_TYPES_H

#include "lib.h"

/* A raw packet held in the ARP wait queue while its next hop's
 * MAC address is being resolved. */
struct packet_info {
    char data[MAX_PACKET_LEN];
    size_t len;
};

#endif /* ROUTER_TYPES_H */

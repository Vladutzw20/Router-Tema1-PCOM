#ifndef ICMP_H
#define ICMP_H

#include <stdint.h>

/* Builds and sends a fresh ICMP error packet (Time Exceeded or
 * Destination Unreachable) in response to a dropped packet. */
void send_icmp_error(uint8_t type, uint8_t code, char *old_buf, int interface);

#endif /* ICMP_H */

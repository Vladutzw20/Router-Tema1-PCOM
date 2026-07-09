#include "icmp.h"
#include "protocols.h"
#include "lib.h"
#include <string.h>
#include <arpa/inet.h>

/* Task 4: ICMP error reporting.
 *
 * Builds a new ICMP packet (Time Exceeded / Destination Unreachable)
 * carrying the original IPv4 header plus the first 8 bytes of the
 * original payload, as required by RFC 792. */
void send_icmp_error(uint8_t type, uint8_t code, char *old_buf, int interface)
{
    char new_buf[MAX_PACKET_LEN];

    struct ether_hdr *old_eth = (struct ether_hdr *)old_buf;
    struct ip_hdr *old_ip = (struct ip_hdr *)(old_buf + sizeof(struct ether_hdr));

    size_t new_len = sizeof(struct ether_hdr) + sizeof(struct ip_hdr) +
                      sizeof(struct icmp_hdr) + sizeof(struct ip_hdr) + 8;

    struct ether_hdr *new_eth = (struct ether_hdr *)new_buf;
    struct ip_hdr *new_ip = (struct ip_hdr *)(new_buf + sizeof(struct ether_hdr));
    struct icmp_hdr *new_icmp = (struct icmp_hdr *)(new_buf + sizeof(struct ether_hdr) + sizeof(struct ip_hdr));

    void *payload = (void *)(new_buf + sizeof(struct ether_hdr) + sizeof(struct ip_hdr) + sizeof(struct icmp_hdr));
    memcpy(payload, old_ip, sizeof(struct ip_hdr) + 8);

    memset(new_icmp, 0, sizeof(struct icmp_hdr));
    new_icmp->mtype = type;
    new_icmp->mcode = code;
    new_icmp->check = 0;
    new_icmp->check = htons(checksum((uint16_t *)new_icmp, sizeof(struct icmp_hdr) + sizeof(struct ip_hdr) + 8));

    memcpy(new_ip, old_ip, sizeof(struct ip_hdr));
    new_ip->tot_len = htons(sizeof(struct ip_hdr) + sizeof(struct icmp_hdr) + sizeof(struct ip_hdr) + 8);
    new_ip->proto = 1;
    new_ip->ttl = 64;
    new_ip->dest_addr = old_ip->source_addr;

    struct in_addr my_ip;
    inet_pton(AF_INET, get_interface_ip(interface), &my_ip);
    new_ip->source_addr = my_ip.s_addr;

    new_ip->checksum = 0;
    new_ip->checksum = htons(checksum((uint16_t *)new_ip, sizeof(struct ip_hdr)));

    memcpy(new_eth->ethr_dhost, old_eth->ethr_shost, 6);
    get_interface_mac(interface, new_eth->ethr_shost);
    new_eth->ethr_type = htons(0x0800);

    send_to_link(new_len, new_buf, interface);
}

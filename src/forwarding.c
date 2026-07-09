#include "forwarding.h"
#include "arp.h"
#include "icmp.h"
#include "router_types.h"
#include "lib.h"
#include <string.h>
#include <stdlib.h>
#include <arpa/inet.h>

void handle_ipv4(char *buf, size_t len, int interface,
                  struct trie_node *rtable_root,
                  struct arp_table_entry *arp_cache, int arp_cache_len,
                  queue *arp_queue)
{
    struct ether_hdr *eth_hdr = (struct ether_hdr *)buf;
    struct ip_hdr *ip_hdr = (struct ip_hdr *)(buf + sizeof(struct ether_hdr));

    size_t ip_len = ip_hdr->ihl * 4;

    struct in_addr my_ip_addr;
    inet_pton(AF_INET, get_interface_ip(interface), &my_ip_addr);

    if (ip_hdr->dest_addr == my_ip_addr.s_addr) {
        /* Packet addressed to the router itself: only Echo Request
         * is handled, answered in place as an Echo Reply. */
        if (ip_hdr->proto == 1) {
            struct icmp_hdr *icmp = (struct icmp_hdr *)(buf + sizeof(struct ether_hdr) + ip_len);
            if (icmp->mtype == 8 && icmp->mcode == 0) {
                icmp->mtype = 0;
                icmp->check = 0;
                icmp->check = htons(checksum((uint16_t *)icmp, len - sizeof(struct ether_hdr) - ip_len));

                uint32_t aux_ip = ip_hdr->source_addr;
                ip_hdr->source_addr = ip_hdr->dest_addr;
                ip_hdr->dest_addr = aux_ip;

                ip_hdr->checksum = 0;
                ip_hdr->checksum = htons(checksum((uint16_t *)ip_hdr, ip_len));

                uint8_t aux_mac[6];
                memcpy(aux_mac, eth_hdr->ethr_dhost, 6);
                memcpy(eth_hdr->ethr_dhost, eth_hdr->ethr_shost, 6);
                memcpy(eth_hdr->ethr_shost, aux_mac, 6);

                send_to_link(len, buf, interface);
            }
        }
        return;
    }

    /* RFC 1071 checksum validation. */
    uint16_t old_check = ip_hdr->checksum;
    ip_hdr->checksum = 0;
    if (ntohs(old_check) != checksum((uint16_t *)ip_hdr, ip_len))
        return;

    /* TTL handling: drop and report if the packet has expired. */
    if (ip_hdr->ttl <= 1) {
        send_icmp_error(11, 0, buf, interface);
        return;
    }
    ip_hdr->ttl--;

    /* Longest Prefix Match lookup. */
    struct route_table_entry *best_route = get_best_route(rtable_root, ip_hdr->dest_addr);
    if (best_route == NULL) {
        send_icmp_error(3, 0, buf, interface);
        return;
    }

    ip_hdr->checksum = 0;
    ip_hdr->checksum = htons(checksum((uint16_t *)ip_hdr, ip_len));

    uint32_t target_ip = best_route->next_hop;
    if (target_ip == 0)
        target_ip = ip_hdr->dest_addr;

    uint8_t *next_hop_mac = get_mac_from_cache(target_ip, arp_cache, arp_cache_len);

    if (next_hop_mac != NULL) {
        /* Cache hit: re-encapsulate and send immediately. */
        memcpy(eth_hdr->ethr_dhost, next_hop_mac, 6);
        get_interface_mac(best_route->interface, eth_hdr->ethr_shost);
        send_to_link(len, buf, best_route->interface);
    } else {
        /* Cache miss: queue the packet and resolve via ARP. */
        struct packet_info *pkt = malloc(sizeof(struct packet_info));
        memcpy(pkt->data, buf, len);
        pkt->len = len;

        queue_enq(*arp_queue, pkt);
        send_arp_request(target_ip, best_route->interface);
    }
}

#include "arp.h"
#include "router_types.h"
#include "lib.h"
#include <string.h>
#include <stdlib.h>
#include <arpa/inet.h>

uint8_t *get_mac_from_cache(uint32_t ip, struct arp_table_entry *arp_cache, int arp_cache_len)
{
    for (int i = 0; i < arp_cache_len; i++) {
        if (arp_cache[i].ip == ip)
            return arp_cache[i].mac;
    }
    return NULL;
}

void send_arp_request(uint32_t target_ip, int interface)
{
    char new_buf[MAX_PACKET_LEN];
    size_t new_len = sizeof(struct ether_hdr) + sizeof(struct arp_hdr);

    struct ether_hdr *eth = (struct ether_hdr *)new_buf;
    struct arp_hdr *arp = (struct arp_hdr *)(new_buf + sizeof(struct ether_hdr));

    uint8_t broadcast_mac[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    memcpy(eth->ethr_dhost, broadcast_mac, 6);
    get_interface_mac(interface, eth->ethr_shost);
    eth->ethr_type = htons(0x0806);

    arp->hw_type = htons(1);
    arp->proto_type = htons(0x0800);
    arp->hw_len = 6;
    arp->proto_len = 4;
    arp->opcode = htons(1);

    get_interface_mac(interface, arp->shwa);
    struct in_addr my_ip;
    inet_pton(AF_INET, get_interface_ip(interface), &my_ip);
    arp->sprotoa = my_ip.s_addr;

    memset(arp->thwa, 0, 6);
    arp->tprotoa = target_ip;

    send_to_link(new_len, new_buf, interface);
}

void handle_arp(char *buf, size_t len, int interface,
                 struct arp_table_entry *arp_cache, int *arp_cache_len,
                 queue *arp_queue, struct trie_node *rtable_root)
{
    struct ether_hdr *eth = (struct ether_hdr *)buf;
    struct arp_hdr *arp = (struct arp_hdr *)(buf + sizeof(struct ether_hdr));

    struct in_addr my_ip;
    inet_pton(AF_INET, get_interface_ip(interface), &my_ip);

    if (arp->tprotoa != my_ip.s_addr)
        return;

    if (ntohs(arp->opcode) == 1) {
        /* ARP Request addressed to us: reply in place. */
        arp->opcode = htons(2);

        memcpy(arp->thwa, arp->shwa, 6);
        arp->tprotoa = arp->sprotoa;

        get_interface_mac(interface, arp->shwa);
        arp->sprotoa = my_ip.s_addr;

        memcpy(eth->ethr_dhost, eth->ethr_shost, 6);
        memcpy(eth->ethr_shost, arp->shwa, 6);

        send_to_link(len, buf, interface);
    } else if (ntohs(arp->opcode) == 2) {
        /* ARP Reply: cache the mapping, then flush any queued
         * packets that were waiting on this exact IP. */
        arp_cache[*arp_cache_len].ip = arp->sprotoa;
        memcpy(arp_cache[*arp_cache_len].mac, arp->shwa, 6);
        (*arp_cache_len)++;

        queue temp_q = create_queue();

        while (!queue_empty(*arp_queue)) {
            struct packet_info *pkt = (struct packet_info *)queue_deq(*arp_queue);
            struct ether_hdr *pkt_eth = (struct ether_hdr *)pkt->data;
            struct ip_hdr *pkt_ip = (struct ip_hdr *)(pkt->data + sizeof(struct ether_hdr));

            struct route_table_entry *rt = get_best_route(rtable_root, pkt_ip->dest_addr);
            uint32_t target_ip = (rt != NULL && rt->next_hop != 0) ? rt->next_hop : pkt_ip->dest_addr;

            if (rt != NULL && target_ip == arp->sprotoa) {
                memcpy(pkt_eth->ethr_dhost, arp->shwa, 6);
                get_interface_mac(rt->interface, pkt_eth->ethr_shost);
                send_to_link(pkt->len, pkt->data, rt->interface);
                free(pkt);
            } else {
                queue_enq(temp_q, pkt);
            }
        }
        free(*arp_queue);
        *arp_queue = temp_q;
    }
}

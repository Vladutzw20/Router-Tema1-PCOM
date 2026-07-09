#include "trie.h"
#include "arp.h"
#include "forwarding.h"
#include "lib.h"
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>

int main(int argc, char *argv[])
{
    char buf[MAX_PACKET_LEN];
    init(argv + 2, argc - 2);

    struct route_table_entry *rtable = malloc(sizeof(struct route_table_entry) * 100000);
    DIE(rtable == NULL, "Error allocating rtable");
    int rtable_len = read_rtable(argv[1], rtable);

    struct trie_node *rtable_root = create_trie_node();
    for (int i = 0; i < rtable_len; i++)
        insert_route(rtable_root, &rtable[i]);

    struct arp_table_entry arp_cache[100];
    int arp_cache_len = 0;
    queue arp_queue = create_queue();

    while (1) {
        size_t interface;
        size_t len;

        interface = recv_from_any_link(buf, &len);
        DIE(interface < 0, "recv_from_any_links");

        struct ether_hdr *eth_hdr = (struct ether_hdr *)buf;
        if (len < sizeof(struct ether_hdr))
            continue;

        uint8_t my_mac[6];
        get_interface_mac(interface, my_mac);
        uint8_t broadcast_mac[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

        int is_for_me = (memcmp(eth_hdr->ethr_dhost, my_mac, 6) == 0);
        int is_broadcast = (memcmp(eth_hdr->ethr_dhost, broadcast_mac, 6) == 0);

        if (!is_for_me && !is_broadcast)
            continue;

        uint16_t eth_type = ntohs(eth_hdr->ethr_type);

        if (eth_type == 0x0800) {
            handle_ipv4(buf, len, interface, rtable_root, arp_cache, arp_cache_len, &arp_queue);
        } else if (eth_type == 0x0806) {
            handle_arp(buf, len, interface, arp_cache, &arp_cache_len, &arp_queue, rtable_root);
        }
    }

    return 0;
}

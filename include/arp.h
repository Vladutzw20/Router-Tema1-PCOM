#ifndef ARP_H
#define ARP_H

#include "protocols.h"
#include "lib.h"
#include "trie.h"
#include "queue.h"
#include <stdint.h>

/* Task 3: Dynamic ARP resolution — cache lookup, request
 * generation, reply handling, and the wait-queue flush. */

uint8_t *get_mac_from_cache(uint32_t ip, struct arp_table_entry *arp_cache, int arp_cache_len);

void send_arp_request(uint32_t target_ip, int interface);

void handle_arp(char *buf, size_t len, int interface,
                 struct arp_table_entry *arp_cache, int *arp_cache_len,
                 queue *arp_queue, struct trie_node *rtable_root);

#endif /* ARP_H */

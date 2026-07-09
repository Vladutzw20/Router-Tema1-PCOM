#ifndef FORWARDING_H
#define FORWARDING_H

#include "trie.h"
#include "lib.h"
#include "queue.h"
#include <stddef.h>

/* Task 1: IPv4 dataplane. Validates, decrements TTL, looks up the
 * route, and either forwards the packet or queues it pending ARP
 * resolution. Delegates ICMP self-addressed traffic and error
 * reporting to the icmp module. */
void handle_ipv4(char *buf, size_t len, int interface,
                  struct trie_node *rtable_root,
                  struct arp_table_entry *arp_cache, int arp_cache_len,
                  queue *arp_queue);

#endif /* FORWARDING_H */

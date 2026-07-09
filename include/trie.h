#ifndef TRIE_H
#define TRIE_H

#include "protocols.h"
#include <stdint.h>

/* Binary trie over the bits of an IPv4 address, used for
 * Longest Prefix Match (LPM) routing table lookups. */
struct trie_node {
    struct trie_node *left;
    struct trie_node *right;
    struct route_table_entry *entry;
};

struct trie_node *create_trie_node(void);
void insert_route(struct trie_node *root, struct route_table_entry *route);
struct route_table_entry *get_best_route(struct trie_node *root, uint32_t dest_ip);

#endif /* TRIE_H */

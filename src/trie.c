#include "trie.h"
#include "router_types.h"
#include <arpa/inet.h>
#include <stdlib.h>

/* Task 2: Longest Prefix Match via a binary Trie.
 *
 * Instead of scanning the routing table linearly, routes are stored
 * in a trie walked bit-by-bit over the IPv4 address. Lookup cost is
 * therefore O(1) with respect to the number of routing table entries,
 * bounded only by the 32-bit address length. */

struct trie_node *create_trie_node(void)
{
    return calloc(1, sizeof(struct trie_node));
}

void insert_route(struct trie_node *root, struct route_table_entry *route)
{
    struct trie_node *curr = root;
    uint32_t prefix_host = ntohl(route->prefix);
    uint32_t mask_host = ntohl(route->mask);

    int prefix_len = 0;
    while (mask_host > 0) {
        prefix_len++;
        mask_host <<= 1;
    }

    for (int i = 0; i < prefix_len; i++) {
        int bit = (prefix_host >> (31 - i)) & 1;
        if (bit == 0) {
            if (!curr->left)
                curr->left = create_trie_node();
            curr = curr->left;
        } else {
            if (!curr->right)
                curr->right = create_trie_node();
            curr = curr->right;
        }
    }
    curr->entry = route;
}

struct route_table_entry *get_best_route(struct trie_node *root, uint32_t dest_ip)
{
    struct trie_node *curr = root;
    struct route_table_entry *best_match = NULL;
    uint32_t host_ip = ntohl(dest_ip);

    for (int i = 0; i < 32; i++) {
        if (curr->entry != NULL)
            best_match = curr->entry;

        int bit = (host_ip >> (31 - i)) & 1;
        if (bit == 0) {
            if (!curr->left)
                break;
            curr = curr->left;
        } else {
            if (!curr->right)
                break;
            curr = curr->right;
        }
    }

    if (curr != NULL && curr->entry != NULL)
        best_match = curr->entry;

    return best_match;
}

#include "protocols.h"
#include "queue.h"
#include "lib.h"
#include <string.h>
#include <arpa/inet.h>
#include <stdlib.h>
#include <stdio.h>

/* ==========================================================
 * 1. STRUCTURI DE DATE ȘI VARIABILE GLOBALE
 * ========================================================== */

struct trie_node {
    struct trie_node *left;
    struct trie_node *right;
    struct route_table_entry *entry;
};

struct packet_info {
    char data[MAX_PACKET_LEN];
    size_t len;
};

struct trie_node *rtable_root;
struct route_table_entry *rtable;
int rtable_len;

struct arp_table_entry arp_cache[100];
int arp_cache_len = 0;

queue arp_queue;

/* ==========================================================
 * 2. FUNCȚII PENTRU TRIE (LONGEST PREFIX MATCH)
 * ========================================================== */

struct trie_node* create_trie_node() {
    return calloc(1, sizeof(struct trie_node));
}

void insert_route(struct trie_node *root, struct route_table_entry *route) {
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
            if (!curr->left) curr->left = create_trie_node();
            curr = curr->left;
        } else {
            if (!curr->right) curr->right = create_trie_node();
            curr = curr->right;
        }
    }
    curr->entry = route; 
}

struct route_table_entry* get_best_route(struct trie_node *root, uint32_t dest_ip) {
    struct trie_node *curr = root;
    struct route_table_entry *best_match = NULL;
    uint32_t host_ip = ntohl(dest_ip);

    for (int i = 0; i < 32; i++) {
        if (curr->entry != NULL) {
            best_match = curr->entry;
        }
        
        int bit = (host_ip >> (31 - i)) & 1;
        if (bit == 0) {
            if (!curr->left) break;
            curr = curr->left;
        } else {
            if (!curr->right) break;
            curr = curr->right;
        }
    }
    
    if (curr != NULL && curr->entry != NULL) {
        best_match = curr->entry;
    }
    
    return best_match;
}

/* ==========================================================
 * 3. FUNCȚII PENTRU ICMP (ERORI)
 * ========================================================== */

void send_icmp_error(uint8_t type, uint8_t code, char *old_buf, int interface) {
    char new_buf[MAX_PACKET_LEN];
    
    struct ether_hdr *old_eth = (struct ether_hdr *)old_buf;
    struct ip_hdr *old_ip = (struct ip_hdr *)(old_buf + sizeof(struct ether_hdr));
    
    size_t new_len = sizeof(struct ether_hdr) + sizeof(struct ip_hdr) + 
                     sizeof(struct icmp_hdr) + sizeof(struct ip_hdr) + 8;
                     
    struct ether_hdr *new_eth = (struct ether_hdr *)new_buf;
    struct ip_hdr *new_ip = (struct ip_hdr *)(new_buf + sizeof(struct ether_hdr));
    struct icmp_hdr *new_icmp = (struct icmp_hdr *)(new_buf + sizeof(struct ether_hdr) + sizeof(struct ip_hdr));
    
    // Dovada (payload-ul ICMP)
    void *payload = (void *)(new_buf + sizeof(struct ether_hdr) + sizeof(struct ip_hdr) + sizeof(struct icmp_hdr));
    memcpy(payload, old_ip, sizeof(struct ip_hdr) + 8);
    
    // Header ICMP
    memset(new_icmp, 0, sizeof(struct icmp_hdr));
    new_icmp->mtype = type;
    new_icmp->mcode = code;
    new_icmp->check = 0;
    new_icmp->check = htons(checksum((uint16_t *)new_icmp, sizeof(struct icmp_hdr) + sizeof(struct ip_hdr) + 8));
    
    // Header IP Nou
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
    
    // Header Ethernet Nou
    memcpy(new_eth->ethr_dhost, old_eth->ethr_shost, 6);
    get_interface_mac(interface, new_eth->ethr_shost);
    new_eth->ethr_type = htons(0x0800);
    
    send_to_link(new_len, new_buf, interface);
}

/* ==========================================================
 * 4. FUNCȚII PENTRU ARP (CACHE & REQUEST)
 * ========================================================== */

uint8_t* get_mac_from_cache(uint32_t ip) {
    for (int i = 0; i < arp_cache_len; i++) {
        if (arp_cache[i].ip == ip) {
            return arp_cache[i].mac;
        }
    }
    return NULL;
}

void send_arp_request(uint32_t target_ip, int interface) {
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
    arp->opcode = htons(1); // REQUEST

    get_interface_mac(interface, arp->shwa);
    struct in_addr my_ip;
    inet_pton(AF_INET, get_interface_ip(interface), &my_ip);
    arp->sprotoa = my_ip.s_addr;

    memset(arp->thwa, 0, 6);
    arp->tprotoa = target_ip;

    send_to_link(new_len, new_buf, interface);
}

void handle_arp(char *buf, size_t len, int interface) {
    struct ether_hdr *eth = (struct ether_hdr *)buf;
    struct arp_hdr *arp = (struct arp_hdr *)(buf + sizeof(struct ether_hdr));

    struct in_addr my_ip;
    inet_pton(AF_INET, get_interface_ip(interface), &my_ip);

    if (arp->tprotoa == my_ip.s_addr) {
        if (ntohs(arp->opcode) == 1) { // Am primit Request, dam Reply
            arp->opcode = htons(2); 
            
            memcpy(arp->thwa, arp->shwa, 6);
            arp->tprotoa = arp->sprotoa;
            
            get_interface_mac(interface, arp->shwa);
            arp->sprotoa = my_ip.s_addr;
            
            memcpy(eth->ethr_dhost, eth->ethr_shost, 6);
            memcpy(eth->ethr_shost, arp->shwa, 6);
            
            send_to_link(len, buf, interface);
        }
        else if (ntohs(arp->opcode) == 2) { // Am primit Reply
            arp_cache[arp_cache_len].ip = arp->sprotoa;
            memcpy(arp_cache[arp_cache_len].mac, arp->shwa, 6);
            arp_cache_len++;
            
            queue temp_q = create_queue();
            
            while (!queue_empty(arp_queue)) {
                struct packet_info *pkt = (struct packet_info *)queue_deq(arp_queue);
                struct ether_hdr *pkt_eth = (struct ether_hdr *)pkt->data;
                struct ip_hdr *pkt_ip = (struct ip_hdr *)(pkt->data + sizeof(struct ether_hdr));
                
                struct route_table_entry *rt = get_best_route(rtable_root, pkt_ip->dest_addr);
                
                // Determinam adresa IP tinta (pentru conexiuni directe next_hop e 0)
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
            free(arp_queue);
            arp_queue = temp_q;
        }
    }
}

/* ==========================================================
 * 5. PROCESARE IPv4 (CU REPARAȚIILE PENTRU CHECKSUM)
 * ========================================================== */

void handle_ipv4(char *buf, size_t len, int interface) {
    struct ether_hdr *eth_hdr = (struct ether_hdr *) buf;
    struct ip_hdr *ip_hdr = (struct ip_hdr *)(buf + sizeof(struct ether_hdr));

    size_t ip_len = ip_hdr->ihl * 4;

    struct in_addr my_ip_addr;
    inet_pton(AF_INET, get_interface_ip(interface), &my_ip_addr);
    
    // 1. E pentru mine? (Posibil Ping)
    if (ip_hdr->dest_addr == my_ip_addr.s_addr) {
        if (ip_hdr->proto == 1) { 
            struct icmp_hdr *icmp = (struct icmp_hdr *)(buf + sizeof(struct ether_hdr) + ip_len);
            if (icmp->mtype == 8 && icmp->mcode == 0) { // Echo Request
                icmp->mtype = 0; // Echo Reply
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

    // 2. Verificare Checksum (FIXAT - Host Order)
    uint16_t old_check = ip_hdr->checksum;
    ip_hdr->checksum = 0;
    if (ntohs(old_check) != checksum((uint16_t *)ip_hdr, ip_len)) {
        return; 
    }

    // 3. Verificare TTL
    if (ip_hdr->ttl <= 1) {
        send_icmp_error(11, 0, buf, interface);
        return; 
    }
    ip_hdr->ttl--;

    // 4. Cautare in Tabela de Rutare (LPM)
    struct route_table_entry *best_route = get_best_route(rtable_root, ip_hdr->dest_addr);
    if (best_route == NULL) {
        send_icmp_error(3, 0, buf, interface);
        return; 
    }

    // 5. Actualizare Checksum
    ip_hdr->checksum = 0; 
    ip_hdr->checksum = htons(checksum((uint16_t *)ip_hdr, ip_len)); 

    // 6. Stabilire Target ARP (Daca conexiunea e directa, next_hop e 0)
    uint32_t target_ip = best_route->next_hop;
    if (target_ip == 0) {
        target_ip = ip_hdr->dest_addr;
    }

    // 7. Trimitere / Interogare ARP
    uint8_t *next_hop_mac = get_mac_from_cache(target_ip);

    if (next_hop_mac != NULL) {
        memcpy(eth_hdr->ethr_dhost, next_hop_mac, 6);
        get_interface_mac(best_route->interface, eth_hdr->ethr_shost);
        send_to_link(len, buf, best_route->interface);
    } else {
        struct packet_info *pkt = malloc(sizeof(struct packet_info));
        memcpy(pkt->data, buf, len);
        pkt->len = len;
        
        queue_enq(arp_queue, pkt);
        send_arp_request(target_ip, best_route->interface);
    }
}

/* ==========================================================
 * 6. BUCLA PRINCIPALĂ
 * ========================================================== */

int main(int argc, char *argv[])
{
    char buf[MAX_PACKET_LEN];
    init(argv + 2, argc - 2);

    // Initializare memorie si Tabela de rutare
    rtable = malloc(sizeof(struct route_table_entry) * 100000);
    DIE(rtable == NULL, "Eroare alocare rtable");
    rtable_len = read_rtable(argv[1], rtable);
    
    // Construire Trie
    rtable_root = create_trie_node();
    for (int i = 0; i < rtable_len; i++) {
        insert_route(rtable_root, &rtable[i]);
    }
    
    // Initializare coada ARP
    arp_queue = create_queue();

    while (1) {
        size_t interface;
        size_t len;

        interface = recv_from_any_link(buf, &len);
        DIE(interface < 0, "recv_from_any_links");

        struct ether_hdr *eth_hdr = (struct ether_hdr *) buf;
        if (len < sizeof(struct ether_hdr)) continue;

        uint8_t my_mac[6];
        get_interface_mac(interface, my_mac);
        uint8_t broadcast_mac[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

        int is_for_me = (memcmp(eth_hdr->ethr_dhost, my_mac, 6) == 0);
        int is_broadcast = (memcmp(eth_hdr->ethr_dhost, broadcast_mac, 6) == 0);

        if (!is_for_me && !is_broadcast) {
            continue; 
        }

        uint16_t eth_type = ntohs(eth_hdr->ethr_type);

        if (eth_type == 0x0800) {
            handle_ipv4(buf, len, interface);
        } 
        else if (eth_type == 0x0806) {
            handle_arp(buf, len, interface);
        }
    }
    
    return 0;
}
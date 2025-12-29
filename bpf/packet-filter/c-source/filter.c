//go:build ignore
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define ETH_P_IP        0x0800                /* Internet Protocol packet        */
#define MAX_PACKETS_NUM 1024
// creating single-entry array to store our count

struct packet_event {
  __u64 ts_ns;
  __u32 ifindex;
  __u8 l3_proto;
  __u8 l4_proto;
  __u32 pkt_len;
};


struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __type(key, __u32);
  __type(value, struct packet_event);
  __uint(max_entries, MAX_PACKETS_NUM);
} last_N_packets SEC(".maps");

struct{
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u32);
} head SEC(".maps");


SEC("xdp")
int get_last_N(struct xdp_md *ctx){
  void *data = (void*)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
    
  struct ethhdr *eth = data;
  __u64 eth_size = sizeof(*eth);
  
  if (data + eth_size > data_end){
    return XDP_PASS;
  }

  __u16 h_proto = bpf_ntohs(eth->h_proto);
  __u8 l4_proto = 0;
  
  bpf_printk("%d %d", h_proto, ETH_P_IP);
  if (h_proto == ETH_P_IP){
    struct iphdr *ip = (void *)(eth+1);
    
    if ((void *) ip+eth_size > data_end){
      return XDP_PASS;
    }

    l4_proto = ip->protocol;

  }else{
    l4_proto = 0;
  }
  
  bpf_printk("L4 PROTO: %d", l4_proto);
  if (l4_proto == 0){
    return XDP_PASS;
  }

  __u32 key = 0;
  __u32 *head_ptr = bpf_map_lookup_elem(&head, &key);

  if(!head_ptr){
    return XDP_PASS;
  }
  
  __sync_fetch_and_add(head_ptr, 1);
  
  bpf_printk("Head ptr: %p", head_ptr);
  __u32 idx = *head_ptr % MAX_PACKETS_NUM;

  struct packet_event *e = bpf_map_lookup_elem(&last_N_packets, &idx);

  if (!e){
    return XDP_PASS;
  }

  e->ts_ns = bpf_ktime_get_ns();

  e->ifindex = ctx->ingress_ifindex;
  e->l3_proto = (__u8)h_proto;
  e->l4_proto = (__u8)l4_proto;
  e->pkt_len = (__u32)((__u64)data_end - (__u64)data);

  return XDP_PASS; // avoid interference with XDP network stack
}


char __license[] SEC("license") = "Dual MIT/GPL";

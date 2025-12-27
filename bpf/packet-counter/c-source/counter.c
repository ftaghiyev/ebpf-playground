//go:build ignore
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

// creating single-entry array to store our count
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __type(key, __u32);
  __type(value, __u64);
  __uint(max_entries, 1);
} pkt_count SEC(".maps");


SEC("xdp")
int count_packets(){ // automatically increasing count on every invocation
  __u32 key    = 0; // single-etnry, always position 0
  __u64 *count = bpf_map_lookup_elem(&pkt_count, &key); // BPF helper function to get pointer to count

  if (count){ // check for null-pointer
    __sync_fetch_and_add(count, 1); // increase the count by 1
  }

  return XDP_PASS; // avoid interference with XDP network stack
}


char __license[] SEC("license") = "Dual MIT/GPL";

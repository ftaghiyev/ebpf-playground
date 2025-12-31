#!/usr/bin/python3
from bcc import BPF

program = r"""
int hello_world(void *ctx){
    bpf_trace_printk("Hello eBPF!");
    return 0;
}
"""


b = BPF(text=program)
syscall = b.get_syscall_fnname("execve")
b.attach_kprobe(syscall, fn_name=b"hello_world")

b.trace_print()

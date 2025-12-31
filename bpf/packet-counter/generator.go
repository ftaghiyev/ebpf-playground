package main

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -tags linux counter c-source/counter.c -- -O2 -g -Wall -I../include

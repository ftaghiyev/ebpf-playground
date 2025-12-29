package main

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -tags linux filter c-source/filter.c -- -O2 -g -Wall -I../include

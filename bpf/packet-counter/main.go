package main

import (
	"log"
	"net"
	"os"
	"os/signal"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

func main() {
	if err := rlimit.RemoveMemlock(); err != nil { // remove memory allocation limit on eBPF resources
		log.Fatal("Removing memlock limit: ", err)
	}

	var objs counterObjects

	if err := loadCounterObjects(&objs, nil); err != nil {
		log.Fatal("Failed to load counter objects: ", err)
	}
	defer objs.Close()

	interfaceName := "enp0s1"
	interface_, err := net.InterfaceByName(interfaceName)
	if err != nil {
		log.Fatalf("Getting interface %s: %s", interfaceName, err)
	}

	// attaching our program to the network interface
	link, err := link.AttachXDP(link.XDPOptions{
		Program:   objs.CountPackets,
		Interface: interface_.Index,
	})
	if err != nil {
		log.Fatal("Attaching XDP: ", err)
	}
	defer link.Close()

	log.Printf("Counting incoming packets on %s...", interfaceName)

	// Fetch packet counter from PktCount every second
	tick := time.Tick(time.Second)
	stop := make(chan os.Signal, 5)
	signal.Notify(stop, os.Interrupt)

	for {
		select {
		case <-tick:
			var count uint64

			err := objs.PktCount.Lookup(uint32(0), &count)
			if err != nil {
				log.Fatal("Count lookup: ", err)
			}

			log.Printf("Received %d packets", count)
		case <-stop:
			log.Print("Exiting...")
			return
		}
	}
}

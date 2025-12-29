package main

import (
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

func main() {
	if err := rlimit.RemoveMemlock(); err != nil { // remove memory allocation limit on eBPF resources
		log.Fatal("Removing memlock limit: ", err)
	}

	var objs filterObjects

	if err := loadFilterObjects(&objs, nil); err != nil {
		log.Fatal("Failed to load filter objects: ", err)
	}
	defer objs.Close()

	interfaceName := "enp0s1"
	interface_, err := net.InterfaceByName(interfaceName)
	if err != nil {
		log.Fatalf("Getting interface %s: %s", interfaceName, err)
	}

	// attaching our program to the network interface
	link, err := link.AttachXDP(link.XDPOptions{
		Program:   objs.GetLastN,
		Interface: interface_.Index,
	})
	if err != nil {
		log.Fatal("Attaching XDP: ", err)
	}
	defer link.Close()

	log.Printf("Filtering incoming packets on %s...", interfaceName)

	// Fetch packet counter from PktCount every second
	tick := time.Tick(time.Second)
	stop := make(chan os.Signal, 5)
	signal.Notify(stop, os.Interrupt)

	var zero uint32 = 0
	var head uint32

	for {
		select {
		case <-tick:

			if err := objs.Head.Lookup(zero, &head); err != nil {
				log.Fatal("Failed to lookup for Head: ", err)
			}

			const N = 1024
			const K = 10

			start := head - K

			if K > head {
				start = 0
			}

			log.Println(strings.Repeat("=", 50))

			for i := start; i < head; i++ {

				idx := uint32(i % N)
				var pckt filterPacketEvent

				err := objs.LastN_packets.Lookup(idx, &pckt)
				if err != nil {
					log.Fatal("Packet lookup failed: ", err)
				}

				log.Printf("Packet of length %d received at %d [%d, %d] on %d",
					pckt.PktLen, pckt.TsNs,
					pckt.L3Proto, pckt.L4Proto, pckt.Ifindex)
			}

			log.Println(strings.Repeat("=", 50))
			log.Print("\n\n")

		case <-stop:
			log.Print("Exiting...")
			return
		}
	}
}

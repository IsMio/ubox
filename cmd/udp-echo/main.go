package main

import (
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
)

func main() {
	listen := flag.String("listen", "0.0.0.0:9999", "UDP listen address")
	flag.Parse()
	addr, err := net.ResolveUDPAddr("udp4", *listen)
	if err != nil {
		log.Fatal(err)
	}
	conn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	log.Printf("UDP echo listening on %s", conn.LocalAddr())

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-stop
		_ = conn.Close()
	}()

	var packets atomic.Uint64
	var bytes atomic.Uint64
	go func() {
		buf := make([]byte, 65535)
		for {
			n, source, err := conn.ReadFromUDP(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				return
			}
			packets.Add(1)
			bytes.Add(uint64(n))
			_, _ = conn.WriteToUDP(buf[:n], source)
		}
	}()

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
	<-signals
	log.Printf("stopping: packets=%d bytes=%d", packets.Load(), bytes.Load())
}

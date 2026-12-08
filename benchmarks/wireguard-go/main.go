// Independent harness around unmodified upstream wireguard-go public APIs.
// ChannelTUN is supplied by upstream; the actual encrypted transport uses OS UDP sockets.
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

type Result struct {
	Product        string   `json:"product"`
	Revision       string   `json:"revision"`
	OS             string   `json:"os"`
	Arch           string   `json:"arch"`
	Runtime        string   `json:"runtime"`
	UnixTimestamp  int64    `json:"unix_timestamp"`
	InnerIPv4Bytes int      `json:"inner_ipv4_bytes"`
	RTTSamples     int      `json:"rtt_samples"`
	RTTTimeouts    int      `json:"rtt_timeouts"`
	P50            float64  `json:"rtt_p50_ms"`
	P95            float64  `json:"rtt_p95_ms"`
	P99            float64  `json:"rtt_p99_ms"`
	Sent           uint64   `json:"sent_packets"`
	Received       uint64   `json:"received_packets"`
	Duration       float64  `json:"throughput_seconds"`
	Goodput        float64  `json:"receive_goodput_mbps"`
	Delivery       float64  `json:"delivery_pct"`
	Notes          []string `json:"notes"`
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
func checksum(p []byte) {
	p[10], p[11] = 0, 0
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(p[i : i+2]))
	}
	for sum > 65535 {
		sum = (sum & 65535) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(p[10:12], ^uint16(sum))
}
func packet(size int, tag byte, seq uint64) []byte {
	p := make([]byte, size)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(size))
	p[8] = 64
	p[9] = 17
	copy(p[12:16], []byte{10, 78, 0, 1})
	copy(p[16:20], []byte{10, 78, 0, 2})
	binary.BigEndian.PutUint16(p[20:22], 12345)
	binary.BigEndian.PutUint16(p[22:24], 12345)
	binary.BigEndian.PutUint16(p[24:26], uint16(size-20))
	p[28] = tag
	binary.BigEndian.PutUint64(p[29:37], seq)
	checksum(p)
	return p
}
func echo(p []byte) []byte {
	out := append([]byte(nil), p...)
	for i := 0; i < 4; i++ {
		out[12+i], out[16+i] = out[16+i], out[12+i]
	}
	checksum(out)
	return out
}
func quantile(a []float64, q float64) float64 {
	if len(a) == 0 {
		return 0
	}
	sort.Float64s(a)
	return a[int(float64(len(a)-1)*q+0.5)]
}
func main() {
	seconds := flag.Int("seconds", 3, "throughput send window")
	samples := flag.Int("samples", 200, "RTT samples after 20 warmups")
	size := flag.Int("payload", 1200, "complete inner IPv4 packet bytes")
	output := flag.String("output", "wireguard-go.json", "output JSON")
	revision := flag.String("revision", "unknown", "source commit for provenance")
	flag.Parse()
	if *seconds < 1 || *seconds > 60 || *samples < 1 || *samples > 10000 || *size < 64 || *size > 1280 {
		panic("invalid benchmark arguments")
	}
	var private [2][32]byte
	var public [2][]byte
	var devices [2]*device.Device
	var tuns [2]*tuntest.ChannelTUN
	var ports [2]string
	for i := range private {
		_, err := rand.Read(private[i][:])
		check(err)
		pub, err := curve25519.X25519(private[i][:], curve25519.Basepoint)
		check(err)
		public[i] = pub
	}
	for i := range devices {
		tuns[i] = tuntest.NewChannelTUN()
		devices[i] = device.NewDevice(tuns[i].TUN(), conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
		cfg := fmt.Sprintf("private_key=%s\nlisten_port=0\nreplace_peers=true\npublic_key=%s\nreplace_allowed_ips=true\nallowed_ip=10.78.0.%d/32\n", hex.EncodeToString(private[i][:]), hex.EncodeToString(public[i^1]), (i^1)+1)
		check(devices[i].IpcSet(cfg))
		check(devices[i].Up())
		dump, err := devices[i].IpcGet()
		check(err)
		for _, line := range strings.Split(dump, "\n") {
			if strings.HasPrefix(line, "listen_port=") {
				ports[i] = strings.TrimPrefix(line, "listen_port=")
			}
		}
		if _, err = strconv.Atoi(ports[i]); err != nil {
			panic("no UDP listening port")
		}
	}
	for i := range devices {
		check(devices[i].IpcSet(fmt.Sprintf("public_key=%s\nendpoint=127.0.0.1:%s\n", hex.EncodeToString(public[i^1]), ports[i^1])))
		defer devices[i].Close()
	}
	var received atomic.Uint64
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			case p, ok := <-tuns[1].Inbound:
				if !ok {
					return
				}
				if len(p) > 28 && p[28] == 1 {
					select {
					case tuns[1].Outbound <- echo(p):
					case <-stop:
						return
					}
				} else if len(p) > 28 && p[28] == 2 {
					received.Add(1)
				}
			}
		}
	}()
	defer close(stop)
	r := Result{Product: "wireguard-go", Revision: *revision, OS: runtime.GOOS, Arch: runtime.GOARCH, Runtime: runtime.Version(), UnixTimestamp: time.Now().Unix(), InnerIPv4Bytes: *size, Notes: []string{
		"Unmodified upstream device and conn.NewDefaultBind; real loopback UDP; upstream in-memory ChannelTUN replaces OS TUN.",
		"RTT uses complete 64-byte IPv4/UDP packets and 20 warmups. Throughput uses complete inner IPv4 bytes; drain time is included in goodput.",
		"Default WireGuard cryptography and workers. This harness and the D2D harness use different runtime and queue implementations; results are scoped to this machine.",
	}}
	times := make([]float64, 0, *samples)
	for i := 0; i < *samples+20; i++ {
		p := packet(64, 1, uint64(i))
		expected := echo(p)
		start := clockNow()
		deadline := time.NewTimer(2 * time.Second)
		select {
		case tuns[0].Outbound <- p:
		case <-deadline.C:
			if i >= 20 {
				r.RTTTimeouts++
			}
			continue
		}
		success := false
	wait:
		for {
			select {
			case got := <-tuns[0].Inbound:
				if bytes.Equal(expected, got) {
					success = true
					break wait
				}
			case <-deadline.C:
				break wait
			}
		}
		deadline.Stop()
		if i >= 20 {
			if success {
				times = append(times, clockMilliseconds(start))
			} else {
				r.RTTTimeouts++
			}
		}
	}
	r.RTTSamples = len(times)
	r.P50 = quantile(times, .5)
	r.P95 = quantile(times, .95)
	r.P99 = quantile(times, .99)
	start := time.Now()
	deadline := time.NewTimer(time.Duration(*seconds) * time.Second)
send:
	for {
		p := packet(*size, 2, r.Sent)
		select {
		case tuns[0].Outbound <- p:
			r.Sent++
		case <-deadline.C:
			break send
		}
	}
	r.Duration = time.Since(start).Seconds()
	time.Sleep(350 * time.Millisecond)
	r.Received = received.Load()
	r.Goodput = float64(r.Received) * float64(*size) * 8 / time.Since(start).Seconds() / 1e6
	if r.Sent > 0 {
		r.Delivery = float64(r.Received) / float64(r.Sent) * 100
	}
	data, err := json.MarshalIndent(r, "", "  ")
	check(err)
	check(os.WriteFile(*output, data, 0644))
	fmt.Println(string(data))
}

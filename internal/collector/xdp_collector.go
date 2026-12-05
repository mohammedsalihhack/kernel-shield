package collector

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"

	"github.com/salih/kernel-shield/internal/ebpf/xdpfilter"
	"github.com/salih/kernel-shield/internal/policy"
	"github.com/salih/kernel-shield/internal/schema"
)

type XDPStats struct {
	RxTotal        uint64
	Passed         uint64
	DropDenylist   uint64
	DropRateLimit  uint64
	DropProtocol   uint64
	RingbufDrops   uint64
	UserspaceDrops uint64
}

type XDPCollector struct {
	hostID         string
	ifaceName      string
	attachMode     string
	objs           xdpfilter.XdpfilterObjects
	xdpLink        link.Link
	rd             *ringbuf.Reader
	mu             sync.Mutex
	cfg            xdpfilter.XdpfilterKsXdpConfig
	eventSeq       atomic.Uint64
	processed      atomic.Uint64
	userspaceDrops atomic.Uint64
	decodeErrors   atomic.Uint64
}

func NewXDPCollector(hostID, ifaceName string, mode policy.Mode, ppsLimit uint32, blockICMP bool) (*XDPCollector, error) {
	if ifaceName == "" {
		return nil, fmt.Errorf("xdp interface name is empty")
	}
	if ifaceName == "wlan0" {
		return nil, fmt.Errorf("refusing to attach experimental XDP filter to primary Wi-Fi interface wlan0 (use veth interface like ks-xdp0)")
	}

	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, fmt.Errorf("interface %q not found: %w", ifaceName, err)
	}

	c := &XDPCollector{
		hostID:    hostID,
		ifaceName: ifaceName,
	}

	if err := xdpfilter.LoadXdpfilterObjects(&c.objs, nil); err != nil {
		return nil, fmt.Errorf("load xdpfilter eBPF objects: %w", err)
	}

	// Try Native Driver Mode first; document fallback to Generic (SKB) Mode if unsupported
	lnk, err := link.AttachXDP(link.XDPOptions{
		Program:   c.objs.KsXdpProg,
		Interface: iface.Index,
		Flags:     link.XDPDriverMode,
	})
	if err != nil {
		lnk, err = link.AttachXDP(link.XDPOptions{
			Program:   c.objs.KsXdpProg,
			Interface: iface.Index,
			Flags:     link.XDPGenericMode,
		})
		if err != nil {
			c.Close()
			return nil, fmt.Errorf("attach XDP (both driver & generic modes failed) on %s: %w", ifaceName, err)
		}
		c.attachMode = "generic_skb"
	} else {
		c.attachMode = "driver_native"
	}
	c.xdpLink = lnk

	var icmpFlag uint32
	if blockICMP {
		icmpFlag = 1
	}
	if err := c.Configure(mode, ppsLimit, icmpFlag); err != nil {
		c.Close()
		return nil, err
	}

	rd, err := ringbuf.NewReader(c.objs.XdpEvents)
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("open xdp ringbuf reader: %w", err)
	}
	c.rd = rd

	return c, nil
}

func (c *XDPCollector) Name() string {
	return "xdp_ddos_mitigator"
}

func (c *XDPCollector) AttachMode() string {
	return c.attachMode
}

func (c *XDPCollector) InterfaceName() string {
	return c.ifaceName
}

func (c *XDPCollector) Configure(mode policy.Mode, ppsLimit, blockICMP uint32) error {
	var m uint32
	switch mode {
	case policy.ModeAlert:
		m = 1
	case policy.ModeEnforce:
		m = 2
	default:
		m = 0
	}
	if ppsLimit == 0 {
		ppsLimit = 25
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	c.cfg = xdpfilter.XdpfilterKsXdpConfig{
		Mode:      m,
		PpsLimit:  ppsLimit,
		BlockIcmp: blockICMP,
	}
	var key uint32 = 0
	return c.objs.KsXdpCfg.Update(key, c.cfg, 0)
}

func (c *XDPCollector) BlockIPv4(ipStr string) error {
	ip := net.ParseIP(ipStr).To4()
	if ip == nil {
		return fmt.Errorf("invalid IPv4 address %q", ipStr)
	}
	if ip.IsLoopback() {
		return fmt.Errorf("refusing to add loopback %q to XDP denylist", ipStr)
	}
	key := binary.NativeEndian.Uint32(ip)
	var val uint32 = 1
	return c.objs.KsXdpBlockedIps.Update(key, val, 0)
}

func (c *XDPCollector) UnblockIPv4(ipStr string) error {
	ip := net.ParseIP(ipStr).To4()
	if ip == nil {
		return fmt.Errorf("invalid IPv4 address %q", ipStr)
	}
	key := binary.NativeEndian.Uint32(ip)
	return c.objs.KsXdpBlockedIps.Delete(key)
}

func (c *XDPCollector) Start(ctx context.Context, out chan<- schema.SecurityEvent) error {
	go func() {
		<-ctx.Done()
		_ = c.rd.Close()
	}()

	for {
		record, err := c.rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return nil
			}
			log.Printf("[%s] ringbuf read error: %v", c.Name(), err)
			continue
		}

		rawEv, err := schema.DecodeRawXDPEvent(record.RawSample)
		if err != nil {
			c.decodeErrors.Add(1)
			continue
		}

		decision := "xdp_pass_observed"
		sev := "medium"
		if rawEv.Action == schema.XDPActionDropped {
			decision = "xdp_drop"
			sev = "high"
		}

		ev := schema.SecurityEvent{
			SchemaVersion: schema.CurrentSchemaVersion,
			EventID:       c.eventSeq.Add(1),
			Timestamp:     time.Now().UTC(),
			KernelTimeNs:  rawEv.TimestampNs,
			HostID:        c.hostID,
			Module:        "xdp",
			EventType:     "xdp_ingress",
			ProcessName:   "kernel_xdp",
			Severity:      sev,
			Attributes: map[string]string{
				"interface":    c.ifaceName,
				"attach_mode":  c.attachMode,
				"src_ip":       rawEv.SrcIPString(),
				"dst_ip":       rawEv.DstIPString(),
				"src_port":     strconv.Itoa(int(rawEv.SrcPort)),
				"dst_port":     strconv.Itoa(int(rawEv.DstPort)),
				"protocol":     schema.XDPProtocolName(rawEv.Protocol),
				"decision":     decision,
				"reason":       schema.XDPReasonName(rawEv.Reason),
				"pps_observed": strconv.FormatUint(uint64(rawEv.PPSObserved), 10),
			},
		}

		select {
		case out <- ev:
			c.processed.Add(1)
		default:
			c.userspaceDrops.Add(1)
		}
	}
}

func (c *XDPCollector) DetailedStats() XDPStats {
	readIdx := func(idx uint32) uint64 {
		var perCPU []uint64
		if err := c.objs.KsXdpStats.Lookup(idx, &perCPU); err != nil {
			return 0
		}
		var sum uint64
		for _, v := range perCPU {
			sum += v
		}
		return sum
	}

	return XDPStats{
		RxTotal:        readIdx(0),
		Passed:         readIdx(1),
		DropDenylist:   readIdx(2),
		DropRateLimit:  readIdx(3),
		DropProtocol:   readIdx(4),
		RingbufDrops:   readIdx(5),
		UserspaceDrops: c.userspaceDrops.Load(),
	}
}

func (c *XDPCollector) Stats() Stats {
	ds := c.DetailedStats()
	return Stats{
		Processed:      ds.RxTotal,
		KernelDrops:    ds.RingbufDrops,
		UserspaceDrops: ds.UserspaceDrops,
		DecodeErrors:   c.decodeErrors.Load(),
	}
}

func (c *XDPCollector) Close() error {
	var errs []error
	if c.rd != nil {
		if err := c.rd.Close(); err != nil && !errors.Is(err, ringbuf.ErrClosed) {
			errs = append(errs, err)
		}
	}
	if c.xdpLink != nil {
		if err := c.xdpLink.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if err := c.objs.Close(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

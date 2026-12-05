package collector

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"

	"github.com/salih/kernel-shield/internal/ebpf/netmon"
	"github.com/salih/kernel-shield/internal/schema"
)

type NetCollector struct {
	hostID         string
	objs           netmon.NetmonObjects
	tp             link.Link
	rd             *ringbuf.Reader
	eventSeq       atomic.Uint64
	processed      atomic.Uint64
	userspaceDrops atomic.Uint64
	decodeErrors   atomic.Uint64
}

func NewNetCollector(hostID string) (*NetCollector, error) {
	c := &NetCollector{hostID: hostID}

	if err := netmon.LoadNetmonObjects(&c.objs, nil); err != nil {
		return nil, fmt.Errorf("load netmon eBPF objects: %w", err)
	}

	tp, err := link.Tracepoint("syscalls", "sys_enter_connect", c.objs.HandleConnect, nil)
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("attach sys_enter_connect: %w", err)
	}
	c.tp = tp

	rd, err := ringbuf.NewReader(c.objs.NetEvents)
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("open net ringbuf reader: %w", err)
	}
	c.rd = rd

	return c, nil
}

func (c *NetCollector) Name() string {
	return "network_connect_monitor"
}

func (c *NetCollector) Start(ctx context.Context, out chan<- schema.SecurityEvent) error {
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

		rawEv, err := schema.DecodeRawNetEvent(record.RawSample)
		if err != nil {
			c.decodeErrors.Add(1)
			continue
		}

		ev := schema.SecurityEvent{
			SchemaVersion: schema.CurrentSchemaVersion,
			EventID:       c.eventSeq.Add(1),
			Timestamp:     time.Now().UTC(),
			KernelTimeNs:  rawEv.TimestampNs,
			HostID:        c.hostID,
			Module:        "network",
			EventType:     "net_connect",
			PID:           rawEv.PID,
			UID:           rawEv.UID,
			ProcessName:   schema.CString(rawEv.Comm[:]),
			Severity:      "info",
			Attributes: map[string]string{
				"family":   rawEv.FamilyName(),
				"dst_ip":   rawEv.DestIPString(),
				"dst_port": strconv.Itoa(int(rawEv.DestPort())),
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

func (c *NetCollector) KernelDroppedCount() uint64 {
	var perCPU []uint64
	var key uint32 = 0
	if err := c.objs.NetDroppedEvents.Lookup(key, &perCPU); err != nil {
		return 0
	}
	var total uint64
	for _, v := range perCPU {
		total += v
	}
	return total
}

func (c *NetCollector) Stats() Stats {
	return Stats{
		Processed:      c.processed.Load(),
		KernelDrops:    c.KernelDroppedCount(),
		UserspaceDrops: c.userspaceDrops.Load(),
		DecodeErrors:   c.decodeErrors.Load(),
	}
}

func (c *NetCollector) Close() error {
	var errs []error
	if c.rd != nil {
		if err := c.rd.Close(); err != nil && !errors.Is(err, ringbuf.ErrClosed) {
			errs = append(errs, err)
		}
	}
	if c.tp != nil {
		if err := c.tp.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if err := c.objs.Close(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

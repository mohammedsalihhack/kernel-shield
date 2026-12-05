package collector

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"

	"github.com/salih/kernel-shield/internal/ebpf/fsmon"
	"github.com/salih/kernel-shield/internal/schema"
)

type FSCollector struct {
	hostID         string
	objs           fsmon.FsmonObjects
	links          []link.Link
	rd             *ringbuf.Reader
	eventSeq       atomic.Uint64
	processed      atomic.Uint64
	userspaceDrops atomic.Uint64
	decodeErrors   atomic.Uint64
}

func NewFSCollector(hostID string) (*FSCollector, error) {
	c := &FSCollector{hostID: hostID}

	if err := fsmon.LoadFsmonObjects(&c.objs, nil); err != nil {
		return nil, fmt.Errorf("load fsmon eBPF objects: %w", err)
	}

	lOpen, err := link.Tracepoint("syscalls", "sys_enter_openat", c.objs.HandleOpenat, nil)
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("attach sys_enter_openat: %w", err)
	}
	c.links = append(c.links, lOpen)

	lUnlink, err := link.Tracepoint("syscalls", "sys_enter_unlinkat", c.objs.HandleUnlinkat, nil)
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("attach sys_enter_unlinkat: %w", err)
	}
	c.links = append(c.links, lUnlink)

	lRen2, err := link.Tracepoint("syscalls", "sys_enter_renameat2", c.objs.HandleRenameat2, nil)
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("attach sys_enter_renameat2: %w", err)
	}
	c.links = append(c.links, lRen2)

	lRen, err := link.Tracepoint("syscalls", "sys_enter_rename", c.objs.HandleRename, nil)
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("attach sys_enter_rename: %w", err)
	}
	c.links = append(c.links, lRen)

	rd, err := ringbuf.NewReader(c.objs.FsEvents)
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("open fs ringbuf reader: %w", err)
	}
	c.rd = rd

	return c, nil
}

func (c *FSCollector) Name() string {
	return "filesystem_monitor"
}

func (c *FSCollector) Start(ctx context.Context, out chan<- schema.SecurityEvent) error {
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

		rawEv, err := schema.DecodeRawFSEvent(record.RawSample)
		if err != nil {
			c.decodeErrors.Add(1)
			continue
		}

		attrs := map[string]string{
			"path": schema.CString(rawEv.Path[:]),
		}
		if np := schema.CString(rawEv.NewPath[:]); np != "" {
			attrs["new_path"] = np
		}

		ev := schema.SecurityEvent{
			SchemaVersion: schema.CurrentSchemaVersion,
			EventID:       c.eventSeq.Add(1),
			Timestamp:     time.Now().UTC(),
			KernelTimeNs:  rawEv.TimestampNs,
			HostID:        c.hostID,
			Module:        "filesystem",
			EventType:     schema.FSOpName(rawEv.OpType),
			PID:           rawEv.PID,
			UID:           rawEv.UID,
			ProcessName:   schema.CString(rawEv.Comm[:]),
			Severity:      "info",
			Attributes:    attrs,
		}

		select {
		case out <- ev:
			c.processed.Add(1)
		default:
			c.userspaceDrops.Add(1)
		}
	}
}

func (c *FSCollector) KernelDroppedCount() uint64 {
	var perCPU []uint64
	var key uint32 = 0
	if err := c.objs.FsDroppedEvents.Lookup(key, &perCPU); err != nil {
		return 0
	}
	var total uint64
	for _, v := range perCPU {
		total += v
	}
	return total
}

func (c *FSCollector) Stats() Stats {
	return Stats{
		Processed:      c.processed.Load(),
		KernelDrops:    c.KernelDroppedCount(),
		UserspaceDrops: c.userspaceDrops.Load(),
		DecodeErrors:   c.decodeErrors.Load(),
	}
}

func (c *FSCollector) Close() error {
	var errs []error
	if c.rd != nil {
		if err := c.rd.Close(); err != nil && !errors.Is(err, ringbuf.ErrClosed) {
			errs = append(errs, err)
		}
	}
	for _, l := range c.links {
		if l != nil {
			if err := l.Close(); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if err := c.objs.Close(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

package collector

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"

	"github.com/salih/kernel-shield/internal/ebpf/execmon"
	"github.com/salih/kernel-shield/internal/schema"
)

type Collector interface {
	Name() string
	Start(ctx context.Context, out chan<- schema.SecurityEvent) error
	Stats() Stats
	Close() error
}

type Stats struct {
	Processed      uint64
	KernelDrops    uint64
	UserspaceDrops uint64
	DecodeErrors   uint64
}

type ProcessCollector struct {
	hostID         string
	objs           execmon.ExecmonObjects
	links          []link.Link
	rd             *ringbuf.Reader
	eventSeq       atomic.Uint64
	processed      atomic.Uint64
	userspaceDrops atomic.Uint64
	decodeErrors   atomic.Uint64
}

func NewProcessCollector(hostID string) (*ProcessCollector, error) {
	c := &ProcessCollector{hostID: hostID}

	if err := execmon.LoadExecmonObjects(&c.objs, nil); err != nil {
		return nil, fmt.Errorf("load execmon eBPF objects: %w", err)
	}

	tracepoints := []struct {
		name string
		prog interface{}
	}{
		{"sched_process_exec", c.objs.HandleExec},
		{"sched_process_fork", c.objs.HandleFork},
		{"sched_process_exit", c.objs.HandleExit},
	}

	tpExec, err := link.Tracepoint("sched", "sched_process_exec", c.objs.HandleExec, nil)
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("attach %s: %w", tracepoints[0].name, err)
	}
	c.links = append(c.links, tpExec)

	tpFork, err := link.Tracepoint("sched", "sched_process_fork", c.objs.HandleFork, nil)
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("attach %s: %w", tracepoints[1].name, err)
	}
	c.links = append(c.links, tpFork)

	tpExit, err := link.Tracepoint("sched", "sched_process_exit", c.objs.HandleExit, nil)
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("attach %s: %w", tracepoints[2].name, err)
	}
	c.links = append(c.links, tpExit)

	rd, err := ringbuf.NewReader(c.objs.Events)
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("open ringbuf reader: %w", err)
	}
	c.rd = rd

	return c, nil
}

func (c *ProcessCollector) Name() string {
	return "process_lifecycle_monitor"
}

func (c *ProcessCollector) Start(ctx context.Context, out chan<- schema.SecurityEvent) error {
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

		rawEv, err := schema.DecodeRawProcEvent(record.RawSample)
		if err != nil {
			c.decodeErrors.Add(1)
			continue
		}

		exePath := schema.CString(rawEv.ExeName[:])
		if rawEv.EventType == schema.EventTypeExec {
			if fullPath, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", rawEv.PID)); err == nil && fullPath != "" {
				exePath = fullPath
			}
		}

		ev := schema.SecurityEvent{
			SchemaVersion: schema.CurrentSchemaVersion,
			EventID:       c.eventSeq.Add(1),
			Timestamp:     time.Now().UTC(),
			KernelTimeNs:  rawEv.TimestampNs,
			HostID:        c.hostID,
			Module:        "process",
			EventType:     schema.EventTypeName(rawEv.EventType),
			PID:           rawEv.PID,
			PPID:          rawEv.PPID,
			UID:           rawEv.UID,
			GID:           rawEv.GID,
			ProcessName:   schema.CString(rawEv.Comm[:]),
			ParentName:    schema.CString(rawEv.ParentComm[:]),
			Executable:    exePath,
			ExitCode:      rawEv.ExitCode,
			Severity:      "info",
		}

		select {
		case out <- ev:
			c.processed.Add(1)
		default:
			c.userspaceDrops.Add(1)
		}
	}
}

func (c *ProcessCollector) KernelDroppedCount() uint64 {
	var perCPU []uint64
	var key uint32 = 0
	if err := c.objs.DroppedEvents.Lookup(key, &perCPU); err != nil {
		return 0
	}
	var total uint64
	for _, v := range perCPU {
		total += v
	}
	return total
}

func (c *ProcessCollector) Stats() Stats {
	return Stats{
		Processed:      c.processed.Load(),
		KernelDrops:    c.KernelDroppedCount(),
		UserspaceDrops: c.userspaceDrops.Load(),
		DecodeErrors:   c.decodeErrors.Load(),
	}
}

func (c *ProcessCollector) Close() error {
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

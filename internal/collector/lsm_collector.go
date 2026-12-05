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

	"github.com/salih/kernel-shield/internal/ebpf/lsmguard"
	"github.com/salih/kernel-shield/internal/policy"
	"github.com/salih/kernel-shield/internal/schema"
)

type LSMCollector struct {
	hostID         string
	objs           lsmguard.LsmguardObjects
	PolicyMgr      *policy.Manager
	links          []link.Link
	rd             *ringbuf.Reader
	eventSeq       atomic.Uint64
	processed      atomic.Uint64
	userspaceDrops atomic.Uint64
	decodeErrors   atomic.Uint64
}

func NewLSMCollector(hostID string) (*LSMCollector, error) {
	c := &LSMCollector{hostID: hostID}

	if err := lsmguard.LoadLsmguardObjects(&c.objs, nil); err != nil {
		return nil, fmt.Errorf("load lsmguard eBPF objects: %w", err)
	}

	pm, err := policy.NewManager(&c.objs)
	if err != nil {
		c.Close()
		return nil, err
	}
	c.PolicyMgr = pm

	lFile, err := link.AttachLSM(link.LSMOptions{Program: c.objs.KsFileOpen})
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("attach lsm/file_open: %w", err)
	}
	c.links = append(c.links, lFile)

	lBprm, err := link.AttachLSM(link.LSMOptions{Program: c.objs.KsBprmCheckSecurity})
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("attach lsm/bprm_check_security: %w", err)
	}
	c.links = append(c.links, lBprm)

	rd, err := ringbuf.NewReader(c.objs.LsmEvents)
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("open lsm ringbuf reader: %w", err)
	}
	c.rd = rd

	return c, nil
}

func (c *LSMCollector) Name() string {
	return "bpf_lsm_enforcer"
}

func (c *LSMCollector) Start(ctx context.Context, out chan<- schema.SecurityEvent) error {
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

		rawEv, err := schema.DecodeRawLSMEvent(record.RawSample)
		if err != nil {
			c.decodeErrors.Add(1)
			continue
		}

		sev := "medium"
		if rawEv.Action == schema.LSMActionBlocked {
			sev = "high"
		}

		ev := schema.SecurityEvent{
			SchemaVersion: schema.CurrentSchemaVersion,
			EventID:       c.eventSeq.Add(1),
			Timestamp:     time.Now().UTC(),
			KernelTimeNs:  rawEv.TimestampNs,
			HostID:        c.hostID,
			Module:        "lsm",
			EventType:     schema.LSMHookName(rawEv.HookType),
			PID:           rawEv.PID,
			UID:           rawEv.UID,
			ProcessName:   schema.CString(rawEv.Comm[:]),
			Severity:      sev,
			Attributes: map[string]string{
				"decision": schema.LSMActionName(rawEv.Action),
				"target":   schema.CString(rawEv.Target[:]),
				"inode":    strconv.FormatUint(rawEv.Ino, 10),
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

func (c *LSMCollector) KernelDroppedCount() uint64 {
	var perCPU []uint64
	var key uint32 = 0
	if err := c.objs.LsmDroppedEvents.Lookup(key, &perCPU); err != nil {
		return 0
	}
	var total uint64
	for _, v := range perCPU {
		total += v
	}
	return total
}

func (c *LSMCollector) Stats() Stats {
	return Stats{
		Processed:      c.processed.Load(),
		KernelDrops:    c.KernelDroppedCount(),
		UserspaceDrops: c.userspaceDrops.Load(),
		DecodeErrors:   c.decodeErrors.Load(),
	}
}

func (c *LSMCollector) Close() error {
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

package probe

import (
	"context"
	"fmt"
	"net/netip"
	"slices"

	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/record"
)

// FollowUpSpec says what to re-test after a bad connection.
type FollowUpSpec struct {
	Target *config.Target
	Conn   *record.Conn // the worst connection of the bad batch
	Backup *Backup      // how to reach the target over the second line; nil when there is none
}

// FollowUpResult is what the re-tests gave.
type FollowUpResult struct {
	Retests []record.Retest // one per batch, in step with Batches
	Batches []*Batch
	// BackupDropped is why the test over the second line did not run, or
	// does not count; empty when it does, or when there is no second line.
	BackupDropped string
}

// FollowUps runs the follow-up re-tests for one bad connection, in order:
// edge pinning, a fixed source port, the CDN's other edges, a family swap
// and the alternate path. The fixed-port repeats come before the other
// edges: they say more for less traffic, and a target that starts refusing
// requests partway takes the later tests away. They do not come first,
// because right after the batch the system may still hold the port. An upload is
// simply repeated, twice. Re-test connections carry Conn.Retest, so they never
// count toward a verdict's bad shares.
func (e *Env) FollowUps(ctx context.Context, s FollowUpSpec) FollowUpResult {
	t := s.Target
	if t.Kind != config.KindHTTPParallel && t.Kind != config.KindUpload || s.Conn == nil {
		return FollowUpResult{}
	}
	remote, err := netip.ParseAddrPort(s.Conn.Remote)
	if err != nil {
		return FollowUpResult{}
	}
	edge := remote.Addr().Unmap()
	localPort := 0
	if local, err := netip.ParseAddrPort(s.Conn.Local); err == nil {
		localPort = int(local.Port())
	}
	family := s.Conn.Family
	var out FollowUpResult
	run := func(kind, fam string, o BatchOpts, note string) *Batch {
		if ctx.Err() != nil || refusedTarget(e, t.Name) {
			return nil
		}
		o.Retest = kind
		var b *Batch
		if t.Kind == config.KindUpload {
			b = e.runUploads(ctx, t, fam, o)
		} else {
			b = e.RunParallel(ctx, t, fam, o)
		}
		if b == nil {
			return nil
		}
		out.Batches = append(out.Batches, b)
		r := summarizeRetest(kind, t, edge, fam, o.LocalPort, note, b)
		r.Source = s.Conn.Batch // the batch this follows up on
		out.Retests = append(out.Retests, r)
		return b
	}
	if t.Kind == config.KindUpload {
		// An upload is one connection: what there is to learn is whether the
		// same one is bad again.
		run(record.RetestRepeat, family, BatchOpts{PinIP: edge, Flows: 2}, "")
		return out
	}
	run(record.RetestEdgePin, family, BatchOpts{PinIP: edge}, "")
	if localPort != 0 {
		run(record.RetestFixedPort, family, BatchOpts{PinIP: edge, LocalPort: localPort, Flows: 4}, "")
	}
	run(record.RetestOtherEdges, family, BatchOpts{ExcludeIP: edge}, "")
	other := "ipv6"
	if family == "ipv6" {
		other = "ipv4"
	}
	if slices.Contains(t.Families, other) {
		run(record.RetestFamilySwap, other, BatchOpts{}, "")
	}
	if s.Backup != nil && s.Backup.Family() == family && ctx.Err() == nil && !refusedTarget(e, t.Name) {
		out.BackupDropped = e.runBackup(ctx, s.Backup, func(o BatchOpts, note string) *Batch {
			return run(record.RetestAltPath, family, o, note)
		})
		if i := len(out.Batches) - 1; i >= 0 && out.Batches[i].Line != "" {
			r := &out.Retests[i]
			if s.Backup.Server.IsValid() {
				r.Server = s.Backup.Server.String()
			}
			if r.Line = out.Batches[i].Line; r.Line == record.LineUnproven {
				r.Note += "; not shown to use the other line"
			}
		}
	}
	return out
}

func summarizeRetest(kind string, t *config.Target, edge netip.Addr, fam string, port int, note string, b *Batch) record.Retest {
	r := record.Retest{Kind: kind, Target: t.Name, Group: t.Group, Edge: edge.String(), Family: fam,
		LocalPort: port, Total: len(b.Conns), Note: note}
	var sum float64
	n, refused := 0, 0
	for _, c := range b.Conns {
		if c.Stage == record.StageSetup {
			// The re-test could not be prepared: nothing was measured.
			r.Total--
			continue
		}
		if kind == record.RetestFixedPort && c.ErrKind == record.ErrConnect {
			// Reusing one port to one server can be refused while the
			// previous connection lingers in a NAT or TIME_WAIT table.
			// That says nothing about the path, so it is not counted.
			r.Total--
			refused++
			continue
		}
		if record.IsBad(c.Class) {
			r.Bad++
		}
		if c.Class == record.ClassLossy {
			r.Lossy++
		}
		if c.OOORatio != nil {
			sum += *c.OOORatio
			n++
		}
	}
	if n > 0 {
		r.MeanOOO = new(sum / float64(n))
	}
	if refused > 0 {
		r.Note = fmt.Sprintf("%d of %d repeats could not connect from the reused port and are not counted", refused, len(b.Conns))
	}
	return r
}

func refusedTarget(e *Env, name string) bool { _, ok := e.Budget.Refused(name); return ok }

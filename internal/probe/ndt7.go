package probe

import (
	"context"
	"net"
	"slices"
	"time"

	ndt7 "github.com/m-lab/ndt7-client-go"
	"github.com/m-lab/ndt7-client-go/spec"

	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/record"
)

// ndtNetwork is the family an M-Lab test is recorded under and the network
// its connections dial: one family when the target is limited to it, by the
// run's own choice or by IPv6 being off, and either otherwise.
func ndtNetwork(t *config.Target, ipv6 bool) (family, network string) {
	v4 := slices.Contains(t.Families, "ipv4")
	v6 := slices.Contains(t.Families, "ipv6") && ipv6
	switch {
	case v4 && !v6, !v4 && !v6:
		return "ipv4", "tcp4"
	case v6 && !v4:
		return "ipv6", "tcp6"
	}
	return "any", "tcp"
}

// RunNDT7 runs an M-Lab NDT download and upload test. Its value is the
// server's own TCP statistics for the download: the sender view a local
// host cannot see.
func (e *Env) RunNDT7(ctx context.Context, t *config.Target) ([]*record.Conn, *record.Obs) {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	now := time.Now()
	batch := e.NewBatchID()
	client := ndt7.NewClient("stallhound", e.Version)
	family, netw := ndtNetwork(t, e.Cfg.IPv6Enabled())
	if netw != "tcp" {
		// The test connections themselves; the server lookup may still
		// use the other family where the host has it.
		d := &net.Dialer{}
		client.Dialer.NetDialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
			return d.DialContext(ctx, netw, addr)
		}
	}
	nd := &record.NDT{}

	run := func(dir string, start func(context.Context) (<-chan spec.Measurement, error)) *record.Conn {
		rec := &record.Conn{TS: now, Probe: config.KindNDT7, Batch: batch, Target: t.Name,
			Group: t.Group, Family: family, Direction: dir, Class: record.ClassOK}
		t0 := time.Now()
		ch, err := start(ctx)
		if err != nil {
			rec.ErrKind, rec.Err, rec.Class = record.ErrConnect, err.Error(), record.ClassFailed
			return rec
		}
		var app *spec.AppInfo
		var srv *spec.TCPInfo
		for m := range ch {
			// The receiver counts the bytes: the client for a download,
			// the server (through its TCP_INFO) for an upload.
			if m.Origin == spec.OriginClient && m.AppInfo != nil {
				app = m.AppInfo
			}
			if m.Origin == spec.OriginServer && m.TCPInfo != nil {
				srv = m.TCPInfo
			}
		}
		rec.DurationMs = *ms(time.Since(t0))
		rec.Remote = client.FQDN
		nd.Server = client.FQDN
		if app != nil && app.ElapsedTime > 0 {
			rec.Bytes = app.NumBytes
			rec.GoodputMbps = float64(app.NumBytes) * 8 / float64(app.ElapsedTime)
			rec.Complete = true
		}
		rec.BatchMedianMbps = rec.GoodputMbps
		if dir == "download" {
			nd.DownloadMbps = rec.GoodputMbps
			if srv != nil {
				if srv.BytesSent > 0 {
					nd.SenderRetransRatio = new(float64(srv.BytesRetrans) / float64(srv.BytesSent))
				}
				if srv.MinRTT > 0 {
					nd.ServerMinRTTMs = new(float64(srv.MinRTT) / 1000)
				}
			}
		} else {
			nd.UploadMbps = rec.GoodputMbps
		}
		if rec.Bytes == 0 {
			rec.ErrKind, rec.Err, rec.Class = record.ErrTTFB, "no measurement received", record.ClassFailed
		}
		e.Budget.Add(rec.Bytes)
		return rec
	}
	down := run("download", client.StartDownload)
	up := run("upload", client.StartUpload)
	obs := &record.Obs{TS: now, Kind: record.ObsNDT, Target: t.Name, Group: t.Group, NDT: nd}
	return []*record.Conn{down, up}, obs
}

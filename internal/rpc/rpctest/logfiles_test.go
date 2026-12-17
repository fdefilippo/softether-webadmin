// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rpctest_test

import (
	"bytes"
	"context"
	"slices"
	"testing"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpc/rpctest"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
)

func TestFakeLogFiles(t *testing.T) {
	ctx := context.Background()
	server := rpc.Credential{Username: "administrator", Password: "srv"}
	hubAdmin := rpc.Credential{Username: "HQ", Password: "hqpw"}
	hubAdminLower := rpc.Credential{Username: "hq", Password: "hqpw"}
	t0 := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	big := bytes.Repeat([]byte("0123456789abcdef"), 2026316/16+1)[:2026316]
	files := []rpctest.FakeLogFile{
		{Path: "server_log/vpn_20261215.log", Data: []byte("server"), Updated: t0},
		{Path: "security_log/HQ/sec_20261215.log", Data: big, Updated: t0.Add(time.Hour)},
		{Path: "packet_log/HQ/pkt_20261215.log", Data: []byte("pkt"), Updated: t0},
		{Path: "security_log/HQ2/sec.log", Data: []byte("other"), Updated: t0},
		{Path: "security_log/HQ/empty.log", Updated: t0},
		{Path: "security_log/HQ/notes.txt", Data: []byte("x"), Updated: t0},
		{Path: "security_log/HQ/sub/deep.log", Data: []byte("deep"), Updated: t0},
	}
	newFake := func(t *testing.T) (*rpctest.FakeServer, rpcapi.API) {
		t.Helper()
		f := rpctest.New(t)
		f.SetPassword("srv")
		f.SetHubs("DEFAULT", "HQ", "HQ2")
		f.SetHubPassword("HQ", "hqpw")
		f.SetLogFiles(files...)
		return f, rpcapi.New(rawClient(t, f))
	}
	wantCode := func(t *testing.T, what string, err error, code int) {
		t.Helper()
		if got := apiCode(err); got != code {
			t.Fatalf("%s: error %v (code %d), want %d", what, err, got, code)
		}
	}
	paths := func(l rpcapi.EnumLogFile) []string {
		var out []string
		for _, it := range l.LogFiles {
			out = append(out, it.FilePath)
		}
		return out
	}
	read := func(t *testing.T, a rpcapi.API, cred rpc.Credential, path string, offset uint32) rpcapi.ReadLogFile {
		t.Helper()
		got, err := a.ReadLogFile(ctx, cred, rpcapi.ReadLogFile{FilePath: path, Offset: offset})
		if err != nil {
			t.Fatalf("ReadLogFile(%q, %d): %v", path, offset, err)
		}
		return got
	}

	t.Run("the server administrator lists every non-empty log file by path", func(t *testing.T) {
		_, a := newFake(t)
		l, err := a.EnumLogFile(ctx, server)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{
			"packet_log/HQ/pkt_20261215.log", "security_log/HQ/sec_20261215.log", "security_log/HQ/sub/deep.log",
			"security_log/HQ2/sec.log", "server_log/vpn_20261215.log",
		}
		if got := paths(l); !slices.Equal(got, want) {
			t.Fatalf("paths = %q, want %q", got, want)
		}
		for _, it := range l.LogFiles {
			if it.ServerName != rpctest.FakeServerName {
				t.Fatalf("%s: ServerName %q", it.FilePath, it.ServerName)
			}
		}
		sec := l.LogFiles[1]
		if sec.FileSize != 2026316 || !sec.UpdatedTime.Time.Equal(t0.Add(time.Hour)) {
			t.Fatalf("security file = %+v", sec)
		}
	})

	t.Run("a Virtual Hub Administrator lists the files of its Hub as the server spells it", func(t *testing.T) {
		_, a := newFake(t)
		want := []string{"packet_log/HQ/pkt_20261215.log", "security_log/HQ/sec_20261215.log"}
		for _, cred := range []rpc.Credential{hubAdmin, hubAdminLower} {
			l, err := a.EnumLogFile(ctx, cred)
			if err != nil {
				t.Fatal(err)
			}
			if got := paths(l); !slices.Equal(got, want) {
				t.Fatalf("%s: paths = %q, want %q", cred.Username, got, want)
			}
		}
	})

	t.Run("no_read_log_file closes the list and the reading to the Hub Administrator only", func(t *testing.T) {
		f, a := newFake(t)
		f.SetHubAdminOption("HQ", "no_read_log_file", 1)
		_, err := a.EnumLogFile(ctx, hubAdmin)
		wantCode(t, "EnumLogFile", err, 52)
		_, err = a.ReadLogFile(ctx, hubAdmin, rpcapi.ReadLogFile{FilePath: "security_log/HQ/sec_20261215.log"})
		wantCode(t, "ReadLogFile", err, 52)
		if l, err := a.EnumLogFile(ctx, server); err != nil || len(l.LogFiles) != 5 {
			t.Fatalf("server administrator: %+v, %v", l, err)
		}
		if got := read(t, a, server, "security_log/HQ/sec_20261215.log", 0); len(got.Buffer) != 655360 {
			t.Fatalf("server administrator read %d bytes", len(got.Buffer))
		}
	})

	t.Run("the controller of a cluster refuses the server administrator", func(t *testing.T) {
		f, a := newFake(t)
		f.SetServerType(rpcapi.ServerTypeFarmController)
		_, err := a.EnumLogFile(ctx, server)
		wantCode(t, "EnumLogFile", err, 33)
		_, err = a.ReadLogFile(ctx, server, rpcapi.ReadLogFile{FilePath: "server_log/vpn_20261215.log"})
		wantCode(t, "ReadLogFile", err, 33)
	})

	t.Run("ReadLogFile gives chunks of 640 KiB", func(t *testing.T) {
		_, a := newFake(t)
		p := "security_log/HQ/sec_20261215.log"
		var all []byte
		for i, c := range []struct {
			off  uint32
			size int
		}{{0, 655360}, {655360, 655360}, {1310720, 655360}, {1966080, 60236}} {
			got := read(t, a, server, p, c.off)
			if len(got.Buffer) != c.size || got.FilePath != p || got.Offset != c.off || got.ServerName != "fakehost" {
				t.Fatalf("chunk %d: %d bytes, %+v", i, len(got.Buffer), got)
			}
			all = append(all, got.Buffer...)
		}
		if !bytes.Equal(all, big) {
			t.Fatal("the chunks are not the content")
		}
		for _, off := range []uint32{2026316, 2026317, 4294967295} {
			if got := read(t, a, server, p, off); got.Buffer != nil {
				t.Fatalf("offset %d: %d bytes, want none", off, len(got.Buffer))
			}
		}
	})

	t.Run("ReadLogFile only reads what the list of the caller has", func(t *testing.T) {
		_, a := newFake(t)
		_, err := a.ReadLogFile(ctx, server, rpcapi.ReadLogFile{})
		wantCode(t, "empty path", err, 38)
		for _, p := range []string{"../vpn_server.config", "server_log/nope.log", "security_log/HQ/empty.log", "security_log/HQ/notes.txt"} {
			_, err = a.ReadLogFile(ctx, server, rpcapi.ReadLogFile{FilePath: p})
			wantCode(t, p, err, 29)
		}
		for _, p := range []string{"server_log/vpn_20261215.log", "security_log/HQ2/sec.log", "security_log/HQ/sub/deep.log"} {
			_, err = a.ReadLogFile(ctx, hubAdmin, rpcapi.ReadLogFile{FilePath: p})
			wantCode(t, "Hub Administrator reads "+p, err, 29)
		}
		// The check is made without regard to case, the file is then read as spelled.
		got, err := a.ReadLogFile(ctx, server, rpcapi.ReadLogFile{FilePath: "security_log/hq/sec_20261215.log"})
		if err != nil || len(got.Buffer) != 0 {
			t.Fatalf("path in another case: %d bytes, %v", len(got.Buffer), err)
		}
		got, err = a.ReadLogFile(ctx, hubAdminLower, rpcapi.ReadLogFile{FilePath: "security_log/hq/sec_20261215.log"})
		if err != nil || len(got.Buffer) != 0 {
			t.Fatalf("Hub Administrator, path in another case: %d bytes, %v", len(got.Buffer), err)
		}
	})

	t.Run("a file that changes while it is read", func(t *testing.T) {
		f, a := newFake(t)
		p := "server_log/vpn_20261215.log"
		f.ChangeLogFileAfter(p, 1, []byte("server, and more"))
		if got := read(t, a, server, p, 0); string(got.Buffer) != "server" {
			t.Fatalf("first read = %q", got.Buffer)
		}
		if got := read(t, a, server, p, 0); string(got.Buffer) != "server, and more" {
			t.Fatalf("second read = %q", got.Buffer)
		}
		l, _ := a.EnumLogFile(ctx, server)
		for _, it := range l.LogFiles {
			if it.FilePath == p && it.FileSize != 16 {
				t.Fatalf("the list says %d bytes", it.FileSize)
			}
		}

		f.ChangeLogFileAfter(p, 1, nil)
		if got := read(t, a, server, p, 0); len(got.Buffer) == 0 {
			t.Fatal("first read of the file to delete gives nothing")
		}
		if got := read(t, a, server, p, 0); len(got.Buffer) != 0 {
			t.Fatalf("read of a deleted file = %q", got.Buffer)
		}
	})

	t.Run("a file of 4 GiB or more is listed with the size the server truncates to", func(t *testing.T) {
		f, a := newFake(t)
		f.SetLogFiles(rpctest.FakeLogFile{Path: "server_log/huge.log", Size: 4294967295, Updated: t0})
		l, err := a.EnumLogFile(ctx, server)
		if err != nil || len(l.LogFiles) != 1 || l.LogFiles[0].FileSize != 4294967295 {
			t.Fatalf("list = %+v, %v", l, err)
		}
	})
}

func TestFakeSyslog(t *testing.T) {
	ctx := context.Background()
	server := rpc.Credential{Username: "administrator", Password: "srv"}
	hubAdmin := rpc.Credential{Username: "hq", Password: "hqpw"}
	newFake := func(t *testing.T) (*rpctest.FakeServer, rpcapi.API) {
		t.Helper()
		f := rpctest.New(t)
		f.SetPassword("srv")
		f.SetHubs("DEFAULT", "HQ")
		f.SetHubPassword("HQ", "hqpw")
		return f, rpcapi.New(rawClient(t, f))
	}
	get := func(t *testing.T, a rpcapi.API, cred rpc.Credential) rpcapi.SyslogSetting {
		t.Helper()
		got, err := a.GetSysLog(ctx, cred, rpcapi.SyslogSetting{})
		if err != nil {
			t.Fatalf("GetSysLog: %v", err)
		}
		return got
	}

	t.Run("a new server has no syslog", func(t *testing.T) {
		f, a := newFake(t)
		if got := get(t, a, server); got != (rpcapi.SyslogSetting{}) {
			t.Fatalf("GetSysLog = %+v", got)
		}
		if got := f.Syslog(); got != (rpcapi.SyslogSetting{}) {
			t.Fatalf("Syslog = %+v", got)
		}
	})

	t.Run("the server stores what it is told, ranges unchecked", func(t *testing.T) {
		f, a := newFake(t)
		for _, s := range []rpcapi.SyslogSetting{{SaveType: 3, Hostname: "192.0.2.10", Port: 1514}, {SaveType: 9, Hostname: "h", Port: 70000}} {
			if _, err := a.SetSysLog(ctx, server, s); err != nil {
				t.Fatal(err)
			}
			if got := get(t, a, server); got != s {
				t.Fatalf("GetSysLog = %+v, want %+v", got, s)
			}
		}
		f.SetSyslogState(rpcapi.SyslogSetting{SaveType: 7, Hostname: "x", Port: 99999})
		if got := get(t, a, server); got != (rpcapi.SyslogSetting{SaveType: 7, Hostname: "x", Port: 99999}) {
			t.Fatalf("GetSysLog after SetSyslogState = %+v", got)
		}
	})

	t.Run("no host or no port turns the syslog off without an error", func(t *testing.T) {
		_, a := newFake(t)
		for _, c := range []struct{ set, want rpcapi.SyslogSetting }{
			{rpcapi.SyslogSetting{SaveType: 2, Hostname: "syslog.example"}, rpcapi.SyslogSetting{Hostname: "syslog.example"}},
			{rpcapi.SyslogSetting{SaveType: 1, Port: 514}, rpcapi.SyslogSetting{Port: 514}},
			{rpcapi.SyslogSetting{Hostname: "keep.me", Port: 600}, rpcapi.SyslogSetting{Hostname: "keep.me", Port: 600}},
		} {
			if _, err := a.SetSysLog(ctx, server, c.set); err != nil {
				t.Fatal(err)
			}
			if got := get(t, a, server); got != c.want {
				t.Fatalf("after %+v: %+v, want %+v", c.set, got, c.want)
			}
		}
	})

	t.Run("a Virtual Hub Administrator reads no host and writes nothing", func(t *testing.T) {
		f, a := newFake(t)
		on := rpcapi.SyslogSetting{SaveType: 1, Hostname: "syslog.example", Port: 514}
		f.SetSyslogState(on)
		if got := get(t, a, hubAdmin); got != (rpcapi.SyslogSetting{SaveType: 1, Hostname: "Secret"}) {
			t.Fatalf("GetSysLog = %+v", got)
		}
		f.SetSyslogState(rpcapi.SyslogSetting{Hostname: "h", Port: 514})
		if got := get(t, a, hubAdmin); got != (rpcapi.SyslogSetting{}) {
			t.Fatalf("GetSysLog with the syslog off = %+v", got)
		}
		f.SetSyslogState(on)
		_, err := a.SetSysLog(ctx, hubAdmin, rpcapi.SyslogSetting{})
		if apiCode(err) != 52 {
			t.Fatalf("SetSysLog: %v, want 52", err)
		}
		if got := f.Syslog(); got != on {
			t.Fatalf("state changed to %+v", got)
		}
	})

	t.Run("without b_support_syslog the server does not support it", func(t *testing.T) {
		f, a := newFake(t)
		f.SetCaps("b_support_syslog", 0)
		_, err := a.SetSysLog(ctx, server, rpcapi.SyslogSetting{SaveType: 1, Hostname: "h", Port: 514})
		if apiCode(err) != 33 {
			t.Fatalf("SetSysLog: %v, want 33", err)
		}
		if got := f.Syslog(); got != (rpcapi.SyslogSetting{}) {
			t.Fatalf("state changed to %+v", got)
		}
	})
}

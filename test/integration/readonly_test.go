// SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
// SPDX-License-Identifier: BSD-2-Clause

//go:build integration

package integration

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"sort"
	"testing"

	"github.com/pipiobjo/opnsense-api-go/opnsense"
)

// Claim K9 on a real firewall: a read-only client reads every resource of
// the instance and is refused every change, and the firewall's
// configuration is byte-identical afterwards. A read that fails in
// read-only mode but works with a normal client is an error (the
// transport's read list would be too narrow). The configuration is fetched
// with raw calls (core/backup/download/this, the current config.xml),
// bypassing the client; on the VM, its checksum is stable across reads and
// changes with any saved write (checked 2026-11-17 on 26.7.9_3).
func TestReadOnlyClientChangesNothing(t *testing.T) {
	r := newRaw(t)
	conf := func() [32]byte { return sha256.Sum256(r.body("/api/core/backup/download/this")) }
	before := conf()

	c := clientWith(t, func(cfg *opnsense.Config) { cfg.ReadOnly = true })
	if !c.Instance().ReadOnly {
		t.Fatal("Instance().ReadOnly not set")
	}
	ctx := context.Background()
	refusedOK := func(what string, err error) {
		t.Helper()
		var ro *opnsense.ErrReadOnly
		if !errors.As(err, &ro) || !ro.Mode {
			t.Errorf("%s: %v, want *ErrReadOnly in read-only mode", what, err)
		}
	}
	var ids []string
	sc := currentScope()
	for pkg, d := range c.Data().Docs {
		if !sc.has(pkg) {
			continue // another VM of a parallel run reads it
		}
		for id := range d.Resources {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	rw := client(t)
	// readFails: the read failed in read-only mode; it is an error when the
	// same read works without read-only mode
	readFails := func(what string, roErr, rwErr error) {
		t.Helper()
		if errors.Is(roErr, opnsense.ErrWriteRefused) || rwErr == nil {
			t.Errorf("%s: fails in read-only mode (%v) but works without", what, roErr)
		}
	}
	var entries, settings, read int
	for _, id := range ids {
		if e, err := c.Entries(id); err == nil {
			entries++
			list, err := e.List(ctx)
			if err != nil {
				re, _ := rw.Entries(id)
				_, rwErr := re.List(ctx)
				readFails(id+" List", err, rwErr)
			} else {
				read++
				if len(list) > 0 {
					if _, err := e.Get(ctx, list[0]); err != nil {
						re, _ := rw.Entries(id)
						_, rwErr := re.Get(ctx, list[0])
						readFails(id+" Get", err, rwErr)
					}
					refusedOK(id+" Set", e.Set(ctx, list[0], opnsense.Values{}))
					refusedOK(id+" Delete", e.Delete(ctx, list[0]))
				}
			}
			_, _, err = e.AddIssued(ctx, opnsense.Values{})
			refusedOK(id+" Add", err)
			refusedOK(id+" Apply", e.Apply(ctx))
		} else if s, err := c.Settings(id); err == nil {
			settings++
			if _, err := s.Get(ctx); err == nil {
				read++
			} else {
				rs, _ := rw.Settings(id)
				_, rwErr := rs.Get(ctx)
				readFails(id+" Settings.Get", err, rwErr)
			}
			refusedOK(id+" Settings.Set", s.Set(ctx, opnsense.Values{}))
		}
	}
	refusedOK("Client.Apply", c.Apply(ctx))
	refusedOK("Call POST", c.Call(ctx, http.MethodPost, "/api/core/firmware/check", nil, nil))
	refusedOK("Call GET action", c.Call(ctx, http.MethodGet, "/api/core/service/restart/configd", nil, nil))

	if after := conf(); after != before {
		t.Error("the configuration changed during a read-only session")
	}
	t.Logf("read-only: %d entry lists, %d settings, %d read, every change refused, configuration unchanged", entries, settings, read)
}

// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package linux

import (
	"testing"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
)

// Embed unused interfaces so unexpected calls fail rather than silently pass.
type offrampInvalidationMappable struct {
	memmap.Mappable
	ar      hostarch.AddrRange
	offset  uint64
	removed bool
}

func (m *offrampInvalidationMappable) AddMapping(_ context.Context, _ memmap.MappingSpace, ar hostarch.AddrRange, offset uint64, _ bool) error {
	m.ar, m.offset = ar, offset
	return nil
}

func (m *offrampInvalidationMappable) RemoveMapping(_ context.Context, _ memmap.MappingSpace, ar hostarch.AddrRange, offset uint64, _ bool) {
	if ar != m.ar || offset != m.offset {
		panic("unregistering a different range")
	}
	m.removed = true
}

type offrampInvalidationIdentity struct {
	memmap.MappingIdentity
	refs int
}

func (i *offrampInvalidationIdentity) IncRef()                { i.refs++ }
func (i *offrampInvalidationIdentity) DecRef(context.Context) { i.refs-- }

func TestOfframpInvalidationObservesRemapAndRetainedCache(t *testing.T) {
	ctx := context.Background()
	m := &offrampInvalidationMappable{}
	id := &offrampInvalidationIdentity{}
	p := &privateFileProvider{mappable: m, mappingIdentity: id}
	p.IncRef() // file token
	p.IncRef() // inode/cache token
	var got memmap.MappableRange
	var cows bool
	calls := 0
	if err := p.AddMapping(ctx, hostarch.PageSize, 2*hostarch.PageSize, func(r memmap.MappableRange, c bool) {
		got, cows = r, c
		calls++
	}); err != nil {
		t.Fatal(err)
	}
	// This lies beyond the original mapping, but may be used after mremap.
	ar := hostarch.AddrRange{Start: 8 * hostarch.PageSize, End: 9 * hostarch.PageSize}
	p.Invalidate(ar, memmap.InvalidateOpts{InvalidatePrivate: true})
	if got.Start != uint64(ar.Start) || got.End != uint64(ar.End) || !cows || calls != 1 {
		t.Fatalf("wrong file-offset notification: %+v cows=%v calls=%d", got, cows, calls)
	}
	p.DecRef(ctx) // last VMA gone; inode cache still alive
	if m.removed {
		t.Fatal("invalidation observation ended before Host inode-cache release")
	}
	p.Invalidate(ar, memmap.InvalidateOpts{})
	if cows || calls != 2 {
		t.Fatal("cache-only observer lost invalidation or changed COW semantics")
	}
	p.DecRef(ctx)
	if !m.removed || id.refs != 0 {
		t.Fatalf("final cleanup: removed=%v refs=%d", m.removed, id.refs)
	}
	p.Invalidate(ar, memmap.InvalidateOpts{})
	if calls != 2 {
		t.Fatal("removed observer called Host")
	}
}

func TestOfframpInvalidationCallbackIsSynchronous(t *testing.T) {
	ctx := context.Background()
	p := &privateFileProvider{
		mappable:        &offrampInvalidationMappable{},
		mappingIdentity: &offrampInvalidationIdentity{},
	}
	p.IncRef()
	defer p.DecRef(ctx)
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	if err := p.AddMapping(ctx, hostarch.PageSize, 0, func(memmap.MappableRange, bool) {
		close(entered)
		<-release
	}); err != nil {
		t.Fatal(err)
	}
	go func() {
		p.Invalidate(hostarch.AddrRange{End: hostarch.PageSize}, memmap.InvalidateOpts{})
		close(done)
	}()
	<-entered
	select {
	case <-done:
		t.Fatal("filesystem continued before Host revocation completed")
	default:
	}
	close(release)
	<-done
}

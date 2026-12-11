// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package systrap

import (
	"bytes"
	"errors"
	"math"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/memutil"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/platform"
)

func TestSamoAlignedSharedMapping(t *testing.T) {
	const size, alignment, offset = uintptr(8192), uintptr(4096), uintptr(24576)
	for _, fail := range []int{0, 1, 2} {
		for _, shift := range []int{0, 1, 4095} {
			storage := make([]byte, int(size+alignment)+4096)
			owned := storage[shift : shift+int(size+alignment) : shift+int(size+alignment)]
			base := uintptr(unsafe.Pointer(unsafe.SliceData(owned)))
			start := ((base + alignment - 1) &^ (alignment - 1)) - base
			calls, rollbacks := 0, 0
			mapFn := func(addr, length, prot, flags, fd, off uintptr) ([]byte, error) {
				calls++
				if calls == 1 {
					if addr != 0 || length != size+alignment || prot != unix.PROT_NONE || flags != unix.MAP_PRIVATE|unix.MAP_ANONYMOUS || fd != ^uintptr(0) || off != 0 {
						t.Fatal("invalid reservation request")
					}
				} else if addr%alignment != 0 || addr < base || addr+length > base+uintptr(len(owned)) || length != size || prot != unix.PROT_READ|unix.PROT_WRITE || flags != unix.MAP_SHARED|unix.MAP_FIXED_NOREPLACE || fd != 37 || off != offset {
					t.Fatal("fixed mapping escaped its reservation or changed protocol")
				}
				if calls == fail {
					return nil, unix.EAGAIN
				}
				if calls == 1 {
					return owned, nil
				}
				start := addr - base
				return owned[start : start+size : start+size], nil
			}
			unmapFn := func(mapping []byte) error {
				rollbacks++
				addr, length := uintptr(unsafe.Pointer(unsafe.SliceData(mapping))), uintptr(cap(mapping))
				if rollbacks == 1 {
					if addr != base+start || length != size {
						t.Fatal("middle release outside reservation")
					}
				} else if !(addr == base && length == start || addr == base+start+size && length == alignment-start) {
					t.Fatal("rollback touches the released middle or another mapping")
				}
				return nil
			}
			reserved, mapped, err := samoGvisorMapAlignedShared(37, size, offset, alignment, mapFn, unmapFn)
			if fail == 0 {
				if err != nil || len(mapped) != int(size) || len(reserved) != len(owned) || rollbacks != 1 {
					t.Fatalf("mapping failed: %v", err)
				}
			} else {
				want := 0
				if fail == 2 {
					want = 2
					if start != 0 {
						want++
					}
				}
				if err != unix.EAGAIN || reserved != nil || mapped != nil || rollbacks != want || calls != fail {
					t.Fatalf("failure did not roll back: err=%v calls=%d rollback=%d", err, calls, rollbacks)
				}
			}
		}
	}
	for _, args := range [][2]uintptr{{0, alignment}, {size, 0}, {size, 3}, {^uintptr(0), alignment}} {
		_, _, err := samoGvisorMapAlignedShared(37, args[0], offset, args[1], nil, nil)
		if err != unix.EINVAL {
			t.Fatalf("invalid dimensions accepted: %v", args)
		}
	}
}

func TestSamoAlignedSharedNativeMapping(t *testing.T) {
	fd, err := unix.MemfdCreate("samo-alignment-test", unix.MFD_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := unix.Ftruncate(fd, 8192); err != nil {
		t.Fatal(err)
	}
	reservation, mapping, err := samoGvisorMapAlignedShared(int32(fd), 8192, 0, 4096, memutil.MapSlice, memutil.UnmapSlice)
	if err != nil {
		t.Fatal(err)
	}
	defer memutil.UnmapSlice(reservation)
	if uintptr(unsafe.Pointer(unsafe.SliceData(mapping)))%4096 != 0 {
		t.Fatal("unaligned file mapping")
	}
	mapping[0] = 0x6b
	var value [1]byte
	if n, err := unix.Pread(fd, value[:], 0); err != nil || n != 1 || value[0] != 0x6b {
		t.Fatalf("mapping does not expose the requested file: %d %v %x", n, err, value)
	}
}

func TestSamoAlignedSharedPreservesRacingMapping(t *testing.T) {
	var competitor []byte
	mapFn := func(addr, length, prot, flags, fd, offset uintptr) ([]byte, error) {
		if flags&unix.MAP_FIXED_NOREPLACE != 0 {
			var err error
			competitor, err = memutil.MapSlice(addr, length, unix.PROT_READ|unix.PROT_WRITE,
				unix.MAP_PRIVATE|unix.MAP_ANONYMOUS|unix.MAP_FIXED_NOREPLACE, ^uintptr(0), 0)
			if err != nil {
				t.Fatal(err)
			}
			competitor[0] = 0x52
			// The competing mapping exists before our alias mmap reaches the host.
			return nil, unix.EEXIST
		}
		return memutil.MapSlice(addr, length, prot, flags, fd, offset)
	}
	reserved, mapped, err := samoGvisorMapAlignedShared(-1, 8192, 0, 4096, mapFn, memutil.UnmapSlice)
	if competitor != nil {
		defer memutil.UnmapSlice(competitor)
	}
	if err != unix.EEXIST || reserved != nil || mapped != nil {
		t.Fatalf("unexpected mapping result: %v", err)
	}
	if competitor[0] != 0x52 {
		t.Fatal("rollback changed competing mapping")
	}
}

type samoGvisorTestMapping struct {
	refs         int
	mapped       bool
	identity     platform.PrivateFileIdentity
	translations []memmap.Translation
	translateErr error
}

func (i *samoGvisorTestMapping) IncRef() {
	i.refs++
}

func (i *samoGvisorTestMapping) DecRef(context.Context) {
	i.refs--
	if i.refs == 0 {
		i.mapped = false
	}
}

func (i *samoGvisorTestMapping) InodeIdentity() platform.PrivateFileIdentity {
	return i.identity
}

func (i *samoGvisorTestMapping) AddMapping(context.Context, uint64, uint64, func(memmap.MappableRange, bool)) error {
	i.mapped = true
	return nil
}

func (i *samoGvisorTestMapping) RemoveMapping(context.Context) {
	i.mapped = false
}

func (i *samoGvisorTestMapping) Translate(ctx context.Context, required, optional memmap.MappableRange, at hostarch.AccessType) ([]memmap.Translation, error) {
	if err := memmap.CheckTranslateResult(required, optional, at, i.translations, i.translateErr); err != nil {
		return nil, err
	}
	for _, t := range i.translations {
		t.File.IncRef(t.FileRange(), 0)
	}
	return i.translations, i.translateErr
}

type samoGvisorTestFile struct {
	memmap.DefaultMemoryType
	memmap.NoBufferedIOFallback
	refs int
	fd   int
}

func (f *samoGvisorTestFile) IncRef(memmap.FileRange, uint32) {
	f.refs++
}

func (f *samoGvisorTestFile) DecRef(memmap.FileRange) {
	f.refs--
}

func (f *samoGvisorTestFile) MapInternal(memmap.FileRange, hostarch.AccessType) (safemem.BlockSeq, error) {
	return safemem.BlockSeq{}, nil
}

func (f *samoGvisorTestFile) DataFD(memmap.FileRange) (int, error) {
	return f.fd, nil
}

func (f *samoGvisorTestFile) FD() int {
	return f.fd
}

func TestSamoGvisorFileTokenOwnership(t *testing.T) {
	ctx := context.Background()
	provider := &samoGvisorTestMapping{}
	device := &samoGvisorDeviceState{}

	if err := provider.AddMapping(ctx, hostarch.PageSize, 0, nil); err != nil {
		t.Fatalf("AddMapping: %v", err)
	}
	fileToken, inodeToken, err := device.registerFileTokens(provider)
	if err != nil {
		t.Fatalf("registerFileTokens: %v", err)
	}
	if fileToken == 0 || inodeToken == 0 || fileToken == inodeToken {
		t.Fatalf("registerFileTokens returned invalid tokens %d/%d", fileToken, inodeToken)
	}
	if got := provider.refs; got != 2 {
		t.Fatalf("provider refs after register = %d, want 2", got)
	}
	if got := len(device.tokens); got != 2 {
		t.Fatalf("registry length after register = %d, want 2", got)
	}

	if err := device.releaseToken(ctx, fileToken, linux.SAMO_USERSPACE_RELEASE_FILE, 1); err != nil {
		t.Fatalf("release file token: %v", err)
	}
	if got := provider.refs; got != 1 {
		t.Fatalf("provider refs after file release = %d, want 1", got)
	}
	if !provider.mapped {
		t.Fatal("inode-owned invalidation registration ended at file release")
	}
	if err := device.releaseToken(ctx, inodeToken, linux.SAMO_USERSPACE_RELEASE_INODE, 1); err != nil {
		t.Fatalf("release inode token: %v", err)
	}
	if got := provider.refs; got != 0 {
		t.Fatalf("provider refs after inode release = %d, want 0", got)
	}
	if provider.mapped {
		t.Fatal("provider mapping remained after final inode release")
	}
	if got := len(device.tokens); got != 0 {
		t.Fatalf("registry length after release = %d, want 0", got)
	}
	if got := len(device.inodes); got != 0 {
		t.Fatalf("inode registry length after release = %d, want 0", got)
	}
	if err := device.releaseToken(ctx, fileToken, linux.SAMO_USERSPACE_RELEASE_FILE, 1); err == nil {
		t.Fatal("duplicate file release unexpectedly succeeded")
	}
}

func TestSamoGvisorInodeTokenSharedByMappable(t *testing.T) {
	ctx := context.Background()
	identity := platform.PrivateFileIdentity{DeviceID: 12, InodeID: 34}
	first := &samoGvisorTestMapping{identity: identity}
	second := &samoGvisorTestMapping{identity: identity}
	device := &samoGvisorDeviceState{}
	for _, provider := range []*samoGvisorTestMapping{first, second} {
		if err := provider.AddMapping(ctx, hostarch.PageSize, 0, nil); err != nil {
			t.Fatalf("AddMapping: %v", err)
		}
	}

	firstFile, firstInode, err := device.registerFileTokens(first)
	if err != nil {
		t.Fatalf("register first file tokens: %v", err)
	}
	secondFile, secondInode, err := device.registerFileTokens(second)
	if err != nil {
		t.Fatalf("register second file tokens: %v", err)
	}
	if firstFile == secondFile {
		t.Fatalf("file token %d was reused", firstFile)
	}
	if firstInode != secondInode {
		t.Fatalf("inode tokens differ: %d and %d", firstInode, secondInode)
	}

	if err := device.releaseToken(ctx, firstFile, linux.SAMO_USERSPACE_RELEASE_FILE, 1); err != nil {
		t.Fatalf("release first file token: %v", err)
	}
	if err := device.releaseToken(ctx, secondFile, linux.SAMO_USERSPACE_RELEASE_FILE, 1); err != nil {
		t.Fatalf("release second file token: %v", err)
	}
	if err := device.releaseToken(ctx, firstInode, linux.SAMO_USERSPACE_RELEASE_INODE, 2); err != nil {
		t.Fatalf("release shared inode token: %v", err)
	}
	if first.refs != 0 || second.refs != 0 {
		t.Fatalf("provider refs after release = %d/%d, want 0/0", first.refs, second.refs)
	}
	if got := len(device.inodes); got != 0 {
		t.Fatalf("inode registry length after release = %d, want 0", got)
	}
}

func TestSamoGvisorDrainReleaseQueues(t *testing.T) {
	ctx := context.Background()
	provider := &samoGvisorTestMapping{}
	const queueCount = 2
	mapping := make([]byte, queueCount*linux.SAMO_USERSPACE_RELEASE_QUEUE_STRIDE)
	device := &samoGvisorDeviceState{
		tokens:         make(map[uint64]samoGvisorToken),
		releaseMapping: mapping,
		releaseCount:   queueCount,
		releaseStride:  linux.SAMO_USERSPACE_RELEASE_QUEUE_STRIDE,
	}
	if err := provider.AddMapping(ctx, hostarch.PageSize, 0, nil); err != nil {
		t.Fatalf("AddMapping: %v", err)
	}
	fileToken, inodeToken, err := device.registerFileTokens(provider)
	if err != nil {
		t.Fatalf("registerFileTokens: %v", err)
	}
	tokens := []struct {
		token uint64
		kind  uint32
	}{
		{token: fileToken, kind: linux.SAMO_USERSPACE_RELEASE_FILE},
		{token: inodeToken, kind: linux.SAMO_USERSPACE_RELEASE_INODE},
	}
	for queue, token := range tokens {
		offset := queue * linux.SAMO_USERSPACE_RELEASE_QUEUE_STRIDE
		ring := (*linux.SamoUserspaceReleaseRing)(
			unsafe.Pointer(&mapping[offset]))
		ring.Records[0] = linux.SamoUserspaceReleaseRecord{
			Token: token.token,
			Count: 1,
			Type:  token.kind,
		}
		atomic.StoreUint32(&ring.Tail, 1)
	}

	if err := device.drainReleases(ctx); err != nil {
		t.Fatalf("drainReleases: %v", err)
	}
	if got := provider.refs; got != 0 {
		t.Fatalf("provider refs after drain = %d, want 0", got)
	}
	if got := len(device.tokens); got != 0 {
		t.Fatalf("registry length after drain = %d, want 0", got)
	}
	for queue := range tokens {
		offset := queue * linux.SAMO_USERSPACE_RELEASE_QUEUE_STRIDE
		ring := (*linux.SamoUserspaceReleaseRing)(
			unsafe.Pointer(&mapping[offset]))
		if got := atomic.LoadUint32(&ring.Head); got != 1 {
			t.Errorf("queue %d head after drain = %d, want 1", queue, got)
		}
	}
}

func TestSamoGvisorNotifyReleaseDrainOnlyWhenPending(t *testing.T) {
	const queueCount = 2
	mapping := make([]byte, queueCount*linux.SAMO_USERSPACE_RELEASE_QUEUE_STRIDE)
	device := &samoGvisorDeviceState{
		releaseMapping: mapping,
		releaseCount:   queueCount,
		releaseStride:  linux.SAMO_USERSPACE_RELEASE_QUEUE_STRIDE,
		releaseWake:    make(chan struct{}, 1),
	}

	device.notifyReleaseDrain()
	select {
	case <-device.releaseWake:
		t.Fatal("empty release queues triggered a drain")
	default:
	}

	ring := (*linux.SamoUserspaceReleaseRing)(unsafe.Pointer(
		&mapping[linux.SAMO_USERSPACE_RELEASE_QUEUE_STRIDE]))
	atomic.StoreUint32(&ring.Tail, 1)
	device.notifyReleaseDrain()
	select {
	case <-device.releaseWake:
	default:
		t.Fatal("pending release queue did not trigger a drain")
	}
}

func TestSamoGvisorTranslateFilePages(t *testing.T) {
	const (
		guestOffset = uint64(0x2000)
		hostOffset  = uint64(0x12000)
		pageCount   = uint32(3)
		hostFD      = 37
	)
	file := &samoGvisorTestFile{fd: hostFD}
	provider := &samoGvisorTestMapping{
		mapped: true,
		translations: []memmap.Translation{{
			Source: memmap.MappableRange{
				Start: guestOffset,
				End:   guestOffset + uint64(pageCount)*uint64(hostarch.PageSize),
			},
			File:   file,
			Offset: hostOffset,
			Perms:  hostarch.AnyAccess,
		}},
	}
	pages, refs, err := samoGvisorTranslateFilePages(
		context.Background(), provider, guestOffset, pageCount,
		hostarch.AccessType{Write: true})
	if err != nil {
		t.Fatalf("samoGvisorTranslateFilePages: %v", err)
	}
	if got := len(pages); got != int(pageCount) {
		t.Fatalf("translated pages = %d, want %d", got, pageCount)
	}
	for i, page := range pages {
		if page.HostFD != hostFD {
			t.Errorf("page %d fd = %d, want %d", i, page.HostFD, hostFD)
		}
		wantOffset := hostOffset + uint64(i)*uint64(hostarch.PageSize)
		if page.HostOffset != wantOffset {
			t.Errorf("page %d offset = %#x, want %#x", i, page.HostOffset, wantOffset)
		}
	}
	if file.refs != 1 {
		t.Fatalf("translated file refs = %d, want 1", file.refs)
	}
	samoGvisorReleaseFileRanges(refs)
	if file.refs != 0 {
		t.Fatalf("file refs after release = %d, want 0", file.refs)
	}
}

func TestSamoGvisorContainsUserMem(t *testing.T) {
	tests := []struct {
		name   string
		addr   uint64
		length uint64
		want   bool
	}{
		{name: "empty below range", addr: 0, length: 0, want: true},
		{name: "first byte", addr: linux.SAMO_USERSPACE_VMAR_START, length: 1, want: true},
		{name: "last byte", addr: linux.SAMO_USERSPACE_VMAR_END - 1, length: 1, want: true},
		{name: "entire range", addr: linux.SAMO_USERSPACE_VMAR_START, length: linux.SAMO_USERSPACE_VMAR_END - linux.SAMO_USERSPACE_VMAR_START, want: true},
		{name: "below range", addr: linux.SAMO_USERSPACE_VMAR_START - 1, length: 1, want: false},
		{name: "crosses start", addr: linux.SAMO_USERSPACE_VMAR_START - 1, length: 2, want: false},
		{name: "at end", addr: linux.SAMO_USERSPACE_VMAR_END, length: 1, want: false},
		{name: "crosses end", addr: linux.SAMO_USERSPACE_VMAR_END - 1, length: 2, want: false},
		{name: "overflow", addr: math.MaxUint64 - 1, length: 4, want: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := samoGvisorContainsUserMem(hostarch.Addr(test.addr), test.length); got != test.want {
				t.Fatalf("samoGvisorContainsUserMem(%#x, %#x) = %t, want %t", test.addr, test.length, got, test.want)
			}
		})
	}
}

func TestSamoGvisorNativeUnmapRanges(t *testing.T) {
	const (
		start = hostarch.Addr(linux.SAMO_USERSPACE_VMAR_START)
		end   = hostarch.Addr(linux.SAMO_USERSPACE_VMAR_END)
	)
	tests := []struct {
		name string
		ar   hostarch.AddrRange
		want [2]hostarch.AddrRange
	}{
		{"below", hostarch.AddrRange{Start: 0, End: start}, [2]hostarch.AddrRange{{Start: 0, End: start}}},
		{"above", hostarch.AddrRange{Start: end, End: end + 4096}, [2]hostarch.AddrRange{{Start: end, End: end + 4096}}},
		{"inside", hostarch.AddrRange{Start: start, End: end}, [2]hostarch.AddrRange{}},
		{"cross start", hostarch.AddrRange{Start: start - 4096, End: start + 4096}, [2]hostarch.AddrRange{{Start: start - 4096, End: start}}},
		{"cross end", hostarch.AddrRange{Start: end - 4096, End: end + 4096}, [2]hostarch.AddrRange{{}, {Start: end, End: end + 4096}}},
		{"cross both", hostarch.AddrRange{Start: 0, End: end + 4096}, [2]hostarch.AddrRange{{Start: 0, End: start}, {Start: end, End: end + 4096}}},
		{"expanded invalidation", hostarch.AddrRange{Start: 0x4b8000, End: 0x7eaf2b200000}, [2]hostarch.AddrRange{{Start: 0x4b8000, End: start}, {Start: end, End: 0x7eaf2b200000}}},
		{"empty", hostarch.AddrRange{}, [2]hostarch.AddrRange{}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := samoGvisorNativeUnmapRanges(test.ar, true); got != test.want {
				t.Fatalf("reserved unmap(%v) = %v, want %v", test.ar, got, test.want)
			}
			if got := samoGvisorNativeUnmapRanges(test.ar, false); got != [2]hostarch.AddrRange{test.ar} {
				t.Fatalf("unreserved unmap changed range: %v", got)
			}
		})
	}
}

func TestSamoGvisorUnmapPreservesReservation(t *testing.T) {
	// A reservation may survive a failed INIT without an AS FD. No syscall
	// thread is needed: Unmap must not submit any part of this sealed interval
	// to the Host, independently of whether SAMO is currently active.
	for _, asfd := range []int32{-1, 42} {
		s := subprocess{samoGvisorReserved: true, samoGvisorTGID: 1, samoGvisorASFD: asfd}
		s.Unmap(hostarch.Addr(linux.SAMO_USERSPACE_VMAR_START),
			linux.SAMO_USERSPACE_VMAR_END-linux.SAMO_USERSPACE_VMAR_START)
		s.Unmap(hostarch.Addr(linux.SAMO_USERSPACE_VMAR_START+hostarch.PageSize), hostarch.PageSize)
	}
}

func TestSamoGvisorAddressSpaceIOApplicablePrefix(t *testing.T) {
	const (
		start = hostarch.Addr(linux.SAMO_USERSPACE_VMAR_START)
		end   = hostarch.Addr(linux.SAMO_USERSPACE_VMAR_END)
	)
	tests := []struct {
		name           string
		ar             hostarch.AddrRange
		wantLength     hostarch.Addr
		wantApplicable bool
	}{
		{name: "below range", ar: hostarch.AddrRange{Start: start - 2, End: start - 1}, wantLength: 1},
		{name: "crosses start", ar: hostarch.AddrRange{Start: start - 1, End: start + 1}, wantLength: 1},
		{name: "inside range", ar: hostarch.AddrRange{Start: start, End: start + 1}, wantLength: 1, wantApplicable: true},
		{name: "crosses end", ar: hostarch.AddrRange{Start: end - 1, End: end + 1}, wantLength: 1, wantApplicable: true},
		{name: "above range", ar: hostarch.AddrRange{Start: end, End: end + 1}, wantLength: 1},
	}

	s := subprocess{samoGvisorTGID: 1, samoGvisorASFD: 1}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			gotLength, gotApplicable := s.AddressSpaceIOApplicablePrefix(test.ar)
			if gotLength != test.wantLength || gotApplicable != test.wantApplicable {
				t.Fatalf("AddressSpaceIOApplicablePrefix(%v) = (%d, %t), want (%d, %t)", test.ar, gotLength, gotApplicable, test.wantLength, test.wantApplicable)
			}
		})
	}

	inactive := subprocess{samoGvisorASFD: -1}
	ar := hostarch.AddrRange{Start: start, End: start + 1}
	if gotLength, gotApplicable := inactive.AddressSpaceIOApplicablePrefix(ar); gotLength != ar.Length() || gotApplicable {
		t.Fatalf("inactive AddressSpaceIOApplicablePrefix(%v) = (%d, %t), want (%d, false)", ar, gotLength, gotApplicable, ar.Length())
	}
}

func TestSamoGvisorKeepSyscallUnpatched(t *testing.T) {
	inactive := subprocess{samoGvisorASFD: -1}
	active := subprocess{samoGvisorTGID: 1, samoGvisorASFD: 1}
	for _, sysno := range []uintptr{
		unix.SYS_MMAP,
		unix.SYS_MUNMAP,
		unix.SYS_MPROTECT,
		unix.SYS_BRK,
		unix.SYS_MADVISE,
	} {
		if inactive.samoGvisorKeepSyscallUnpatched(sysno) {
			t.Errorf("inactive SAMO subprocess kept memory syscall %d unpatched", sysno)
		}
		if !active.samoGvisorKeepSyscallUnpatched(sysno) {
			t.Errorf("active SAMO subprocess allowed memory syscall %d to be patched", sysno)
		}
	}
	for _, sysno := range []uintptr{
		unix.SYS_READ,
		unix.SYS_WRITE,
		unix.SYS_FUTEX,
		unix.SYS_GETPID,
	} {
		if active.samoGvisorKeepSyscallUnpatched(sysno) {
			t.Errorf("active SAMO subprocess kept non-memory syscall %d unpatched", sysno)
		}
	}
}

func TestSamoGvisorUserMemResult(t *testing.T) {
	const addr = hostarch.Addr(linux.SAMO_USERSPACE_VMAR_START)

	if done, err := samoGvisorUserMemResult(addr, 8192, 8192, 0); err != nil || done != 8192 {
		t.Fatalf("full result = (%d, %v), want (8192, nil)", done, err)
	}
	if done, err := samoGvisorUserMemResult(addr, 8192, 4096, 0); err == nil || done != 4096 {
		t.Fatalf("short success = (%d, %v), want (4096, error)", done, err)
	}
	if done, err := samoGvisorUserMemResult(addr, 8192, 4096, -int32(unix.EFAULT)); done != 4096 {
		t.Fatalf("partial fault progress = %d, want 4096", done)
	} else if fault, ok := err.(platform.SegmentationFault); !ok {
		t.Fatalf("partial fault error = %T(%v), want platform.SegmentationFault", err, err)
	} else if want := addr + 4096; fault.Addr != want {
		t.Fatalf("partial fault address = %#x, want %#x", fault.Addr, want)
	}
	if done, err := samoGvisorUserMemResult(addr, 8192, 8193, 0); err == nil || done != 0 {
		t.Fatalf("invalid progress = (%d, %v), want (0, error)", done, err)
	}
}

func TestSamoGvisorRingABILayout(t *testing.T) {
	for name, size := range map[string]struct{ got, want uintptr }{
		"access":        {unsafe.Sizeof(linux.SamoUserspaceAccess{}), 40},
		"atomic":        {unsafe.Sizeof(linux.SamoUserspaceAtomicU32{}), 32},
		"probe":         {unsafe.Sizeof(linux.SamoUserspaceProbeUser{}), 32},
		"alias resolve": {unsafe.Sizeof(linux.SamoUserspaceHotAliasResolve{}), 32},
	} {
		if size.got != size.want {
			t.Errorf("%s size = %d, want %d", name, size.got, size.want)
		}
	}
	key := linux.SamoUserspaceFutexKey{}
	if unsafe.Sizeof(key) != 24 || key.SizeBytes() != 24 ||
		unsafe.Offsetof(key.Access) != 8 || unsafe.Offsetof(key.Key) != 16 ||
		linux.SAMO_USERSPACE_ENABLE_SHARED != 0x480f ||
		linux.SAMO_USERSPACE_FUTEX_KEY != 0xc0184810 {
		t.Fatalf("shared futex UAPI layout/ioctl mismatch: %+v", key)
	}
	setup := linux.SamoUserspaceRingSetup{}
	if got, want := unsafe.Sizeof(setup), uintptr(16); got != want {
		t.Fatalf("sizeof(SamoUserspaceRingSetup) = %d, want %d", got, want)
	}
	if got, want := unsafe.Offsetof(setup.MmapOffset), uintptr(8); got != want {
		t.Fatalf("offsetof(SamoUserspaceRingSetup.MmapOffset) = %d, want %d", got, want)
	}

	descriptor := linux.SamoUserspaceRingDescriptor{}
	if got, want := unsafe.Sizeof(descriptor), uintptr(64); got != want {
		t.Fatalf("sizeof(SamoUserspaceRingDescriptor) = %d, want %d", got, want)
	}
	for name, got := range map[string]uintptr{
		"Addr":   unsafe.Offsetof(descriptor.Addr),
		"Len":    unsafe.Offsetof(descriptor.Len),
		"Op":     unsafe.Offsetof(descriptor.Op),
		"Flags":  unsafe.Offsetof(descriptor.Flags),
		"Done":   unsafe.Offsetof(descriptor.Done),
		"Result": unsafe.Offsetof(descriptor.Result),
	} {
		want := map[string]uintptr{"Addr": 0, "Len": 8, "Op": 12, "Flags": 14, "Done": 16, "Result": 20}[name]
		if got != want {
			t.Errorf("offsetof(SamoUserspaceRingDescriptor.%s) = %d, want %d", name, got, want)
		}
	}

	enter := linux.SamoUserspaceRingEnter{}
	if got, want := unsafe.Sizeof(enter), uintptr(16); got != want {
		t.Fatalf("sizeof(SamoUserspaceRingEnter) = %d, want %d", got, want)
	}
	if got, want := unsafe.Offsetof(enter.Reserved), uintptr(12); got != want {
		t.Fatalf("offsetof(SamoUserspaceRingEnter.Reserved) = %d, want %d", got, want)
	}

	fork := linux.SamoUserspaceForkIntoMM{}
	if got, want := unsafe.Sizeof(fork), uintptr(8); got != want {
		t.Fatalf("sizeof(SamoUserspaceForkIntoMM) = %d, want %d", got, want)
	}
	if got, want := unsafe.Offsetof(fork.Reserved), uintptr(4); got != want {
		t.Fatalf("offsetof(SamoUserspaceForkIntoMM.Reserved) = %d, want %d", got, want)
	}
	if got, want := unsafe.Sizeof(linux.SamoUserspaceMapFile{}), uintptr(80); got != want {
		t.Fatalf("sizeof(SamoUserspaceMapFile) = %d, want %d", got, want)
	}
	filePage := linux.SamoUserspaceFilePage{}
	if got, want := unsafe.Sizeof(filePage), uintptr(16); got != want {
		t.Fatalf("sizeof(SamoUserspaceFilePage) = %d, want %d", got, want)
	}
	if got, want := unsafe.Offsetof(filePage.HostOffset), uintptr(8); got != want {
		t.Fatalf("offsetof(SamoUserspaceFilePage.HostOffset) = %d, want %d", got, want)
	}
	fileFault := linux.SamoUserspaceFileFault{}
	invalidate := linux.SamoUserspaceFileInvalidate{}
	if got, want := unsafe.Sizeof(invalidate), uintptr(40); got != want {
		t.Fatalf("sizeof(SamoUserspaceFileInvalidate) = %d, want %d", got, want)
	}
	if got, want := unsafe.Offsetof(invalidate.Ticket), uintptr(24); got != want {
		t.Fatalf("offsetof(SamoUserspaceFileInvalidate.Ticket) = %d, want %d", got, want)
	}
	if got, want := unsafe.Sizeof(fileFault), uintptr(320); got != want {
		t.Fatalf("sizeof(SamoUserspaceFileFault) = %d, want %d", got, want)
	}
	if got, want := unsafe.Offsetof(fileFault.PageSource), uintptr(44); got != want {
		t.Fatalf("offsetof(SamoUserspaceFileFault.PageSource) = %d, want %d", got, want)
	}
	if got, want := unsafe.Offsetof(fileFault.CookieInstance), uintptr(304); got != want {
		t.Fatalf("offsetof(SamoUserspaceFileFault.CookieInstance) = %d, want %d", got, want)
	}
	releaseRing := linux.SamoUserspaceReleaseRing{}
	if got, want := unsafe.Sizeof(releaseRing), uintptr(1664); got != want {
		t.Fatalf("sizeof(SamoUserspaceReleaseRing) = %d, want %d", got, want)
	}
	if got, want := unsafe.Offsetof(releaseRing.Tail), uintptr(64); got != want {
		t.Fatalf("offsetof(SamoUserspaceReleaseRing.Tail) = %d, want %d", got, want)
	}
	if got, want := unsafe.Offsetof(releaseRing.Records), uintptr(128); got != want {
		t.Fatalf("offsetof(SamoUserspaceReleaseRing.Records) = %d, want %d", got, want)
	}
	if got, want := unsafe.Sizeof(linux.SamoUserspaceReleaseSetup{}), uintptr(24); got != want {
		t.Fatalf("sizeof(SamoUserspaceReleaseSetup) = %d, want %d", got, want)
	}
}

func TestSamoGvisorHotAliasMmapABI(t *testing.T) {
	if linux.SAMO_USERSPACE_HOT_ALIAS_PROTOCOL != 6 ||
		linux.SAMO_USERSPACE_HOT_ALIAS_MMAP_OFFSET != 6*4096 {
		t.Fatal("alias mmap protocol/offset does not match Host UAPI")
	}
	if unsafe.Sizeof(linux.SamoUserspaceHotAliasDescriptor{}) != 80 ||
		unsafe.Sizeof(linux.SamoUserspaceHotAliasReader{}) != 8 ||
		linux.SAMO_USERSPACE_RESOLVE_HOT_ALIAS != 0xc020480e {
		t.Fatal("alias descriptor/reader/resolve ABI does not match Host UAPI")
	}
}

func TestSamoGvisorRingTransferThreshold(t *testing.T) {
	for _, test := range []struct {
		length int
		want   bool
	}{
		{length: 0, want: false},
		{length: 4, want: false},
		{length: samoGvisorRingMinBytes - 1, want: false},
		{length: samoGvisorRingMinBytes, want: true},
		{length: samoGvisorRingSlotBytes, want: true},
	} {
		if got := samoGvisorUseRing(test.length); got != test.want {
			t.Errorf("samoGvisorUseRing(%d) = %t, want %t", test.length, got, test.want)
		}
	}
}

func newTestSamoGvisorRingLane() *samoGvisorRingLane {
	mapping := make([]byte, samoGvisorRingMapSize)
	return &samoGvisorRingLane{ringID: 17, mapping: mapping}
}

func newTestSamoGvisorRingPool(lanes ...*samoGvisorRingLane) *samoGvisorRingPool {
	return newSamoGvisorRingPool(lanes)
}

func TestSamoGvisorRingPoolLeasesLanesIndependently(t *testing.T) {
	lanes := make([]*samoGvisorRingLane, 4)
	for i := range lanes {
		lanes[i] = newTestSamoGvisorRingLane()
	}
	pool := newSamoGvisorRingPool(lanes)
	leased := make(map[*samoGvisorRingLane]struct{}, len(lanes))
	for range lanes {
		lane := pool.tryAcquire(7, hostarch.Addr(linux.SAMO_USERSPACE_VMAR_START))
		if lane == nil {
			t.Fatal("ring pool ran out before every lane was leased")
		}
		if _, ok := leased[lane]; ok {
			t.Fatalf("ring lane %p was leased twice", lane)
		}
		leased[lane] = struct{}{}
	}
	if lane := pool.tryAcquire(7, hostarch.Addr(linux.SAMO_USERSPACE_VMAR_START)); lane != nil {
		t.Fatalf("fully leased ring pool returned lane %p", lane)
	}
	for lane := range leased {
		pool.release(lane)
	}
}

func TestSamoGvisorRingReadBatches(t *testing.T) {
	lane := newTestSamoGvisorRingLane()
	const (
		asFD = int32(23)
		base = hostarch.Addr(linux.SAMO_USERSPACE_VMAR_START)
	)
	dst := make([]byte, samoGvisorRingBatchBytes+123)
	enterCalls := 0
	totalDescriptors := 0
	n, err := lane.transfer(asFD, base, dst, linux.SAMO_USERSPACE_RING_OP_READ,
		func(gotFD int32, enter *linux.SamoUserspaceRingEnter) unix.Errno {
			enterCalls++
			if gotFD != asFD || enter.RingID != lane.ringID || enter.Reserved != 0 {
				t.Errorf("ENTER = (fd:%d, %+v), want fd:%d ring:%d", gotFD, *enter, asFD, lane.ringID)
			}
			if enter.Count == 0 || enter.Count > samoGvisorRingEntries {
				t.Fatalf("ENTER count = %d, want 1..%d", enter.Count, samoGvisorRingEntries)
			}
			for i := 0; i < int(enter.Count); i++ {
				descriptor := lane.descriptor(i)
				if descriptor.Op != linux.SAMO_USERSPACE_RING_OP_READ || descriptor.Flags != 0 {
					t.Errorf("descriptor %d = %+v, want READ with zero flags", i, *descriptor)
				}
				value := byte(totalDescriptors + i + 1)
				for j := range lane.data(i, int(descriptor.Len)) {
					lane.data(i, int(descriptor.Len))[j] = value
				}
				descriptor.Done = descriptor.Len
				descriptor.Result = 0
			}
			totalDescriptors += int(enter.Count)
			return 0
		})
	if err != nil || n != len(dst) {
		t.Fatalf("ring read = (%d, %v), want (%d, nil)", n, err, len(dst))
	}
	if enterCalls != 2 || totalDescriptors != 9 {
		t.Fatalf("ring read used %d ENTERs/%d descriptors, want 2/9", enterCalls, totalDescriptors)
	}
	for i := 0; i < 9; i++ {
		offset := i * samoGvisorRingSlotBytes
		if got, want := dst[offset], byte(i+1); got != want {
			t.Errorf("dst[%d] = %d, want %d", offset, got, want)
		}
	}
}

func TestSamoGvisorRingWriteAndPartialRead(t *testing.T) {
	const base = hostarch.Addr(linux.SAMO_USERSPACE_VMAR_START)

	t.Run("write", func(t *testing.T) {
		lane := newTestSamoGvisorRingLane()
		src := make([]byte, samoGvisorRingBatchBytes+2*samoGvisorRingSlotBytes+17)
		for i := range src {
			src[i] = byte(i)
		}
		enterCalls := 0
		offset := 0
		n, err := lane.transfer(3, base, src, linux.SAMO_USERSPACE_RING_OP_WRITE,
			func(_ int32, enter *linux.SamoUserspaceRingEnter) unix.Errno {
				enterCalls++
				for i := 0; i < int(enter.Count); i++ {
					descriptor := lane.descriptor(i)
					length := int(descriptor.Len)
					if descriptor.Addr != uint64(base+hostarch.Addr(offset)) ||
						descriptor.Op != linux.SAMO_USERSPACE_RING_OP_WRITE ||
						!bytes.Equal(lane.data(i, length), src[offset:offset+length]) {
						t.Errorf("descriptor %d did not contain the expected WRITE payload", i)
					}
					descriptor.Done = descriptor.Len
					descriptor.Result = 0
					offset += length
				}
				return 0
			})
		if err != nil || n != len(src) {
			t.Fatalf("ring write = (%d, %v), want (%d, nil)", n, err, len(src))
		}
		if enterCalls != 2 || offset != len(src) {
			t.Fatalf("ring write used %d ENTERs and consumed %d bytes, want 2 and %d", enterCalls, offset, len(src))
		}
	})

	t.Run("partial read", func(t *testing.T) {
		lane := newTestSamoGvisorRingLane()
		dst := bytes.Repeat([]byte{0xcc}, 3*samoGvisorRingSlotBytes)
		const partial = 37
		n, err := lane.transfer(3, base, dst, linux.SAMO_USERSPACE_RING_OP_READ,
			func(_ int32, enter *linux.SamoUserspaceRingEnter) unix.Errno {
				if enter.Count != 3 {
					t.Fatalf("ENTER count = %d, want 3", enter.Count)
				}
				for i := range lane.data(0, samoGvisorRingSlotBytes) {
					lane.data(0, samoGvisorRingSlotBytes)[i] = 0x11
				}
				lane.descriptor(0).Done = lane.descriptor(0).Len
				for i := range lane.data(1, partial) {
					lane.data(1, partial)[i] = 0x22
				}
				lane.descriptor(1).Done = partial
				lane.descriptor(1).Result = -int32(unix.EFAULT)
				lane.descriptor(2).Done = 0
				lane.descriptor(2).Result = -int32(unix.ECANCELED)
				return 0
			})
		if want := samoGvisorRingSlotBytes + partial; n != want {
			t.Fatalf("partial ring read progress = %d, want %d", n, want)
		}
		fault, ok := err.(platform.SegmentationFault)
		if !ok {
			t.Fatalf("partial ring read error = %T(%v), want platform.SegmentationFault", err, err)
		}
		if want := base + hostarch.Addr(n); fault.Addr != want {
			t.Fatalf("partial ring fault address = %#x, want %#x", fault.Addr, want)
		}
		if dst[0] != 0x11 || dst[samoGvisorRingSlotBytes] != 0x22 || dst[n] != 0xcc {
			t.Fatalf("partial ring read copied bytes outside its completed prefix")
		}
	})

	t.Run("partial write", func(t *testing.T) {
		lane := newTestSamoGvisorRingLane()
		src := make([]byte, 3*samoGvisorRingSlotBytes)
		const partial = 37
		n, err := lane.transfer(3, base, src, linux.SAMO_USERSPACE_RING_OP_WRITE,
			func(_ int32, enter *linux.SamoUserspaceRingEnter) unix.Errno {
				if enter.Count != 3 {
					t.Fatalf("ENTER count = %d, want 3", enter.Count)
				}
				lane.descriptor(0).Done = lane.descriptor(0).Len
				lane.descriptor(1).Done = partial
				lane.descriptor(1).Result = -int32(unix.EFAULT)
				lane.descriptor(2).Result = -int32(unix.ECANCELED)
				return 0
			})
		if want := samoGvisorRingSlotBytes + partial; n != want {
			t.Fatalf("partial ring write progress = %d, want %d", n, want)
		}
		fault, ok := err.(platform.SegmentationFault)
		if !ok {
			t.Fatalf("partial ring write error = %T(%v), want platform.SegmentationFault", err, err)
		}
		if want := base + hostarch.Addr(n); fault.Addr != want {
			t.Fatalf("partial ring write fault address = %#x, want %#x", fault.Addr, want)
		}
	})
}

func TestSamoGvisorRingEnterErrorIsReturned(t *testing.T) {
	for _, test := range []struct {
		name         string
		length       int
		failCall     int
		wantProgress int
	}{
		{name: "first batch", length: 16, failCall: 1},
		{name: "second batch", length: samoGvisorRingBatchBytes + 16, failCall: 2, wantProgress: samoGvisorRingBatchBytes},
	} {
		t.Run(test.name, func(t *testing.T) {
			lane := newTestSamoGvisorRingLane()
			called := 0
			n, err := lane.transfer(3, hostarch.Addr(linux.SAMO_USERSPACE_VMAR_START), make([]byte, test.length), linux.SAMO_USERSPACE_RING_OP_READ,
				func(_ int32, enter *linux.SamoUserspaceRingEnter) unix.Errno {
					called++
					if called == test.failCall {
						return unix.EIO
					}
					for i := 0; i < int(enter.Count); i++ {
						lane.descriptor(i).Done = lane.descriptor(i).Len
					}
					return 0
				})
			var enterErr *samoGvisorRingEnterError
			if n != test.wantProgress || !errors.Is(err, unix.EIO) || !errors.As(err, &enterErr) || called != test.failCall {
				t.Fatalf("ring ENTER error = (%d, %T(%v), calls:%d), want (%d, *samoGvisorRingEnterError(EIO), %d)", n, err, err, called, test.wantProgress, test.failCall)
			}
		})
	}
}

func TestSamoGvisorAddressSpaceIOIterUsesRingBuffer(t *testing.T) {
	lane := newTestSamoGvisorRingLane()
	ringPool := newTestSamoGvisorRingPool(lane)
	const (
		deviceFD = int32(3)
		asFD     = int32(5)
		base     = hostarch.Addr(linux.SAMO_USERSPACE_VMAR_START)
	)
	length := samoGvisorRingBatchBytes + 123
	source := make([]byte, length)
	for i := range source {
		source[i] = byte(i)
	}

	var ringWrite []byte
	device := &samoGvisorDeviceState{fd: deviceFD, ringPool: ringPool}
	enterFn := func(gotFD int32, enter *linux.SamoUserspaceRingEnter) unix.Errno {
		if gotFD != asFD {
			t.Fatalf("ENTER fd = %d, want %d", gotFD, asFD)
		}
		for i := 0; i < int(enter.Count); i++ {
			desc := lane.descriptor(i)
			switch desc.Op {
			case linux.SAMO_USERSPACE_RING_OP_WRITE:
				ringWrite = append(ringWrite, lane.data(i, int(desc.Len))...)
			case linux.SAMO_USERSPACE_RING_OP_READ:
				offset := int(hostarch.Addr(desc.Addr) - base)
				copy(lane.data(i, int(desc.Len)), source[offset:offset+int(desc.Len)])
			default:
				t.Fatalf("descriptor %d has unexpected op %d", i, desc.Op)
			}
			desc.Done = desc.Len
			desc.Result = 0
		}
		return 0
	}
	s := subprocess{
		samoGvisorDevice: device,
		samoGvisorTGID:   1,
		samoGvisorASFD:   asFD,
	}
	ars := hostarch.AddrRangeSeqOf(hostarch.AddrRange{Start: base, End: base + hostarch.Addr(length)})

	readerState := safemem.BlockSeqReader{Blocks: safemem.BlockSeqOf(safemem.BlockFromSafeSlice(source))}
	readerCalls := 0
	reader := safemem.ReaderFunc(func(dsts safemem.BlockSeq) (uint64, error) {
		readerCalls++
		block := dsts.Head().ToSlice()
		if len(block) == 0 || &block[0] != &lane.mapping[samoGvisorRingDataOffset] {
			t.Fatal("Reader did not receive the ring lane data buffer directly")
		}
		return readerState.ReadToBlocks(dsts)
	})
	if n, err := s.copyOutFromIter(ars, reader, nil, enterFn); n != int64(length) || err != nil {
		t.Fatalf("CopyOutFromIter = (%d, %v), want (%d, nil)", n, err, length)
	}
	if readerCalls != 2 || !bytes.Equal(ringWrite, source) {
		t.Fatalf("direct ring write used %d Reader calls and copied %d bytes, want 2 and %d", readerCalls, len(ringWrite), length)
	}

	var got bytes.Buffer
	writerCalls := 0
	writer := safemem.WriterFunc(func(srcs safemem.BlockSeq) (uint64, error) {
		writerCalls++
		block := srcs.Head().ToSlice()
		if len(block) == 0 || &block[0] != &lane.mapping[samoGvisorRingDataOffset] {
			t.Fatal("Writer did not receive the ring lane data buffer directly")
		}
		return safemem.FromIOWriter{Writer: &got}.WriteFromBlocks(srcs)
	})
	if n, err := s.copyInToIter(ars, writer, nil, enterFn); n != int64(length) || err != nil {
		t.Fatalf("CopyInToIter = (%d, %v), want (%d, nil)", n, err, length)
	}
	if writerCalls != 2 || !bytes.Equal(got.Bytes(), source) {
		t.Fatalf("direct ring read used %d Writer calls and copied %d bytes, want 2 and %d", writerCalls, got.Len(), length)
	}
}

func TestSamoGvisorForkIOError(t *testing.T) {
	device := &samoGvisorDeviceState{}
	parent := &subprocess{samoGvisorDevice: device, samoGvisorTGID: 1, samoGvisorASFD: math.MaxInt32 - 1}
	child := &subprocess{samoGvisorDevice: device, samoGvisorTGID: 2, samoGvisorASFD: math.MaxInt32}
	// Both targets are already initialized. An invalid FD exercises the
	// actual ioctl failure path, without INIT or a running SAMO host.
	if err := child.ForkAddressSpaceFrom(parent); err != linuxerr.EBADF {
		t.Fatalf("fork ioctl error = %T(%v), want EBADF", err, err)
	}
	if child.samoGvisorASFD != math.MaxInt32 {
		t.Fatal("failed fork replaced the target binding")
	}
	if err := (&subprocess{}).ForkAddressSpaceFrom(&subprocess{}); err != nil {
		t.Fatalf("SAMO-disabled fork: %v", err)
	}
}

func TestSamoGvisorPooledBinding(t *testing.T) {
	device := &samoGvisorDeviceState{fd: -1}
	samoGvisorDevice.Lock()
	previous := samoGvisorDevice.state
	samoGvisorDevice.state = device
	samoGvisorDevice.Unlock()
	defer func() {
		samoGvisorDevice.Lock()
		samoGvisorDevice.state = previous
		samoGvisorDevice.Unlock()
	}()
	s := subprocess{
		syscallThread:  &syscallThread{thread: &thread{tgid: 123}},
		samoGvisorTGID: 123, samoGvisorASFD: 7,
		samoGvisorDevice: device, samoGvisorReserved: true,
	}
	cache := new(samoGvisorHotAliasCache)
	s.samoGvisorHotAlias.Store(cache)
	for i := 0; i < 8; i++ {
		if err := s.samoGvisorPrepareAddressSpace(); err != nil {
			t.Fatalf("prepare pooled binding: %v", err)
		}
		// The deliberately invalid FD proves reuse does not issue INIT again.
		if err := s.InitializeAddressSpace(); err != nil {
			t.Fatalf("initialize pooled binding: %v", err)
		}
		if s.samoGvisorASFD != 7 || s.samoGvisorHotAlias.Load() != cache {
			t.Fatal("reuse replaced a binding/cache or allocated another ASFD")
		}
	}
	if err := s.samoGvisorClearMM(); err == nil {
		t.Fatal("CLEAR error was ignored")
	}
	if s.samoGvisorASFD != 7 || s.samoGvisorHotAlias.Load() != cache {
		t.Fatal("failed CLEAR discarded binding/cache ownership")
	}
	s.syscallThread.thread.tgid++
	if err := s.samoGvisorPrepareAddressSpace(); err == nil || !s.samoGvisorPoisoned {
		t.Fatal("changed host identity was accepted for pool reuse")
	}
}

func TestSamoGvisorLifecycleCommandNumbers(t *testing.T) {
	for name, pair := range map[string][2]uint32{
		"INIT":  {linux.SAMO_USERSPACE_INIT_MM, 0x4823},
		"FORK":  {linux.SAMO_USERSPACE_FORK_INTO_MM, 0x40084821},
		"CLEAR": {linux.SAMO_USERSPACE_CLEAR_MM, 0x00004822},
	} {
		if pair[0] != pair[1] {
			t.Errorf("%s ioctl = %#x, want %#x", name, pair[0], pair[1])
		}
	}
}

func TestSamoGvisorHotAliasLazyAdmission(t *testing.T) {
	const addr = hostarch.Addr(linux.SAMO_USERSPACE_VMAR_START)
	var s subprocess

	for i := 1; i < samoGvisorAliasCacheWarmup; i++ {
		if _, err, ok := s.samoGvisorGetHotAlias(addr, samoGvisorHotAliasMinBytes, 0); ok || err != nil {
			t.Fatalf("attempt %d = (%t, %v), want (false, nil)", i, ok, err)
		}
		if cache := s.samoGvisorHotAlias.Load(); cache != nil {
			t.Fatalf("attempt %d allocated cache before warmup", i)
		}
	}
	if _, err, ok := s.samoGvisorGetHotAlias(addr, samoGvisorHotAliasMinBytes, 0); ok || err != nil {
		t.Fatalf("warmup attempt = (%t, %v), want (false, nil)", ok, err)
	}
	if cache := s.samoGvisorHotAlias.Load(); cache == nil {
		t.Fatal("warmup attempt did not allocate cache")
	}
}

func TestSamoGvisorHotAliasAdmissionDoesNotStarveAlternatingLanes(t *testing.T) {
	s := &subprocess{samoGvisorASFD: -1}
	base := hostarch.Addr(linux.SAMO_USERSPACE_VMAR_START)
	other := base + hostarch.Addr(samoGvisorAliasLaneSize)
	for i := 0; i < samoGvisorAliasCacheWarmup; i++ {
		addr := base
		if i&1 != 0 {
			addr = other
		}
		if _, err, ok := s.samoGvisorGetHotAlias(addr, samoGvisorHotAliasMinBytes, 0); ok || err != nil {
			t.Fatalf("prepare(%#x) = (%t, %v), want (false, nil)", addr, ok, err)
		}
	}
	if cache := s.samoGvisorHotAlias.Load(); cache == nil {
		t.Fatal("alternating hot lanes starved cache initialization")
	}
}

func TestSamoGvisorHotAliasAdmissionAggregatesLaneAccesses(t *testing.T) {
	base := hostarch.Addr(linux.SAMO_USERSPACE_VMAR_START)
	other := base + hostarch.PageSize
	cache := new(samoGvisorHotAliasCache)
	s := subprocess{samoGvisorASFD: -1}
	s.samoGvisorHotAlias.Store(cache)

	for i := 0; i < samoGvisorAliasLaneWarmup-1; i++ {
		addr := base
		if i&1 != 0 {
			addr = other
		}
		if _, err, ok := s.samoGvisorGetHotAlias(addr, samoGvisorHotAliasMinBytes, 0); ok || err != nil {
			t.Fatalf("prepare(%#x) = (%t, %v), want (false, nil)", addr, ok, err)
		}
	}
	for _, addr := range []hostarch.Addr{base, other} {
		state := cache.seen[samoGvisorHotAliasCandidate(addr)].Load()
		if got := state & uint64(samoGvisorAliasLaneSize-1); got != samoGvisorAliasLaneWarmup-1 {
			t.Fatalf("candidate(%#x) count = %d, want %d", addr, got, samoGvisorAliasLaneWarmup-1)
		}
	}
}

func TestSamoGvisorHotAliasReplacesCollisionAfterProbation(t *testing.T) {
	cache := &samoGvisorHotAliasCache{
		ready:   1,
		mapping: make([]byte, int(samoGvisorAliasMetaSize)),
	}
	addr := hostarch.Addr(linux.SAMO_USERSPACE_VMAR_START)
	for phase := 0; phase < 2; phase++ {
		for i := 0; i < samoGvisorCollisionWarmup; i++ {
			admitted := cache.admitLane(addr, 1, true)
			if admitted != (phase == 1 && i == samoGvisorCollisionWarmup-1) {
				t.Fatalf("collision admission in phase %d at access %d = %t", phase, i, admitted)
			}
		}
	}
}

func TestSamoGvisorHotAliasReadmitsPublishedLaneMiss(t *testing.T) {
	base := hostarch.Addr(linux.SAMO_USERSPACE_VMAR_START)
	cache := &samoGvisorHotAliasCache{
		ready:   1,
		mapping: make([]byte, int(samoGvisorAliasMetaSize)),
	}
	desc := cache.descriptor(samoGvisorHotAliasSlot(base))
	desc.PageBase = samoGvisorAliasPageBase(base)
	desc.Access = uint32(samoGvisorHotAliasClass(0))
	desc.Present[0] = 1
	desc.Generation = 1
	s := subprocess{samoGvisorASFD: -1}
	s.samoGvisorHotAlias.Store(cache)

	missing := base + hostarch.PageSize
	if _, err, ok := s.samoGvisorGetHotAlias(missing, samoGvisorHotAliasMinBytes, 0); ok || err != nil {
		t.Fatalf("published lane miss = (%t, %v), want (false, nil)", ok, err)
	}
	state := cache.seen[samoGvisorHotAliasCandidate(missing)].Load()
	if got := state & uint64(samoGvisorAliasLaneSize-1); got != 1 {
		t.Fatalf("published lane miss admission count = %d, want 1", got)
	}
}

func TestSamoGvisorHotAliasSlotUsesDirectLaneIndex(t *testing.T) {
	base := hostarch.Addr(linux.SAMO_USERSPACE_VMAR_START)
	stride := hostarch.Addr(samoGvisorHotAliasSlots * samoGvisorAliasLaneSize)
	if first, second := samoGvisorHotAliasSlot(base), samoGvisorHotAliasSlot(base+stride); first != second {
		t.Fatalf("ranges one cache span apart use slots %d and %d, want the same slot", first, second)
	}
}

func TestSamoGvisorHotAliasRejectsCrossLaneRange(t *testing.T) {
	base := hostarch.Addr(linux.SAMO_USERSPACE_VMAR_START)
	addr := base + hostarch.Addr(samoGvisorAliasLaneSize-hostarch.PageSize)
	slot := samoGvisorHotAliasSlot(addr)
	cache := &samoGvisorHotAliasCache{
		ready:   1,
		mapping: make([]byte, int(samoGvisorAliasMetaSize)),
	}
	desc := cache.descriptor(slot)
	desc.PageBase = uint64(base)
	desc.Access = uint32(samoGvisorHotAliasClass(0))
	desc.Generation = 1
	desc.Present[len(desc.Present)-1] = uint64(1) << 63

	if _, _, ok := cache.load(addr, hostarch.PageSize+1, 0); ok {
		t.Fatal("cross-lane range unexpectedly hit a hot alias")
	}
}

func TestSamoGvisorHotAliasAcceptsCrossPageRange(t *testing.T) {
	base := hostarch.Addr(linux.SAMO_USERSPACE_VMAR_START)
	addr := base + hostarch.PageSize - 128
	slot := samoGvisorHotAliasSlot(addr)
	cache := &samoGvisorHotAliasCache{
		ready: 1,
		mapping: make([]byte, int(samoGvisorAliasMetaSize)+
			(int(slot)+1)*int(samoGvisorAliasLaneSize)),
	}
	desc := cache.descriptor(slot)
	desc.PageBase = uint64(base)
	desc.Access = uint32(samoGvisorHotAliasClass(0))
	desc.Present[0] = 3
	desc.Generation = 1
	s := subprocess{samoGvisorASFD: -1}
	s.samoGvisorHotAlias.Store(cache)

	alias, err, ok := s.samoGvisorGetHotAlias(addr, 256, 0)
	if !ok || err != nil {
		t.Fatalf("cross-page alias = (%t, %v), want (true, nil)", ok, err)
	}
	alias.release()
}

func TestSamoGvisorHotAliasWaitsForMappingPublication(t *testing.T) {
	cache := new(samoGvisorHotAliasCache)
	done := make(chan struct{})
	go func() {
		// Publish an immutable mapping while a reader still sees the cache's
		// already-published Go object. A zero descriptor remains a miss.
		cache.mapping = make([]byte, int(samoGvisorAliasMetaSize))
		atomic.StoreUint32(&cache.ready, 1)
		close(done)
	}()
	for i := 0; i < 1000; i++ {
		if _, _, hit := cache.load(hostarch.Addr(linux.SAMO_USERSPACE_VMAR_START), 1, 0); hit {
			t.Fatal("unpopulated mapping produced an alias hit")
		}
	}
	<-done
}

func TestSamoGvisorHotAliasReaderGuardsGeneration(t *testing.T) {
	const base = hostarch.Addr(linux.SAMO_USERSPACE_VMAR_START)
	slot := samoGvisorHotAliasSlot(base)
	cache := &samoGvisorHotAliasCache{
		ready: 1,
		mapping: make([]byte, int(samoGvisorAliasMetaSize)+
			(int(slot)+1)*int(samoGvisorAliasLaneSize)),
	}
	desc := cache.descriptor(slot)
	desc.PageBase = uint64(base)
	desc.Present[0] = 1
	desc.Generation = 7

	_, alias, ok := cache.load(base, 1, 0)
	if !ok {
		t.Fatal("published generation did not produce an alias reader")
	}
	wantState := uint64(7)
	if state := atomic.LoadUint64(&alias.reader.State); state != wantState {
		t.Fatalf("reader state = %#x, want %#x", state, wantState)
	}
	alias.release()
	if state := atomic.LoadUint64(&alias.reader.State); state != 0 {
		t.Fatalf("released reader state = %#x, want idle", state)
	}
	desc.Generation = 8
	_, alias, ok = cache.load(base, 1, 0)
	if !ok {
		t.Fatal("reused slot did not acquire the new generation")
	}
	wantState = uint64(8)
	if state := atomic.LoadUint64(&alias.reader.State); state != wantState {
		t.Fatalf("reused reader state = %#x, want %#x", state, wantState)
	}
	alias.release()
}

func TestSamoGvisorHotAliasBusyGenerationFallsBack(t *testing.T) {
	const base = hostarch.Addr(linux.SAMO_USERSPACE_VMAR_START)
	slot := samoGvisorHotAliasSlot(base)
	cache := &samoGvisorHotAliasCache{
		ready: 1,
		mapping: make([]byte, int(samoGvisorAliasMetaSize)+
			(int(slot)+1)*int(samoGvisorAliasLaneSize)),
	}
	desc := cache.descriptor(slot)
	desc.PageBase = uint64(base)
	desc.Present[0] = 1
	desc.Generation = 1
	for shard := uint32(0); shard < linux.SAMO_USERSPACE_HOT_ALIAS_READER_SHARDS; shard++ {
		atomic.StoreUint64(&cache.reader(slot, shard).State, 1)
	}

	if _, _, ok := cache.load(base, 1, 0); ok {
		t.Fatal("hot alias acquired without a free reader record")
	}
}

func TestSamoGvisorHotAliasIterUsesGenerationalAliasesDirectly(t *testing.T) {
	const base = hostarch.Addr(linux.SAMO_USERSPACE_VMAR_START)
	source := bytes.Repeat([]byte{0x5a}, hostarch.PageSize+512)
	slot := samoGvisorHotAliasSlot(base)
	cache := &samoGvisorHotAliasCache{
		ready: 1,
		mapping: make([]byte, int(samoGvisorAliasMetaSize)+
			(int(slot)+1)*int(samoGvisorAliasLaneSize)),
	}
	desc := cache.descriptor(slot)
	desc.PageBase = samoGvisorAliasPageBase(base)
	desc.Present[0] = 3
	desc.Access = uint32(samoGvisorHotAliasClass(linux.SAMO_USERSPACE_ACCESS_WRITE))
	desc.Generation = 1
	s := subprocess{samoGvisorASFD: -1}
	s.samoGvisorHotAlias.Store(cache)
	ars := hostarch.AddrRangeSeqOf(hostarch.AddrRange{
		Start: base,
		End:   base + hostarch.Addr(len(source)),
	})

	readerCalls := 0
	reader := safemem.ReaderFunc(func(dsts safemem.BlockSeq) (uint64, error) {
		readerCalls++
		if dsts.Head().NeedSafecopy() {
			t.Fatal("hot alias was exposed as unsafe memory")
		}
		return safemem.CopySeq(dsts, safemem.BlockSeqOf(
			safemem.BlockFromSafeSlice(source)))
	})
	n, err, ok := s.samoGvisorTryHotAliasCopyOutFromIter(ars, reader, nil)
	if !ok || err != nil || n != int64(len(source)) || readerCalls != 1 {
		t.Fatalf("hot-alias CopyOutFromIter = (%d, %v, %t, calls:%d), want (%d, nil, true, calls:1)", n, err, ok, readerCalls, len(source))
	}
	offset := int(samoGvisorAliasMetaSize) + int(slot)*int(samoGvisorAliasLaneSize)
	aliasContents := cache.mapping[offset : offset+len(source)]
	if !bytes.Equal(aliasContents, source) {
		t.Fatal("hot-alias CopyOutFromIter copied incorrect data")
	}
	var got bytes.Buffer
	writerCalls := 0
	writer := safemem.WriterFunc(func(srcs safemem.BlockSeq) (uint64, error) {
		writerCalls++
		if srcs.Head().NeedSafecopy() {
			t.Fatal("hot alias was exposed as unsafe memory")
		}
		return safemem.FromIOWriter{Writer: &got}.WriteFromBlocks(srcs)
	})
	n, err, ok = s.samoGvisorTryHotAliasCopyInToIter(ars, writer, nil)
	if !ok || err != nil || n != int64(len(source)) || writerCalls != 1 {
		t.Fatalf("hot-alias CopyInToIter = (%d, %v, %t, calls:%d), want (%d, nil, true, calls:1)", n, err, ok, writerCalls, len(source))
	}
	if !bytes.Equal(got.Bytes(), source) {
		t.Fatal("hot-alias CopyInToIter copied incorrect data")
	}

	failingReader := safemem.ReaderFunc(func(safemem.BlockSeq) (uint64, error) {
		return 0, linuxerr.EFAULT
	})
	if n, err, ok := s.samoGvisorTryHotAliasCopyOutFromIter(ars, failingReader, nil); ok || err != nil || n != 0 {
		t.Fatalf("faulted hot-alias CopyOutFromIter = (%d, %v, %t), want (0, nil, false)", n, err, ok)
	}
	failingWriter := safemem.WriterFunc(func(safemem.BlockSeq) (uint64, error) {
		return 0, linuxerr.EFAULT
	})
	if n, err, ok := s.samoGvisorTryHotAliasCopyInToIter(ars, failingWriter, nil); ok || err != nil || n != 0 {
		t.Fatalf("faulted hot-alias CopyInToIter = (%d, %v, %t), want (0, nil, false)", n, err, ok)
	}
}

func TestSamoGvisorHotAliasVectorHitAndMiss(t *testing.T) {
	const base = hostarch.Addr(linux.SAMO_USERSPACE_VMAR_START)
	const second = base + hostarch.Addr(samoGvisorAliasLaneSize)
	cache := &samoGvisorHotAliasCache{
		ready:   1,
		mapping: make([]byte, int(samoGvisorAliasMetaSize)+2*int(samoGvisorAliasLaneSize)),
	}
	for _, addr := range []hostarch.Addr{base, second} {
		desc := cache.descriptor(samoGvisorHotAliasSlot(addr))
		desc.PageBase = uint64(addr)
		desc.Generation = 1
		desc.Present[0] = 1
		desc.Access = uint32(samoGvisorHotAliasClass(linux.SAMO_USERSPACE_ACCESS_WRITE))
	}
	s := subprocess{samoGvisorASFD: -1}
	s.samoGvisorHotAlias.Store(cache)
	ars := hostarch.AddrRangeSeqFromSlice([]hostarch.AddrRange{
		{Start: base, End: base + 1000},
		{Start: second + 100, End: second + 3100},
	})
	data := bytes.Repeat([]byte{0x39}, 4000)
	calls := 0
	reader := safemem.ReaderFunc(func(blocks safemem.BlockSeq) (uint64, error) {
		calls++
		return safemem.CopySeq(blocks, safemem.BlockSeqOf(safemem.BlockFromSafeSlice(data)))
	})
	if n, err, ok := s.samoGvisorTryHotAliasCopyOutFromIter(ars, reader, nil); n != 4000 || err != nil || !ok || calls != 1 {
		t.Fatalf("vector write = (%d, %v, %t), calls=%d", n, err, ok, calls)
	}
	var got bytes.Buffer
	if n, err, ok := s.samoGvisorTryHotAliasCopyInToIter(ars, safemem.FromIOWriter{Writer: &got}, nil); n != 4000 || err != nil || !ok || !bytes.Equal(got.Bytes(), data) {
		t.Fatalf("vector read = (%d, %v, %t), equal=%t", n, err, ok, bytes.Equal(got.Bytes(), data))
	}
	cache.descriptor(samoGvisorHotAliasSlot(second)).Generation = 0
	if n, err, ok := s.samoGvisorTryHotAliasCopyOutFromIter(ars, reader, nil); n != 0 || err != nil || ok || calls != 1 {
		t.Fatalf("vector miss consumed stream: (%d, %v, %t), calls=%d", n, err, ok, calls)
	}
	for slot := uint32(0); slot < 2; slot++ {
		for shard := uint32(0); shard < linux.SAMO_USERSPACE_HOT_ALIAS_READER_SHARDS; shard++ {
			if cache.reader(slot, shard).State != 0 {
				t.Fatal("vector leaked a reader on hit or miss")
			}
		}
	}
}

func TestSamoGvisorDirectIOBorrowsAliasOnce(t *testing.T) {
	const base = hostarch.Addr(linux.SAMO_USERSPACE_VMAR_START)
	const size = 65536
	slot := samoGvisorHotAliasSlot(base)
	cache := &samoGvisorHotAliasCache{
		ready: 1,
		mapping: make([]byte, int(samoGvisorAliasMetaSize)+
			(int(slot)+1)*int(samoGvisorAliasLaneSize)),
	}
	desc := cache.descriptor(slot)
	desc.PageBase = uint64(base)
	desc.Generation = 1
	desc.Present[0] = 0xffff
	desc.Access = uint32(samoGvisorHotAliasClass(linux.SAMO_USERSPACE_ACCESS_WRITE))
	s := subprocess{samoGvisorASFD: -1}
	s.samoGvisorHotAlias.Store(cache)
	ars := hostarch.AddrRangeSeqOf(hostarch.AddrRange{Start: base, End: base + size})
	calls := 0
	callback := func(blocks safemem.BlockSeq) (uint64, error) {
		calls++
		if unsafe.Pointer(&blocks.Head().ToSlice()[0]) != cache.pointer(slot, base) {
			t.Fatal("direct I/O did not borrow the alias")
		}
		held := false
		for shard := uint32(0); shard < linux.SAMO_USERSPACE_HOT_ALIAS_READER_SHARDS; shard++ {
			held = held || cache.reader(slot, shard).State != 0
		}
		if !held {
			t.Fatal("alias reader was released before the callback")
		}
		return 0, linuxerr.EWOULDBLOCK
	}
	if n, err, handled := s.TryCopyOutFrom(ars, safemem.ReaderFunc(callback)); n != 0 || err != linuxerr.EWOULDBLOCK || !handled {
		t.Fatalf("direct write: %d, %v, %t", n, err, handled)
	}
	if n, err, handled := s.TryCopyInTo(ars, safemem.WriterFunc(callback)); n != 0 || err != linuxerr.EWOULDBLOCK || !handled {
		t.Fatalf("direct read: %d, %v, %t", n, err, handled)
	}
	noop := safemem.WriterFunc(func(blocks safemem.BlockSeq) (uint64, error) {
		return blocks.NumBytes(), nil
	})
	if allocs := testing.AllocsPerRun(100, func() {
		n, err, handled := s.TryCopyInTo(ars, noop)
		if n != size || err != nil || !handled {
			t.Fatal("direct alias hit failed")
		}
	}); allocs != 0 {
		t.Fatalf("single-range direct hit allocated %g objects, want zero", allocs)
	}
	// A revoked generation and a read-only lease must not reach a write
	// callback. Writable admission is delegated to the host, which owns COW.
	desc.Access = uint32(samoGvisorHotAliasClass(linux.SAMO_USERSPACE_ACCESS_READ))
	if n, err, handled := s.TryCopyOutFrom(ars, safemem.ReaderFunc(callback)); n != 0 || err != nil || handled {
		t.Fatalf("read-only alias accepted write: %d, %v, %t", n, err, handled)
	}
	desc.Generation = 0
	if n, err, handled := s.TryCopyInTo(ars, safemem.WriterFunc(callback)); n != 0 || err != nil || handled {
		t.Fatalf("revoked alias accepted read: %d, %v, %t", n, err, handled)
	}
	if calls != 2 {
		t.Fatalf("callbacks=%d, want 2", calls)
	}
	for shard := uint32(0); shard < linux.SAMO_USERSPACE_HOT_ALIAS_READER_SHARDS; shard++ {
		if cache.reader(slot, shard).State != 0 {
			t.Fatal("direct I/O leaked alias reader")
		}
	}
}

func TestSamoGvisorHotAliasAtomicUint32(t *testing.T) {
	const base = hostarch.Addr(linux.SAMO_USERSPACE_VMAR_START)
	slot := samoGvisorHotAliasSlot(base)
	cache := &samoGvisorHotAliasCache{
		ready: 1,
		mapping: make([]byte, int(samoGvisorAliasMetaSize)+
			(int(slot)+1)*int(samoGvisorAliasLaneSize)),
	}
	desc := cache.descriptor(slot)
	desc.PageBase = samoGvisorAliasPageBase(base)
	desc.Present[0] = 1
	desc.Access = uint32(samoGvisorHotAliasClass(linux.SAMO_USERSPACE_ACCESS_WRITE))
	desc.Generation = 1
	s := subprocess{samoGvisorASFD: -1}
	s.samoGvisorHotAlias.Store(cache)

	word := (*uint32)(cache.pointer(slot, base))
	*word = 7
	if value, err, ok := s.samoGvisorTryHotAliasAtomicUint32(
		base, linux.SAMO_USERSPACE_ATOMIC_U32_CMPXCHG, 7, 11); !ok || err != nil || value != 7 {
		t.Fatalf("hot-alias cmpxchg = (%d, %v, %t), want (7, nil, true)", value, err, ok)
	}
	if value, err, ok := s.samoGvisorTryHotAliasAtomicUint32(
		base, linux.SAMO_USERSPACE_ATOMIC_U32_ADD, 0, 5); !ok || err != nil || value != 11 {
		t.Fatalf("hot-alias add = (%d, %v, %t), want (11, nil, true)", value, err, ok)
	}
	if value := atomic.LoadUint32(word); value != 16 {
		t.Fatalf("hot-alias atomic value = %d, want 16", value)
	}
}

func TestSamoGvisorAddressSpaceIOIterWaitsForRingLane(t *testing.T) {
	lane := newTestSamoGvisorRingLane()
	ringPool := newTestSamoGvisorRingPool(lane)
	held := ringPool.acquire(5, hostarch.Addr(linux.SAMO_USERSPACE_VMAR_START))
	device := &samoGvisorDeviceState{ringPool: ringPool}
	s := subprocess{
		samoGvisorDevice: device,
		samoGvisorTGID:   1,
		samoGvisorASFD:   5,
	}
	ars := hostarch.AddrRangeSeqOf(hostarch.AddrRange{
		Start: hostarch.Addr(linux.SAMO_USERSPACE_VMAR_START),
		End:   hostarch.Addr(linux.SAMO_USERSPACE_VMAR_START + samoGvisorRingMinBytes),
	})
	type result struct {
		n   int64
		err error
	}
	resultCh := make(chan result, 1)
	go func() {
		n, err := s.copyOutFromIter(ars, safemem.ReaderFunc(func(dsts safemem.BlockSeq) (uint64, error) {
			return safemem.ZeroSeq(dsts)
		}), nil, func(_ int32, enter *linux.SamoUserspaceRingEnter) unix.Errno {
			for i := 0; i < int(enter.Count); i++ {
				lane.descriptor(i).Done = lane.descriptor(i).Len
			}
			return 0
		})
		resultCh <- result{n: n, err: err}
	}()

	deadline := time.Now().Add(time.Second)
	for ringPool.waiters.Load() == 0 && time.Now().Before(deadline) {
		runtime.Gosched()
	}
	if ringPool.waiters.Load() == 0 {
		t.Fatal("stream did not wait for the busy ring lane")
	}
	select {
	case got := <-resultCh:
		t.Fatalf("stream returned before a ring lane was available: (%d, %v)", got.n, got.err)
	default:
	}
	ringPool.release(held)
	got := <-resultCh
	if got.n != samoGvisorRingMinBytes || got.err != nil {
		t.Fatalf("stream after ring lane release = (%d, %v), want (%d, nil)", got.n, got.err, samoGvisorRingMinBytes)
	}
}

func TestSamoGvisorAddressSpaceIOIterRetriesFileFaultWithoutRereading(t *testing.T) {
	lane := newTestSamoGvisorRingLane()
	ringPool := newTestSamoGvisorRingPool(lane)
	const (
		deviceFD = int32(3)
		asFD     = int32(5)
		base     = hostarch.Addr(linux.SAMO_USERSPACE_VMAR_START)
	)
	device := &samoGvisorDeviceState{fd: deviceFD, ringPool: ringPool}
	s := subprocess{
		samoGvisorDevice: device,
		samoGvisorTGID:   1,
		samoGvisorASFD:   asFD,
	}
	source := bytes.Repeat([]byte{0x5a}, hostarch.PageSize)
	ars := hostarch.AddrRangeSeqOf(hostarch.AddrRange{Start: base, End: base + hostarch.Addr(len(source))})

	readerCalls := 0
	reader := safemem.ReaderFunc(func(dsts safemem.BlockSeq) (uint64, error) {
		readerCalls++
		return safemem.CopySeq(dsts, safemem.BlockSeqOf(safemem.BlockFromSafeSlice(source)))
	})
	enterCalls := 0
	enterFn := func(int32, *linux.SamoUserspaceRingEnter) unix.Errno {
		enterCalls++
		desc := lane.descriptor(0)
		if enterCalls == 1 {
			desc.Result = -int32(unix.EAGAIN)
			return 0
		}
		if got := lane.data(0, int(desc.Len)); !bytes.Equal(got, source) {
			t.Fatal("ring retry did not retain the Reader's data")
		}
		desc.Done = desc.Len
		desc.Result = 0
		return 0
	}
	faultCalls := 0
	handleFault := func(addr hostarch.Addr, at hostarch.AccessType) error {
		faultCalls++
		if addr != base || at != hostarch.Write {
			t.Fatalf("fault handler = (%#x, %v), want (%#x, %v)", addr, at, base, hostarch.Write)
		}
		return nil
	}

	if n, err := s.copyOutFromIter(ars, reader, handleFault, enterFn); n != int64(len(source)) || err != nil {
		t.Fatalf("CopyOutFromIter = (%d, %v), want (%d, nil)", n, err, len(source))
	}
	if readerCalls != 1 || enterCalls != 2 || faultCalls != 1 {
		t.Fatalf("retry calls = (reader:%d, enter:%d, fault:%d), want (1, 2, 1)", readerCalls, enterCalls, faultCalls)
	}
}

func TestSamoGvisorAddressSpaceIOIterRetriesPartialWriteFileFault(t *testing.T) {
	lane := newTestSamoGvisorRingLane()
	s := subprocess{
		samoGvisorDevice: &samoGvisorDeviceState{fd: 3, ringPool: newTestSamoGvisorRingPool(lane)},
		samoGvisorTGID:   1,
		samoGvisorASFD:   5,
	}
	const base = hostarch.Addr(linux.SAMO_USERSPACE_VMAR_START)
	source := make([]byte, 3*hostarch.PageSize)
	for i := range source {
		source[i] = byte(i / hostarch.PageSize)
	}
	readerCalls, enterCalls, faultCalls := 0, 0, 0
	reader := safemem.ReaderFunc(func(dsts safemem.BlockSeq) (uint64, error) {
		readerCalls++
		return safemem.CopySeq(dsts, safemem.BlockSeqOf(safemem.BlockFromSafeSlice(source)))
	})
	enter := func(int32, *linux.SamoUserspaceRingEnter) unix.Errno {
		desc := lane.descriptor(0)
		offset := enterCalls * hostarch.PageSize
		if desc.Addr != uint64(base)+uint64(offset) || !bytes.Equal(lane.data(0, int(desc.Len)), source[offset:]) {
			t.Fatal("partial retry lost or repeated stream bytes")
		}
		enterCalls++
		desc.Done = hostarch.PageSize
		if enterCalls < 3 {
			desc.Result = -int32(unix.EAGAIN)
		}
		return 0
	}
	handleFault := func(addr hostarch.Addr, at hostarch.AccessType) error {
		faultCalls++
		if addr != base+hostarch.Addr(faultCalls*hostarch.PageSize) || at != hostarch.Write {
			t.Fatalf("unexpected partial fault: %#x %v", addr, at)
		}
		return nil
	}
	ars := hostarch.AddrRangeSeqOf(hostarch.AddrRange{Start: base, End: base + hostarch.Addr(len(source))})
	if n, err := s.copyOutFromIter(ars, reader, handleFault, enter); n != int64(len(source)) || err != nil || readerCalls != 1 || faultCalls != 2 {
		t.Fatalf("partial write retry = %d, %v; reads=%d faults=%d", n, err, readerCalls, faultCalls)
	}
}

func TestSamoGvisorAddressSpaceIOIterRetriesInitialReadFileFault(t *testing.T) {
	lane := newTestSamoGvisorRingLane()
	ringPool := newTestSamoGvisorRingPool(lane)
	const (
		deviceFD = int32(3)
		asFD     = int32(5)
		base     = hostarch.Addr(linux.SAMO_USERSPACE_VMAR_START)
	)
	device := &samoGvisorDeviceState{fd: deviceFD, ringPool: ringPool}
	s := subprocess{
		samoGvisorDevice: device,
		samoGvisorTGID:   1,
		samoGvisorASFD:   asFD,
	}
	source := bytes.Repeat([]byte{0x5a}, hostarch.PageSize)
	copy(lane.data(0, len(source)), source)
	ars := hostarch.AddrRangeSeqOf(hostarch.AddrRange{Start: base, End: base + hostarch.Addr(len(source))})

	enterCalls := 0
	enterFn := func(int32, *linux.SamoUserspaceRingEnter) unix.Errno {
		enterCalls++
		desc := lane.descriptor(0)
		if enterCalls == 1 {
			desc.Result = -int32(unix.EAGAIN)
			return 0
		}
		desc.Done = desc.Len
		desc.Result = 0
		return 0
	}
	faultCalls := 0
	handleFault := func(addr hostarch.Addr, at hostarch.AccessType) error {
		faultCalls++
		if addr != base || at != hostarch.Read {
			t.Fatalf("fault handler = (%#x, %v), want (%#x, %v)", addr, at, base, hostarch.Read)
		}
		return nil
	}
	var got bytes.Buffer

	if n, err := s.copyInToIter(
		ars, safemem.FromIOWriter{Writer: &got}, handleFault, enterFn,
	); n != int64(len(source)) || err != nil {
		t.Fatalf("CopyInToIter = (%d, %v), want (%d, nil)", n, err, len(source))
	}
	if enterCalls != 2 || faultCalls != 1 || !bytes.Equal(got.Bytes(), source) {
		t.Fatalf("retry result = (enter:%d, fault:%d, data:%t), want (2, 1, true)",
			enterCalls, faultCalls, bytes.Equal(got.Bytes(), source))
	}
}

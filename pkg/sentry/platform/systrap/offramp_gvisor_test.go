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
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/platform"
)

type offrampGvisorTestMapping struct {
	refs         int
	mapped       bool
	identity     platform.PrivateFileIdentity
	translations []memmap.Translation
	translateErr error
}

func (i *offrampGvisorTestMapping) IncRef() {
	i.refs++
}

func (i *offrampGvisorTestMapping) DecRef(context.Context) {
	i.refs--
	if i.refs == 0 {
		i.mapped = false
	}
}

func (i *offrampGvisorTestMapping) InodeIdentity() platform.PrivateFileIdentity {
	return i.identity
}

func (i *offrampGvisorTestMapping) AddMapping(context.Context, uint64, uint64, func(memmap.MappableRange, bool)) error {
	i.mapped = true
	return nil
}

func (i *offrampGvisorTestMapping) RemoveMapping(context.Context) {
	i.mapped = false
}

func (i *offrampGvisorTestMapping) Translate(ctx context.Context, required, optional memmap.MappableRange, at hostarch.AccessType) ([]memmap.Translation, error) {
	if err := memmap.CheckTranslateResult(required, optional, at, i.translations, i.translateErr); err != nil {
		return nil, err
	}
	for _, t := range i.translations {
		t.File.IncRef(t.FileRange(), 0)
	}
	return i.translations, i.translateErr
}

type offrampGvisorTestFile struct {
	memmap.DefaultMemoryType
	memmap.NoBufferedIOFallback
	refs int
	fd   int
}

func (f *offrampGvisorTestFile) IncRef(memmap.FileRange, uint32) {
	f.refs++
}

func (f *offrampGvisorTestFile) DecRef(memmap.FileRange) {
	f.refs--
}

func (f *offrampGvisorTestFile) MapInternal(memmap.FileRange, hostarch.AccessType) (safemem.BlockSeq, error) {
	return safemem.BlockSeq{}, nil
}

func (f *offrampGvisorTestFile) DataFD(memmap.FileRange) (int, error) {
	return f.fd, nil
}

func (f *offrampGvisorTestFile) FD() int {
	return f.fd
}

func TestOfframpGvisorFileTokenOwnership(t *testing.T) {
	ctx := context.Background()
	provider := &offrampGvisorTestMapping{}
	device := &offrampGvisorDeviceState{}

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

	if err := device.releaseToken(ctx, fileToken, linux.OFFRAMP_USERSPACE_RELEASE_FILE, 1); err != nil {
		t.Fatalf("release file token: %v", err)
	}
	if got := provider.refs; got != 1 {
		t.Fatalf("provider refs after file release = %d, want 1", got)
	}
	if !provider.mapped {
		t.Fatal("inode-owned invalidation registration ended at file release")
	}
	if err := device.releaseToken(ctx, inodeToken, linux.OFFRAMP_USERSPACE_RELEASE_INODE, 1); err != nil {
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
	if err := device.releaseToken(ctx, fileToken, linux.OFFRAMP_USERSPACE_RELEASE_FILE, 1); err == nil {
		t.Fatal("duplicate file release unexpectedly succeeded")
	}
}

func TestOfframpGvisorInodeTokenSharedByMappable(t *testing.T) {
	ctx := context.Background()
	identity := platform.PrivateFileIdentity{DeviceID: 12, InodeID: 34}
	first := &offrampGvisorTestMapping{identity: identity}
	second := &offrampGvisorTestMapping{identity: identity}
	device := &offrampGvisorDeviceState{}
	for _, provider := range []*offrampGvisorTestMapping{first, second} {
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

	if err := device.releaseToken(ctx, firstFile, linux.OFFRAMP_USERSPACE_RELEASE_FILE, 1); err != nil {
		t.Fatalf("release first file token: %v", err)
	}
	if err := device.releaseToken(ctx, secondFile, linux.OFFRAMP_USERSPACE_RELEASE_FILE, 1); err != nil {
		t.Fatalf("release second file token: %v", err)
	}
	if err := device.releaseToken(ctx, firstInode, linux.OFFRAMP_USERSPACE_RELEASE_INODE, 2); err != nil {
		t.Fatalf("release shared inode token: %v", err)
	}
	if first.refs != 0 || second.refs != 0 {
		t.Fatalf("provider refs after release = %d/%d, want 0/0", first.refs, second.refs)
	}
	if got := len(device.inodes); got != 0 {
		t.Fatalf("inode registry length after release = %d, want 0", got)
	}
}

func TestOfframpGvisorDrainReleaseQueues(t *testing.T) {
	ctx := context.Background()
	provider := &offrampGvisorTestMapping{}
	const queueCount = 2
	mapping := make([]byte, queueCount*linux.OFFRAMP_USERSPACE_RELEASE_QUEUE_STRIDE)
	device := &offrampGvisorDeviceState{
		tokens:         make(map[uint64]offrampGvisorToken),
		releaseMapping: mapping,
		releaseCount:   queueCount,
		releaseStride:  linux.OFFRAMP_USERSPACE_RELEASE_QUEUE_STRIDE,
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
		{token: fileToken, kind: linux.OFFRAMP_USERSPACE_RELEASE_FILE},
		{token: inodeToken, kind: linux.OFFRAMP_USERSPACE_RELEASE_INODE},
	}
	for queue, token := range tokens {
		offset := queue * linux.OFFRAMP_USERSPACE_RELEASE_QUEUE_STRIDE
		ring := (*linux.OfframpUserspaceReleaseRing)(
			unsafe.Pointer(&mapping[offset]))
		ring.Records[0] = linux.OfframpUserspaceReleaseRecord{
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
		offset := queue * linux.OFFRAMP_USERSPACE_RELEASE_QUEUE_STRIDE
		ring := (*linux.OfframpUserspaceReleaseRing)(
			unsafe.Pointer(&mapping[offset]))
		if got := atomic.LoadUint32(&ring.Head); got != 1 {
			t.Errorf("queue %d head after drain = %d, want 1", queue, got)
		}
	}
}

func TestOfframpGvisorNotifyReleaseDrainOnlyWhenPending(t *testing.T) {
	const queueCount = 2
	mapping := make([]byte, queueCount*linux.OFFRAMP_USERSPACE_RELEASE_QUEUE_STRIDE)
	device := &offrampGvisorDeviceState{
		releaseMapping: mapping,
		releaseCount:   queueCount,
		releaseStride:  linux.OFFRAMP_USERSPACE_RELEASE_QUEUE_STRIDE,
		releaseWake:    make(chan struct{}, 1),
	}

	device.notifyReleaseDrain()
	select {
	case <-device.releaseWake:
		t.Fatal("empty release queues triggered a drain")
	default:
	}

	ring := (*linux.OfframpUserspaceReleaseRing)(unsafe.Pointer(
		&mapping[linux.OFFRAMP_USERSPACE_RELEASE_QUEUE_STRIDE]))
	atomic.StoreUint32(&ring.Tail, 1)
	device.notifyReleaseDrain()
	select {
	case <-device.releaseWake:
	default:
		t.Fatal("pending release queue did not trigger a drain")
	}
}

func TestOfframpGvisorTranslateFilePages(t *testing.T) {
	const (
		guestOffset = uint64(0x2000)
		hostOffset  = uint64(0x12000)
		pageCount   = uint32(3)
		hostFD      = 37
	)
	file := &offrampGvisorTestFile{fd: hostFD}
	provider := &offrampGvisorTestMapping{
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
	pages, refs, err := offrampGvisorTranslateFilePages(
		context.Background(), provider, guestOffset, pageCount,
		hostarch.AccessType{Write: true})
	if err != nil {
		t.Fatalf("offrampGvisorTranslateFilePages: %v", err)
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
	offrampGvisorReleaseFileRanges(refs)
	if file.refs != 0 {
		t.Fatalf("file refs after release = %d, want 0", file.refs)
	}
}

func TestOfframpGvisorContainsUserMem(t *testing.T) {
	tests := []struct {
		name   string
		addr   uint64
		length uint64
		want   bool
	}{
		{name: "empty below range", addr: 0, length: 0, want: true},
		{name: "first byte", addr: linux.OFFRAMP_USERSPACE_VMAR_START, length: 1, want: true},
		{name: "last byte", addr: linux.OFFRAMP_USERSPACE_VMAR_END - 1, length: 1, want: true},
		{name: "entire range", addr: linux.OFFRAMP_USERSPACE_VMAR_START, length: linux.OFFRAMP_USERSPACE_VMAR_END - linux.OFFRAMP_USERSPACE_VMAR_START, want: true},
		{name: "below range", addr: linux.OFFRAMP_USERSPACE_VMAR_START - 1, length: 1, want: false},
		{name: "crosses start", addr: linux.OFFRAMP_USERSPACE_VMAR_START - 1, length: 2, want: false},
		{name: "at end", addr: linux.OFFRAMP_USERSPACE_VMAR_END, length: 1, want: false},
		{name: "crosses end", addr: linux.OFFRAMP_USERSPACE_VMAR_END - 1, length: 2, want: false},
		{name: "overflow", addr: math.MaxUint64 - 1, length: 4, want: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := offrampGvisorContainsUserMem(hostarch.Addr(test.addr), test.length); got != test.want {
				t.Fatalf("offrampGvisorContainsUserMem(%#x, %#x) = %t, want %t", test.addr, test.length, got, test.want)
			}
		})
	}
}

func TestOfframpGvisorNativeUnmapRanges(t *testing.T) {
	const (
		start = hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_START)
		end   = hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_END)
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
			if got := offrampGvisorNativeUnmapRanges(test.ar, true); got != test.want {
				t.Fatalf("reserved unmap(%v) = %v, want %v", test.ar, got, test.want)
			}
			if got := offrampGvisorNativeUnmapRanges(test.ar, false); got != [2]hostarch.AddrRange{test.ar} {
				t.Fatalf("unreserved unmap changed range: %v", got)
			}
		})
	}
}

func TestOfframpGvisorUnmapPreservesReservation(t *testing.T) {
	// A reservation may survive a failed INIT without an AS FD. No syscall
	// thread is needed: Unmap must not submit any part of this sealed interval
	// to the Host, independently of whether OFFRAMP is currently active.
	for _, asfd := range []int32{-1, 42} {
		s := subprocess{offrampGvisorReserved: true, offrampGvisorTGID: 1, offrampGvisorASFD: asfd}
		s.Unmap(hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_START),
			linux.OFFRAMP_USERSPACE_VMAR_END-linux.OFFRAMP_USERSPACE_VMAR_START)
		s.Unmap(hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_START+hostarch.PageSize), hostarch.PageSize)
	}
}

func TestOfframpGvisorAddressSpaceIOApplicablePrefix(t *testing.T) {
	const (
		start = hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_START)
		end   = hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_END)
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

	s := subprocess{offrampGvisorTGID: 1, offrampGvisorASFD: 1}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			gotLength, gotApplicable := s.AddressSpaceIOApplicablePrefix(test.ar)
			if gotLength != test.wantLength || gotApplicable != test.wantApplicable {
				t.Fatalf("AddressSpaceIOApplicablePrefix(%v) = (%d, %t), want (%d, %t)", test.ar, gotLength, gotApplicable, test.wantLength, test.wantApplicable)
			}
		})
	}

	inactive := subprocess{offrampGvisorASFD: -1}
	ar := hostarch.AddrRange{Start: start, End: start + 1}
	if gotLength, gotApplicable := inactive.AddressSpaceIOApplicablePrefix(ar); gotLength != ar.Length() || gotApplicable {
		t.Fatalf("inactive AddressSpaceIOApplicablePrefix(%v) = (%d, %t), want (%d, false)", ar, gotLength, gotApplicable, ar.Length())
	}
}

func TestOfframpGvisorKeepSyscallUnpatched(t *testing.T) {
	inactive := subprocess{offrampGvisorASFD: -1}
	active := subprocess{offrampGvisorTGID: 1, offrampGvisorASFD: 1}
	for _, sysno := range []uintptr{
		unix.SYS_MMAP,
		unix.SYS_MUNMAP,
		unix.SYS_MPROTECT,
		unix.SYS_BRK,
		unix.SYS_MADVISE,
	} {
		if inactive.offrampGvisorKeepSyscallUnpatched(sysno) {
			t.Errorf("inactive OFFRAMP subprocess kept memory syscall %d unpatched", sysno)
		}
		if !active.offrampGvisorKeepSyscallUnpatched(sysno) {
			t.Errorf("active OFFRAMP subprocess allowed memory syscall %d to be patched", sysno)
		}
	}
	for _, sysno := range []uintptr{
		unix.SYS_READ,
		unix.SYS_WRITE,
		unix.SYS_FUTEX,
		unix.SYS_GETPID,
	} {
		if active.offrampGvisorKeepSyscallUnpatched(sysno) {
			t.Errorf("active OFFRAMP subprocess kept non-memory syscall %d unpatched", sysno)
		}
	}
}

func TestOfframpGvisorUserMemResult(t *testing.T) {
	const addr = hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_START)

	if done, err := offrampGvisorUserMemResult(addr, 8192, 8192, 0); err != nil || done != 8192 {
		t.Fatalf("full result = (%d, %v), want (8192, nil)", done, err)
	}
	if done, err := offrampGvisorUserMemResult(addr, 8192, 4096, 0); err == nil || done != 4096 {
		t.Fatalf("short success = (%d, %v), want (4096, error)", done, err)
	}
	if done, err := offrampGvisorUserMemResult(addr, 8192, 4096, -int32(unix.EFAULT)); done != 4096 {
		t.Fatalf("partial fault progress = %d, want 4096", done)
	} else if fault, ok := err.(platform.SegmentationFault); !ok {
		t.Fatalf("partial fault error = %T(%v), want platform.SegmentationFault", err, err)
	} else if want := addr + 4096; fault.Addr != want {
		t.Fatalf("partial fault address = %#x, want %#x", fault.Addr, want)
	}
	if done, err := offrampGvisorUserMemResult(addr, 8192, 8193, 0); err == nil || done != 0 {
		t.Fatalf("invalid progress = (%d, %v), want (0, error)", done, err)
	}
}

func TestOfframpGvisorRingABILayout(t *testing.T) {
	for name, size := range map[string]struct{ got, want uintptr }{
		"access":        {unsafe.Sizeof(linux.OfframpUserspaceAccess{}), 40},
		"atomic":        {unsafe.Sizeof(linux.OfframpUserspaceAtomicU32{}), 32},
		"probe":         {unsafe.Sizeof(linux.OfframpUserspaceProbeUser{}), 32},
		"alias resolve": {unsafe.Sizeof(linux.OfframpUserspaceHotAliasResolve{}), 32},
	} {
		if size.got != size.want {
			t.Errorf("%s size = %d, want %d", name, size.got, size.want)
		}
	}
	key := linux.OfframpUserspaceFutexKey{}
	if unsafe.Sizeof(key) != 24 || key.SizeBytes() != 24 ||
		unsafe.Offsetof(key.Access) != 8 || unsafe.Offsetof(key.Key) != 16 ||
		linux.OFFRAMP_USERSPACE_ENABLE_SHARED != 0x480f ||
		linux.OFFRAMP_USERSPACE_FUTEX_KEY != 0xc0184810 {
		t.Fatalf("shared futex UAPI layout/ioctl mismatch: %+v", key)
	}
	setup := linux.OfframpUserspaceRingSetup{}
	if got, want := unsafe.Sizeof(setup), uintptr(16); got != want {
		t.Fatalf("sizeof(OfframpUserspaceRingSetup) = %d, want %d", got, want)
	}
	if got, want := unsafe.Offsetof(setup.MmapOffset), uintptr(8); got != want {
		t.Fatalf("offsetof(OfframpUserspaceRingSetup.MmapOffset) = %d, want %d", got, want)
	}

	descriptor := linux.OfframpUserspaceRingDescriptor{}
	if got, want := unsafe.Sizeof(descriptor), uintptr(64); got != want {
		t.Fatalf("sizeof(OfframpUserspaceRingDescriptor) = %d, want %d", got, want)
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
			t.Errorf("offsetof(OfframpUserspaceRingDescriptor.%s) = %d, want %d", name, got, want)
		}
	}

	enter := linux.OfframpUserspaceRingEnter{}
	if got, want := unsafe.Sizeof(enter), uintptr(16); got != want {
		t.Fatalf("sizeof(OfframpUserspaceRingEnter) = %d, want %d", got, want)
	}
	if got, want := unsafe.Offsetof(enter.Reserved), uintptr(12); got != want {
		t.Fatalf("offsetof(OfframpUserspaceRingEnter.Reserved) = %d, want %d", got, want)
	}

	alloc := linux.OfframpUserspaceInitMM{}
	if got, want := unsafe.Sizeof(alloc), uintptr(8); got != want {
		t.Fatalf("sizeof(OfframpUserspaceInitMM) = %d, want %d", got, want)
	}
	if got, want := unsafe.Offsetof(alloc.TargetTGID), uintptr(0); got != want {
		t.Fatalf("offsetof(OfframpUserspaceInitMM.TargetTGID) = %d, want %d", got, want)
	}

	fork := linux.OfframpUserspaceForkIntoMM{}
	if got, want := unsafe.Sizeof(fork), uintptr(8); got != want {
		t.Fatalf("sizeof(OfframpUserspaceForkIntoMM) = %d, want %d", got, want)
	}
	if got, want := unsafe.Offsetof(fork.Reserved), uintptr(4); got != want {
		t.Fatalf("offsetof(OfframpUserspaceForkIntoMM.Reserved) = %d, want %d", got, want)
	}
	if got, want := unsafe.Sizeof(linux.OfframpUserspaceMapFile{}), uintptr(80); got != want {
		t.Fatalf("sizeof(OfframpUserspaceMapFile) = %d, want %d", got, want)
	}
	filePage := linux.OfframpUserspaceFilePage{}
	if got, want := unsafe.Sizeof(filePage), uintptr(16); got != want {
		t.Fatalf("sizeof(OfframpUserspaceFilePage) = %d, want %d", got, want)
	}
	if got, want := unsafe.Offsetof(filePage.HostOffset), uintptr(8); got != want {
		t.Fatalf("offsetof(OfframpUserspaceFilePage.HostOffset) = %d, want %d", got, want)
	}
	fileFault := linux.OfframpUserspaceFileFault{}
	invalidate := linux.OfframpUserspaceFileInvalidate{}
	if got, want := unsafe.Sizeof(invalidate), uintptr(40); got != want {
		t.Fatalf("sizeof(OfframpUserspaceFileInvalidate) = %d, want %d", got, want)
	}
	if got, want := unsafe.Offsetof(invalidate.Ticket), uintptr(24); got != want {
		t.Fatalf("offsetof(OfframpUserspaceFileInvalidate.Ticket) = %d, want %d", got, want)
	}
	if got, want := unsafe.Sizeof(fileFault), uintptr(320); got != want {
		t.Fatalf("sizeof(OfframpUserspaceFileFault) = %d, want %d", got, want)
	}
	if got, want := unsafe.Offsetof(fileFault.PageSource), uintptr(44); got != want {
		t.Fatalf("offsetof(OfframpUserspaceFileFault.PageSource) = %d, want %d", got, want)
	}
	if got, want := unsafe.Offsetof(fileFault.CookieInstance), uintptr(304); got != want {
		t.Fatalf("offsetof(OfframpUserspaceFileFault.CookieInstance) = %d, want %d", got, want)
	}
	releaseRing := linux.OfframpUserspaceReleaseRing{}
	if got, want := unsafe.Sizeof(releaseRing), uintptr(1664); got != want {
		t.Fatalf("sizeof(OfframpUserspaceReleaseRing) = %d, want %d", got, want)
	}
	if got, want := unsafe.Offsetof(releaseRing.Tail), uintptr(64); got != want {
		t.Fatalf("offsetof(OfframpUserspaceReleaseRing.Tail) = %d, want %d", got, want)
	}
	if got, want := unsafe.Offsetof(releaseRing.Records), uintptr(128); got != want {
		t.Fatalf("offsetof(OfframpUserspaceReleaseRing.Records) = %d, want %d", got, want)
	}
	if got, want := unsafe.Sizeof(linux.OfframpUserspaceReleaseSetup{}), uintptr(24); got != want {
		t.Fatalf("sizeof(OfframpUserspaceReleaseSetup) = %d, want %d", got, want)
	}
}

func TestOfframpGvisorHotAliasMmapABI(t *testing.T) {
	if linux.OFFRAMP_USERSPACE_HOT_ALIAS_PROTOCOL != 6 ||
		linux.OFFRAMP_USERSPACE_HOT_ALIAS_MMAP_OFFSET != 6*4096 {
		t.Fatal("alias mmap protocol/offset does not match Host UAPI")
	}
	if unsafe.Sizeof(linux.OfframpUserspaceHotAliasDescriptor{}) != 80 ||
		unsafe.Sizeof(linux.OfframpUserspaceHotAliasReader{}) != 8 ||
		linux.OFFRAMP_USERSPACE_RESOLVE_HOT_ALIAS != 0xc020480e {
		t.Fatal("alias descriptor/reader/resolve ABI does not match Host UAPI")
	}
}

func TestOfframpGvisorRingTransferThreshold(t *testing.T) {
	for _, test := range []struct {
		length int
		want   bool
	}{
		{length: 0, want: false},
		{length: 4, want: false},
		{length: offrampGvisorRingMinBytes - 1, want: false},
		{length: offrampGvisorRingMinBytes, want: true},
		{length: offrampGvisorRingSlotBytes, want: true},
	} {
		if got := offrampGvisorUseRing(test.length); got != test.want {
			t.Errorf("offrampGvisorUseRing(%d) = %t, want %t", test.length, got, test.want)
		}
	}
}

func newTestOfframpGvisorRingLane() *offrampGvisorRingLane {
	mapping := make([]byte, offrampGvisorRingMapSize)
	return &offrampGvisorRingLane{ringID: 17, mapping: mapping}
}

func newTestOfframpGvisorRingPool(lanes ...*offrampGvisorRingLane) *offrampGvisorRingPool {
	return newOfframpGvisorRingPool(lanes)
}

func TestOfframpGvisorRingPoolLeasesLanesIndependently(t *testing.T) {
	lanes := make([]*offrampGvisorRingLane, 4)
	for i := range lanes {
		lanes[i] = newTestOfframpGvisorRingLane()
	}
	pool := newOfframpGvisorRingPool(lanes)
	leased := make(map[*offrampGvisorRingLane]struct{}, len(lanes))
	for range lanes {
		lane := pool.tryAcquire(7, hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_START))
		if lane == nil {
			t.Fatal("ring pool ran out before every lane was leased")
		}
		if _, ok := leased[lane]; ok {
			t.Fatalf("ring lane %p was leased twice", lane)
		}
		leased[lane] = struct{}{}
	}
	if lane := pool.tryAcquire(7, hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_START)); lane != nil {
		t.Fatalf("fully leased ring pool returned lane %p", lane)
	}
	for lane := range leased {
		pool.release(lane)
	}
}

func TestOfframpGvisorRingReadBatches(t *testing.T) {
	lane := newTestOfframpGvisorRingLane()
	const (
		asFD = int32(23)
		base = hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_START)
	)
	dst := make([]byte, offrampGvisorRingBatchBytes+123)
	enterCalls := 0
	totalDescriptors := 0
	n, err := lane.transfer(asFD, base, dst, linux.OFFRAMP_USERSPACE_RING_OP_READ,
		func(gotFD int32, enter *linux.OfframpUserspaceRingEnter) unix.Errno {
			enterCalls++
			if gotFD != asFD || enter.RingID != lane.ringID || enter.Reserved != 0 {
				t.Errorf("ENTER = (fd:%d, %+v), want fd:%d ring:%d", gotFD, *enter, asFD, lane.ringID)
			}
			if enter.Count == 0 || enter.Count > offrampGvisorRingEntries {
				t.Fatalf("ENTER count = %d, want 1..%d", enter.Count, offrampGvisorRingEntries)
			}
			for i := 0; i < int(enter.Count); i++ {
				descriptor := lane.descriptor(i)
				if descriptor.Op != linux.OFFRAMP_USERSPACE_RING_OP_READ || descriptor.Flags != 0 {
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
		offset := i * offrampGvisorRingSlotBytes
		if got, want := dst[offset], byte(i+1); got != want {
			t.Errorf("dst[%d] = %d, want %d", offset, got, want)
		}
	}
}

func TestOfframpGvisorRingWriteAndPartialRead(t *testing.T) {
	const base = hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_START)

	t.Run("write", func(t *testing.T) {
		lane := newTestOfframpGvisorRingLane()
		src := make([]byte, offrampGvisorRingBatchBytes+2*offrampGvisorRingSlotBytes+17)
		for i := range src {
			src[i] = byte(i)
		}
		enterCalls := 0
		offset := 0
		n, err := lane.transfer(3, base, src, linux.OFFRAMP_USERSPACE_RING_OP_WRITE,
			func(_ int32, enter *linux.OfframpUserspaceRingEnter) unix.Errno {
				enterCalls++
				for i := 0; i < int(enter.Count); i++ {
					descriptor := lane.descriptor(i)
					length := int(descriptor.Len)
					if descriptor.Addr != uint64(base+hostarch.Addr(offset)) ||
						descriptor.Op != linux.OFFRAMP_USERSPACE_RING_OP_WRITE ||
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
		lane := newTestOfframpGvisorRingLane()
		dst := bytes.Repeat([]byte{0xcc}, 3*offrampGvisorRingSlotBytes)
		const partial = 37
		n, err := lane.transfer(3, base, dst, linux.OFFRAMP_USERSPACE_RING_OP_READ,
			func(_ int32, enter *linux.OfframpUserspaceRingEnter) unix.Errno {
				if enter.Count != 3 {
					t.Fatalf("ENTER count = %d, want 3", enter.Count)
				}
				for i := range lane.data(0, offrampGvisorRingSlotBytes) {
					lane.data(0, offrampGvisorRingSlotBytes)[i] = 0x11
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
		if want := offrampGvisorRingSlotBytes + partial; n != want {
			t.Fatalf("partial ring read progress = %d, want %d", n, want)
		}
		fault, ok := err.(platform.SegmentationFault)
		if !ok {
			t.Fatalf("partial ring read error = %T(%v), want platform.SegmentationFault", err, err)
		}
		if want := base + hostarch.Addr(n); fault.Addr != want {
			t.Fatalf("partial ring fault address = %#x, want %#x", fault.Addr, want)
		}
		if dst[0] != 0x11 || dst[offrampGvisorRingSlotBytes] != 0x22 || dst[n] != 0xcc {
			t.Fatalf("partial ring read copied bytes outside its completed prefix")
		}
	})

	t.Run("partial write", func(t *testing.T) {
		lane := newTestOfframpGvisorRingLane()
		src := make([]byte, 3*offrampGvisorRingSlotBytes)
		const partial = 37
		n, err := lane.transfer(3, base, src, linux.OFFRAMP_USERSPACE_RING_OP_WRITE,
			func(_ int32, enter *linux.OfframpUserspaceRingEnter) unix.Errno {
				if enter.Count != 3 {
					t.Fatalf("ENTER count = %d, want 3", enter.Count)
				}
				lane.descriptor(0).Done = lane.descriptor(0).Len
				lane.descriptor(1).Done = partial
				lane.descriptor(1).Result = -int32(unix.EFAULT)
				lane.descriptor(2).Result = -int32(unix.ECANCELED)
				return 0
			})
		if want := offrampGvisorRingSlotBytes + partial; n != want {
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

func TestOfframpGvisorRingEnterErrorIsReturned(t *testing.T) {
	for _, test := range []struct {
		name         string
		length       int
		failCall     int
		wantProgress int
	}{
		{name: "first batch", length: 16, failCall: 1},
		{name: "second batch", length: offrampGvisorRingBatchBytes + 16, failCall: 2, wantProgress: offrampGvisorRingBatchBytes},
	} {
		t.Run(test.name, func(t *testing.T) {
			lane := newTestOfframpGvisorRingLane()
			called := 0
			n, err := lane.transfer(3, hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_START), make([]byte, test.length), linux.OFFRAMP_USERSPACE_RING_OP_READ,
				func(_ int32, enter *linux.OfframpUserspaceRingEnter) unix.Errno {
					called++
					if called == test.failCall {
						return unix.EIO
					}
					for i := 0; i < int(enter.Count); i++ {
						lane.descriptor(i).Done = lane.descriptor(i).Len
					}
					return 0
				})
			var enterErr *offrampGvisorRingEnterError
			if n != test.wantProgress || !errors.Is(err, unix.EIO) || !errors.As(err, &enterErr) || called != test.failCall {
				t.Fatalf("ring ENTER error = (%d, %T(%v), calls:%d), want (%d, *offrampGvisorRingEnterError(EIO), %d)", n, err, err, called, test.wantProgress, test.failCall)
			}
		})
	}
}

func TestOfframpGvisorAddressSpaceIOIterUsesRingBuffer(t *testing.T) {
	lane := newTestOfframpGvisorRingLane()
	ringPool := newTestOfframpGvisorRingPool(lane)
	const (
		deviceFD = int32(3)
		asFD     = int32(5)
		base     = hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_START)
	)
	length := offrampGvisorRingBatchBytes + 123
	source := make([]byte, length)
	for i := range source {
		source[i] = byte(i)
	}

	var ringWrite []byte
	device := &offrampGvisorDeviceState{fd: deviceFD, ringPool: ringPool}
	enterFn := func(gotFD int32, enter *linux.OfframpUserspaceRingEnter) unix.Errno {
		if gotFD != asFD {
			t.Fatalf("ENTER fd = %d, want %d", gotFD, asFD)
		}
		for i := 0; i < int(enter.Count); i++ {
			desc := lane.descriptor(i)
			switch desc.Op {
			case linux.OFFRAMP_USERSPACE_RING_OP_WRITE:
				ringWrite = append(ringWrite, lane.data(i, int(desc.Len))...)
			case linux.OFFRAMP_USERSPACE_RING_OP_READ:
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
		offrampGvisorDevice: device,
		offrampGvisorTGID:   1,
		offrampGvisorASFD:   asFD,
	}
	ars := hostarch.AddrRangeSeqOf(hostarch.AddrRange{Start: base, End: base + hostarch.Addr(length)})

	readerState := safemem.BlockSeqReader{Blocks: safemem.BlockSeqOf(safemem.BlockFromSafeSlice(source))}
	readerCalls := 0
	reader := safemem.ReaderFunc(func(dsts safemem.BlockSeq) (uint64, error) {
		readerCalls++
		block := dsts.Head().ToSlice()
		if len(block) == 0 || &block[0] != &lane.mapping[offrampGvisorRingDataOffset] {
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
		if len(block) == 0 || &block[0] != &lane.mapping[offrampGvisorRingDataOffset] {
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

func TestOfframpGvisorForkIOError(t *testing.T) {
	device := &offrampGvisorDeviceState{}
	parent := &subprocess{offrampGvisorDevice: device, offrampGvisorTGID: 1, offrampGvisorASFD: math.MaxInt32 - 1}
	child := &subprocess{offrampGvisorDevice: device, offrampGvisorTGID: 2, offrampGvisorASFD: math.MaxInt32}
	// Both targets are already initialized. An invalid FD exercises the
	// actual ioctl failure path, without INIT or a running OFFRAMP host.
	if err := child.ForkAddressSpaceFrom(parent); err != linuxerr.EBADF {
		t.Fatalf("fork ioctl error = %T(%v), want EBADF", err, err)
	}
	if child.offrampGvisorASFD != math.MaxInt32 {
		t.Fatal("failed fork replaced the target binding")
	}
	if err := (&subprocess{}).ForkAddressSpaceFrom(&subprocess{}); err != nil {
		t.Fatalf("OFFRAMP-disabled fork: %v", err)
	}
}

func TestOfframpGvisorPooledBinding(t *testing.T) {
	device := &offrampGvisorDeviceState{fd: -1}
	offrampGvisorDevice.Lock()
	previous := offrampGvisorDevice.state
	offrampGvisorDevice.state = device
	offrampGvisorDevice.Unlock()
	defer func() {
		offrampGvisorDevice.Lock()
		offrampGvisorDevice.state = previous
		offrampGvisorDevice.Unlock()
	}()
	s := subprocess{
		syscallThread:     &syscallThread{thread: &thread{tgid: 123}},
		offrampGvisorTGID: 123, offrampGvisorASFD: 7,
		offrampGvisorDevice: device, offrampGvisorReserved: true,
	}
	cache := new(offrampGvisorHotAliasCache)
	s.offrampGvisorHotAlias.Store(cache)
	for i := 0; i < 8; i++ {
		if err := s.offrampGvisorPrepareAddressSpace(); err != nil {
			t.Fatalf("prepare pooled binding: %v", err)
		}
		// The deliberately invalid FD proves reuse does not issue INIT again.
		if err := s.InitializeAddressSpace(); err != nil {
			t.Fatalf("initialize pooled binding: %v", err)
		}
		if s.offrampGvisorASFD != 7 || s.offrampGvisorHotAlias.Load() != cache {
			t.Fatal("reuse replaced a binding/cache or allocated another ASFD")
		}
	}
	if err := s.offrampGvisorClearMM(); err == nil {
		t.Fatal("CLEAR error was ignored")
	}
	if s.offrampGvisorASFD != 7 || s.offrampGvisorHotAlias.Load() != cache {
		t.Fatal("failed CLEAR discarded binding/cache ownership")
	}
	s.syscallThread.thread.tgid++
	if err := s.offrampGvisorPrepareAddressSpace(); err == nil || !s.offrampGvisorPoisoned {
		t.Fatal("changed host identity was accepted for pool reuse")
	}
}

func TestOfframpGvisorLifecycleCommandNumbers(t *testing.T) {
	for name, pair := range map[string][2]uint32{
		"INIT":  {linux.OFFRAMP_USERSPACE_INIT_MM, 0x40084820},
		"FORK":  {linux.OFFRAMP_USERSPACE_FORK_INTO_MM, 0x40084821},
		"CLEAR": {linux.OFFRAMP_USERSPACE_CLEAR_MM, 0x00004822},
	} {
		if pair[0] != pair[1] {
			t.Errorf("%s ioctl = %#x, want %#x", name, pair[0], pair[1])
		}
	}
}

func TestOfframpGvisorHotAliasLazyAdmission(t *testing.T) {
	const addr = hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_START)
	var s subprocess

	for i := 1; i < offrampGvisorAliasCacheWarmup; i++ {
		if _, err, ok := s.offrampGvisorGetHotAlias(addr, offrampGvisorHotAliasMinBytes, 0); ok || err != nil {
			t.Fatalf("attempt %d = (%t, %v), want (false, nil)", i, ok, err)
		}
		if cache := s.offrampGvisorHotAlias.Load(); cache != nil {
			t.Fatalf("attempt %d allocated cache before warmup", i)
		}
	}
	if _, err, ok := s.offrampGvisorGetHotAlias(addr, offrampGvisorHotAliasMinBytes, 0); ok || err != nil {
		t.Fatalf("warmup attempt = (%t, %v), want (false, nil)", ok, err)
	}
	if cache := s.offrampGvisorHotAlias.Load(); cache == nil {
		t.Fatal("warmup attempt did not allocate cache")
	}
}

func TestOfframpGvisorHotAliasAdmissionDoesNotStarveAlternatingLanes(t *testing.T) {
	s := &subprocess{offrampGvisorASFD: -1}
	base := hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_START)
	other := base + hostarch.Addr(offrampGvisorAliasLaneSize)
	for i := 0; i < offrampGvisorAliasCacheWarmup; i++ {
		addr := base
		if i&1 != 0 {
			addr = other
		}
		if _, err, ok := s.offrampGvisorGetHotAlias(addr, offrampGvisorHotAliasMinBytes, 0); ok || err != nil {
			t.Fatalf("prepare(%#x) = (%t, %v), want (false, nil)", addr, ok, err)
		}
	}
	if cache := s.offrampGvisorHotAlias.Load(); cache == nil {
		t.Fatal("alternating hot lanes starved cache initialization")
	}
}

func TestOfframpGvisorHotAliasAdmissionAggregatesLaneAccesses(t *testing.T) {
	base := hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_START)
	other := base + hostarch.PageSize
	cache := new(offrampGvisorHotAliasCache)
	s := subprocess{offrampGvisorASFD: -1}
	s.offrampGvisorHotAlias.Store(cache)

	for i := 0; i < offrampGvisorAliasLaneWarmup-1; i++ {
		addr := base
		if i&1 != 0 {
			addr = other
		}
		if _, err, ok := s.offrampGvisorGetHotAlias(addr, offrampGvisorHotAliasMinBytes, 0); ok || err != nil {
			t.Fatalf("prepare(%#x) = (%t, %v), want (false, nil)", addr, ok, err)
		}
	}
	for _, addr := range []hostarch.Addr{base, other} {
		state := cache.seen[offrampGvisorHotAliasCandidate(addr)].Load()
		if got := state & uint64(offrampGvisorAliasLaneSize-1); got != offrampGvisorAliasLaneWarmup-1 {
			t.Fatalf("candidate(%#x) count = %d, want %d", addr, got, offrampGvisorAliasLaneWarmup-1)
		}
	}
}

func TestOfframpGvisorHotAliasReplacesCollisionAfterProbation(t *testing.T) {
	cache := &offrampGvisorHotAliasCache{
		ready:   1,
		mapping: make([]byte, int(offrampGvisorAliasMetaSize)),
	}
	addr := hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_START)
	for phase := 0; phase < 2; phase++ {
		for i := 0; i < offrampGvisorCollisionWarmup; i++ {
			admitted := cache.admitLane(addr, 1, true)
			if admitted != (phase == 1 && i == offrampGvisorCollisionWarmup-1) {
				t.Fatalf("collision admission in phase %d at access %d = %t", phase, i, admitted)
			}
		}
	}
}

func TestOfframpGvisorHotAliasReadmitsPublishedLaneMiss(t *testing.T) {
	base := hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_START)
	cache := &offrampGvisorHotAliasCache{
		ready:   1,
		mapping: make([]byte, int(offrampGvisorAliasMetaSize)),
	}
	desc := cache.descriptor(offrampGvisorHotAliasSlot(base))
	desc.PageBase = offrampGvisorAliasPageBase(base)
	desc.Access = uint32(offrampGvisorHotAliasClass(0))
	desc.Present[0] = 1
	desc.Generation = 1
	s := subprocess{offrampGvisorASFD: -1}
	s.offrampGvisorHotAlias.Store(cache)

	missing := base + hostarch.PageSize
	if _, err, ok := s.offrampGvisorGetHotAlias(missing, offrampGvisorHotAliasMinBytes, 0); ok || err != nil {
		t.Fatalf("published lane miss = (%t, %v), want (false, nil)", ok, err)
	}
	state := cache.seen[offrampGvisorHotAliasCandidate(missing)].Load()
	if got := state & uint64(offrampGvisorAliasLaneSize-1); got != 1 {
		t.Fatalf("published lane miss admission count = %d, want 1", got)
	}
}

func TestOfframpGvisorHotAliasSlotUsesDirectLaneIndex(t *testing.T) {
	base := hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_START)
	stride := hostarch.Addr(offrampGvisorHotAliasSlots * offrampGvisorAliasLaneSize)
	if first, second := offrampGvisorHotAliasSlot(base), offrampGvisorHotAliasSlot(base+stride); first != second {
		t.Fatalf("ranges one cache span apart use slots %d and %d, want the same slot", first, second)
	}
}

func TestOfframpGvisorHotAliasRejectsCrossLaneRange(t *testing.T) {
	base := hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_START)
	addr := base + hostarch.Addr(offrampGvisorAliasLaneSize-hostarch.PageSize)
	slot := offrampGvisorHotAliasSlot(addr)
	cache := &offrampGvisorHotAliasCache{
		ready:   1,
		mapping: make([]byte, int(offrampGvisorAliasMetaSize)),
	}
	desc := cache.descriptor(slot)
	desc.PageBase = uint64(base)
	desc.Access = uint32(offrampGvisorHotAliasClass(0))
	desc.Generation = 1
	desc.Present[len(desc.Present)-1] = uint64(1) << 63

	if _, _, ok := cache.load(addr, hostarch.PageSize+1, 0); ok {
		t.Fatal("cross-lane range unexpectedly hit a hot alias")
	}
}

func TestOfframpGvisorHotAliasAcceptsCrossPageRange(t *testing.T) {
	base := hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_START)
	addr := base + hostarch.PageSize - 128
	slot := offrampGvisorHotAliasSlot(addr)
	cache := &offrampGvisorHotAliasCache{
		ready: 1,
		mapping: make([]byte, int(offrampGvisorAliasMetaSize)+
			(int(slot)+1)*int(offrampGvisorAliasLaneSize)),
	}
	desc := cache.descriptor(slot)
	desc.PageBase = uint64(base)
	desc.Access = uint32(offrampGvisorHotAliasClass(0))
	desc.Present[0] = 3
	desc.Generation = 1
	s := subprocess{offrampGvisorASFD: -1}
	s.offrampGvisorHotAlias.Store(cache)

	alias, err, ok := s.offrampGvisorGetHotAlias(addr, 256, 0)
	if !ok || err != nil {
		t.Fatalf("cross-page alias = (%t, %v), want (true, nil)", ok, err)
	}
	alias.release()
}

func TestOfframpGvisorHotAliasWaitsForMappingPublication(t *testing.T) {
	cache := new(offrampGvisorHotAliasCache)
	done := make(chan struct{})
	go func() {
		// Publish an immutable mapping while a reader still sees the cache's
		// already-published Go object. A zero descriptor remains a miss.
		cache.mapping = make([]byte, int(offrampGvisorAliasMetaSize))
		atomic.StoreUint32(&cache.ready, 1)
		close(done)
	}()
	for i := 0; i < 1000; i++ {
		if _, _, hit := cache.load(hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_START), 1, 0); hit {
			t.Fatal("unpopulated mapping produced an alias hit")
		}
	}
	<-done
}

func TestOfframpGvisorHotAliasReaderGuardsGeneration(t *testing.T) {
	const base = hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_START)
	slot := offrampGvisorHotAliasSlot(base)
	cache := &offrampGvisorHotAliasCache{
		ready: 1,
		mapping: make([]byte, int(offrampGvisorAliasMetaSize)+
			(int(slot)+1)*int(offrampGvisorAliasLaneSize)),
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

func TestOfframpGvisorHotAliasBusyGenerationFallsBack(t *testing.T) {
	const base = hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_START)
	slot := offrampGvisorHotAliasSlot(base)
	cache := &offrampGvisorHotAliasCache{
		ready: 1,
		mapping: make([]byte, int(offrampGvisorAliasMetaSize)+
			(int(slot)+1)*int(offrampGvisorAliasLaneSize)),
	}
	desc := cache.descriptor(slot)
	desc.PageBase = uint64(base)
	desc.Present[0] = 1
	desc.Generation = 1
	for shard := uint32(0); shard < linux.OFFRAMP_USERSPACE_HOT_ALIAS_READER_SHARDS; shard++ {
		atomic.StoreUint64(&cache.reader(slot, shard).State, 1)
	}

	if _, _, ok := cache.load(base, 1, 0); ok {
		t.Fatal("hot alias acquired without a free reader record")
	}
}

func TestOfframpGvisorHotAliasIterUsesGenerationalAliasesDirectly(t *testing.T) {
	const base = hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_START)
	source := bytes.Repeat([]byte{0x5a}, hostarch.PageSize+512)
	slot := offrampGvisorHotAliasSlot(base)
	cache := &offrampGvisorHotAliasCache{
		ready: 1,
		mapping: make([]byte, int(offrampGvisorAliasMetaSize)+
			(int(slot)+1)*int(offrampGvisorAliasLaneSize)),
	}
	desc := cache.descriptor(slot)
	desc.PageBase = offrampGvisorAliasPageBase(base)
	desc.Present[0] = 3
	desc.Access = uint32(offrampGvisorHotAliasClass(linux.OFFRAMP_USERSPACE_ACCESS_WRITE))
	desc.Generation = 1
	s := subprocess{offrampGvisorASFD: -1}
	s.offrampGvisorHotAlias.Store(cache)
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
	n, err, ok := s.offrampGvisorTryHotAliasCopyOutFromIter(ars, reader, nil)
	if !ok || err != nil || n != int64(len(source)) || readerCalls != 1 {
		t.Fatalf("hot-alias CopyOutFromIter = (%d, %v, %t, calls:%d), want (%d, nil, true, calls:1)", n, err, ok, readerCalls, len(source))
	}
	offset := int(offrampGvisorAliasMetaSize) + int(slot)*int(offrampGvisorAliasLaneSize)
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
	n, err, ok = s.offrampGvisorTryHotAliasCopyInToIter(ars, writer, nil)
	if !ok || err != nil || n != int64(len(source)) || writerCalls != 1 {
		t.Fatalf("hot-alias CopyInToIter = (%d, %v, %t, calls:%d), want (%d, nil, true, calls:1)", n, err, ok, writerCalls, len(source))
	}
	if !bytes.Equal(got.Bytes(), source) {
		t.Fatal("hot-alias CopyInToIter copied incorrect data")
	}

	failingReader := safemem.ReaderFunc(func(safemem.BlockSeq) (uint64, error) {
		return 0, linuxerr.EFAULT
	})
	if n, err, ok := s.offrampGvisorTryHotAliasCopyOutFromIter(ars, failingReader, nil); ok || err != nil || n != 0 {
		t.Fatalf("faulted hot-alias CopyOutFromIter = (%d, %v, %t), want (0, nil, false)", n, err, ok)
	}
	failingWriter := safemem.WriterFunc(func(safemem.BlockSeq) (uint64, error) {
		return 0, linuxerr.EFAULT
	})
	if n, err, ok := s.offrampGvisorTryHotAliasCopyInToIter(ars, failingWriter, nil); ok || err != nil || n != 0 {
		t.Fatalf("faulted hot-alias CopyInToIter = (%d, %v, %t), want (0, nil, false)", n, err, ok)
	}
}

func TestOfframpGvisorHotAliasVectorHitAndMiss(t *testing.T) {
	const base = hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_START)
	const second = base + hostarch.Addr(offrampGvisorAliasLaneSize)
	cache := &offrampGvisorHotAliasCache{
		ready:   1,
		mapping: make([]byte, int(offrampGvisorAliasMetaSize)+2*int(offrampGvisorAliasLaneSize)),
	}
	for _, addr := range []hostarch.Addr{base, second} {
		desc := cache.descriptor(offrampGvisorHotAliasSlot(addr))
		desc.PageBase = uint64(addr)
		desc.Generation = 1
		desc.Present[0] = 1
		desc.Access = uint32(offrampGvisorHotAliasClass(linux.OFFRAMP_USERSPACE_ACCESS_WRITE))
	}
	s := subprocess{offrampGvisorASFD: -1}
	s.offrampGvisorHotAlias.Store(cache)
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
	if n, err, ok := s.offrampGvisorTryHotAliasCopyOutFromIter(ars, reader, nil); n != 4000 || err != nil || !ok || calls != 1 {
		t.Fatalf("vector write = (%d, %v, %t), calls=%d", n, err, ok, calls)
	}
	var got bytes.Buffer
	if n, err, ok := s.offrampGvisorTryHotAliasCopyInToIter(ars, safemem.FromIOWriter{Writer: &got}, nil); n != 4000 || err != nil || !ok || !bytes.Equal(got.Bytes(), data) {
		t.Fatalf("vector read = (%d, %v, %t), equal=%t", n, err, ok, bytes.Equal(got.Bytes(), data))
	}
	cache.descriptor(offrampGvisorHotAliasSlot(second)).Generation = 0
	if n, err, ok := s.offrampGvisorTryHotAliasCopyOutFromIter(ars, reader, nil); n != 0 || err != nil || ok || calls != 1 {
		t.Fatalf("vector miss consumed stream: (%d, %v, %t), calls=%d", n, err, ok, calls)
	}
	for slot := uint32(0); slot < 2; slot++ {
		for shard := uint32(0); shard < linux.OFFRAMP_USERSPACE_HOT_ALIAS_READER_SHARDS; shard++ {
			if cache.reader(slot, shard).State != 0 {
				t.Fatal("vector leaked a reader on hit or miss")
			}
		}
	}
}

func TestOfframpGvisorDirectIOBorrowsAliasOnce(t *testing.T) {
	const base = hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_START)
	const size = 65536
	slot := offrampGvisorHotAliasSlot(base)
	cache := &offrampGvisorHotAliasCache{
		ready: 1,
		mapping: make([]byte, int(offrampGvisorAliasMetaSize)+
			(int(slot)+1)*int(offrampGvisorAliasLaneSize)),
	}
	desc := cache.descriptor(slot)
	desc.PageBase = uint64(base)
	desc.Generation = 1
	desc.Present[0] = 0xffff
	desc.Access = uint32(offrampGvisorHotAliasClass(linux.OFFRAMP_USERSPACE_ACCESS_WRITE))
	s := subprocess{offrampGvisorASFD: -1}
	s.offrampGvisorHotAlias.Store(cache)
	ars := hostarch.AddrRangeSeqOf(hostarch.AddrRange{Start: base, End: base + size})
	calls := 0
	callback := func(blocks safemem.BlockSeq) (uint64, error) {
		calls++
		if unsafe.Pointer(&blocks.Head().ToSlice()[0]) != cache.pointer(slot, base) {
			t.Fatal("direct I/O did not borrow the alias")
		}
		held := false
		for shard := uint32(0); shard < linux.OFFRAMP_USERSPACE_HOT_ALIAS_READER_SHARDS; shard++ {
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
	desc.Access = uint32(offrampGvisorHotAliasClass(linux.OFFRAMP_USERSPACE_ACCESS_READ))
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
	for shard := uint32(0); shard < linux.OFFRAMP_USERSPACE_HOT_ALIAS_READER_SHARDS; shard++ {
		if cache.reader(slot, shard).State != 0 {
			t.Fatal("direct I/O leaked alias reader")
		}
	}
}

func TestOfframpGvisorHotAliasAtomicUint32(t *testing.T) {
	const base = hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_START)
	slot := offrampGvisorHotAliasSlot(base)
	cache := &offrampGvisorHotAliasCache{
		ready: 1,
		mapping: make([]byte, int(offrampGvisorAliasMetaSize)+
			(int(slot)+1)*int(offrampGvisorAliasLaneSize)),
	}
	desc := cache.descriptor(slot)
	desc.PageBase = offrampGvisorAliasPageBase(base)
	desc.Present[0] = 1
	desc.Access = uint32(offrampGvisorHotAliasClass(linux.OFFRAMP_USERSPACE_ACCESS_WRITE))
	desc.Generation = 1
	s := subprocess{offrampGvisorASFD: -1}
	s.offrampGvisorHotAlias.Store(cache)

	word := (*uint32)(cache.pointer(slot, base))
	*word = 7
	if value, err, ok := s.offrampGvisorTryHotAliasAtomicUint32(
		base, linux.OFFRAMP_USERSPACE_ATOMIC_U32_CMPXCHG, 7, 11); !ok || err != nil || value != 7 {
		t.Fatalf("hot-alias cmpxchg = (%d, %v, %t), want (7, nil, true)", value, err, ok)
	}
	if value, err, ok := s.offrampGvisorTryHotAliasAtomicUint32(
		base, linux.OFFRAMP_USERSPACE_ATOMIC_U32_ADD, 0, 5); !ok || err != nil || value != 11 {
		t.Fatalf("hot-alias add = (%d, %v, %t), want (11, nil, true)", value, err, ok)
	}
	if value := atomic.LoadUint32(word); value != 16 {
		t.Fatalf("hot-alias atomic value = %d, want 16", value)
	}
}

func TestOfframpGvisorAddressSpaceIOIterWaitsForRingLane(t *testing.T) {
	lane := newTestOfframpGvisorRingLane()
	ringPool := newTestOfframpGvisorRingPool(lane)
	held := ringPool.acquire(5, hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_START))
	device := &offrampGvisorDeviceState{ringPool: ringPool}
	s := subprocess{
		offrampGvisorDevice: device,
		offrampGvisorTGID:   1,
		offrampGvisorASFD:   5,
	}
	ars := hostarch.AddrRangeSeqOf(hostarch.AddrRange{
		Start: hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_START),
		End:   hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_START + offrampGvisorRingMinBytes),
	})
	type result struct {
		n   int64
		err error
	}
	resultCh := make(chan result, 1)
	go func() {
		n, err := s.copyOutFromIter(ars, safemem.ReaderFunc(func(dsts safemem.BlockSeq) (uint64, error) {
			return safemem.ZeroSeq(dsts)
		}), nil, func(_ int32, enter *linux.OfframpUserspaceRingEnter) unix.Errno {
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
	if got.n != offrampGvisorRingMinBytes || got.err != nil {
		t.Fatalf("stream after ring lane release = (%d, %v), want (%d, nil)", got.n, got.err, offrampGvisorRingMinBytes)
	}
}

func TestOfframpGvisorAddressSpaceIOIterRetriesFileFaultWithoutRereading(t *testing.T) {
	lane := newTestOfframpGvisorRingLane()
	ringPool := newTestOfframpGvisorRingPool(lane)
	const (
		deviceFD = int32(3)
		asFD     = int32(5)
		base     = hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_START)
	)
	device := &offrampGvisorDeviceState{fd: deviceFD, ringPool: ringPool}
	s := subprocess{
		offrampGvisorDevice: device,
		offrampGvisorTGID:   1,
		offrampGvisorASFD:   asFD,
	}
	source := bytes.Repeat([]byte{0x5a}, hostarch.PageSize)
	ars := hostarch.AddrRangeSeqOf(hostarch.AddrRange{Start: base, End: base + hostarch.Addr(len(source))})

	readerCalls := 0
	reader := safemem.ReaderFunc(func(dsts safemem.BlockSeq) (uint64, error) {
		readerCalls++
		return safemem.CopySeq(dsts, safemem.BlockSeqOf(safemem.BlockFromSafeSlice(source)))
	})
	enterCalls := 0
	enterFn := func(int32, *linux.OfframpUserspaceRingEnter) unix.Errno {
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

func TestOfframpGvisorAddressSpaceIOIterRetriesPartialWriteFileFault(t *testing.T) {
	lane := newTestOfframpGvisorRingLane()
	s := subprocess{
		offrampGvisorDevice: &offrampGvisorDeviceState{fd: 3, ringPool: newTestOfframpGvisorRingPool(lane)},
		offrampGvisorTGID:   1,
		offrampGvisorASFD:   5,
	}
	const base = hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_START)
	source := make([]byte, 3*hostarch.PageSize)
	for i := range source {
		source[i] = byte(i / hostarch.PageSize)
	}
	readerCalls, enterCalls, faultCalls := 0, 0, 0
	reader := safemem.ReaderFunc(func(dsts safemem.BlockSeq) (uint64, error) {
		readerCalls++
		return safemem.CopySeq(dsts, safemem.BlockSeqOf(safemem.BlockFromSafeSlice(source)))
	})
	enter := func(int32, *linux.OfframpUserspaceRingEnter) unix.Errno {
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

func TestOfframpGvisorAddressSpaceIOIterRetriesInitialReadFileFault(t *testing.T) {
	lane := newTestOfframpGvisorRingLane()
	ringPool := newTestOfframpGvisorRingPool(lane)
	const (
		deviceFD = int32(3)
		asFD     = int32(5)
		base     = hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_START)
	)
	device := &offrampGvisorDeviceState{fd: deviceFD, ringPool: ringPool}
	s := subprocess{
		offrampGvisorDevice: device,
		offrampGvisorTGID:   1,
		offrampGvisorASFD:   asFD,
	}
	source := bytes.Repeat([]byte{0x5a}, hostarch.PageSize)
	copy(lane.data(0, len(source)), source)
	ars := hostarch.AddrRangeSeqOf(hostarch.AddrRange{Start: base, End: base + hostarch.Addr(len(source))})

	enterCalls := 0
	enterFn := func(int32, *linux.OfframpUserspaceRingEnter) unix.Errno {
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

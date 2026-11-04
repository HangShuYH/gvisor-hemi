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

type hemiGvisorTestMapping struct {
	refs         int
	mapped       bool
	identity     platform.PrivateFileIdentity
	translations []memmap.Translation
	translateErr error
}

func (i *hemiGvisorTestMapping) IncRef() {
	i.refs++
}

func (i *hemiGvisorTestMapping) DecRef(context.Context) {
	i.refs--
	if i.refs == 0 {
		i.mapped = false
	}
}

func (i *hemiGvisorTestMapping) InodeIdentity() platform.PrivateFileIdentity {
	return i.identity
}

func (i *hemiGvisorTestMapping) AddMapping(context.Context, uint64, uint64, func(memmap.MappableRange, bool)) error {
	i.mapped = true
	return nil
}

func (i *hemiGvisorTestMapping) RemoveMapping(context.Context) {
	i.mapped = false
}

func (i *hemiGvisorTestMapping) Translate(ctx context.Context, required, optional memmap.MappableRange, at hostarch.AccessType) ([]memmap.Translation, error) {
	if err := memmap.CheckTranslateResult(required, optional, at, i.translations, i.translateErr); err != nil {
		return nil, err
	}
	for _, t := range i.translations {
		t.File.IncRef(t.FileRange(), 0)
	}
	return i.translations, i.translateErr
}

type hemiGvisorTestFile struct {
	memmap.DefaultMemoryType
	memmap.NoBufferedIOFallback
	refs int
	fd   int
}

func (f *hemiGvisorTestFile) IncRef(memmap.FileRange, uint32) {
	f.refs++
}

func (f *hemiGvisorTestFile) DecRef(memmap.FileRange) {
	f.refs--
}

func (f *hemiGvisorTestFile) MapInternal(memmap.FileRange, hostarch.AccessType) (safemem.BlockSeq, error) {
	return safemem.BlockSeq{}, nil
}

func (f *hemiGvisorTestFile) DataFD(memmap.FileRange) (int, error) {
	return f.fd, nil
}

func (f *hemiGvisorTestFile) FD() int {
	return f.fd
}

func TestHemiGvisorFileTokenOwnership(t *testing.T) {
	ctx := context.Background()
	provider := &hemiGvisorTestMapping{}
	device := &hemiGvisorDeviceState{}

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

	if err := device.releaseToken(ctx, fileToken, linux.HEMI_USERSPACE_RELEASE_FILE, 1); err != nil {
		t.Fatalf("release file token: %v", err)
	}
	if got := provider.refs; got != 1 {
		t.Fatalf("provider refs after file release = %d, want 1", got)
	}
	if !provider.mapped {
		t.Fatal("inode-owned invalidation registration ended at file release")
	}
	if err := device.releaseToken(ctx, inodeToken, linux.HEMI_USERSPACE_RELEASE_INODE, 1); err != nil {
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
	if err := device.releaseToken(ctx, fileToken, linux.HEMI_USERSPACE_RELEASE_FILE, 1); err == nil {
		t.Fatal("duplicate file release unexpectedly succeeded")
	}
}

func TestHemiGvisorInodeTokenSharedByMappable(t *testing.T) {
	ctx := context.Background()
	identity := platform.PrivateFileIdentity{DeviceID: 12, InodeID: 34}
	first := &hemiGvisorTestMapping{identity: identity}
	second := &hemiGvisorTestMapping{identity: identity}
	device := &hemiGvisorDeviceState{}
	for _, provider := range []*hemiGvisorTestMapping{first, second} {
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

	if err := device.releaseToken(ctx, firstFile, linux.HEMI_USERSPACE_RELEASE_FILE, 1); err != nil {
		t.Fatalf("release first file token: %v", err)
	}
	if err := device.releaseToken(ctx, secondFile, linux.HEMI_USERSPACE_RELEASE_FILE, 1); err != nil {
		t.Fatalf("release second file token: %v", err)
	}
	if err := device.releaseToken(ctx, firstInode, linux.HEMI_USERSPACE_RELEASE_INODE, 2); err != nil {
		t.Fatalf("release shared inode token: %v", err)
	}
	if first.refs != 0 || second.refs != 0 {
		t.Fatalf("provider refs after release = %d/%d, want 0/0", first.refs, second.refs)
	}
	if got := len(device.inodes); got != 0 {
		t.Fatalf("inode registry length after release = %d, want 0", got)
	}
}

func TestHemiGvisorDrainReleaseQueues(t *testing.T) {
	ctx := context.Background()
	provider := &hemiGvisorTestMapping{}
	const queueCount = 2
	mapping := make([]byte, queueCount*linux.HEMI_USERSPACE_RELEASE_QUEUE_STRIDE)
	device := &hemiGvisorDeviceState{
		tokens:         make(map[uint64]hemiGvisorToken),
		releaseMapping: mapping,
		releaseCount:   queueCount,
		releaseStride:  linux.HEMI_USERSPACE_RELEASE_QUEUE_STRIDE,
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
		{token: fileToken, kind: linux.HEMI_USERSPACE_RELEASE_FILE},
		{token: inodeToken, kind: linux.HEMI_USERSPACE_RELEASE_INODE},
	}
	for queue, token := range tokens {
		offset := queue * linux.HEMI_USERSPACE_RELEASE_QUEUE_STRIDE
		ring := (*linux.HemiUserspaceReleaseRing)(
			unsafe.Pointer(&mapping[offset]))
		ring.Records[0] = linux.HemiUserspaceReleaseRecord{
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
		offset := queue * linux.HEMI_USERSPACE_RELEASE_QUEUE_STRIDE
		ring := (*linux.HemiUserspaceReleaseRing)(
			unsafe.Pointer(&mapping[offset]))
		if got := atomic.LoadUint32(&ring.Head); got != 1 {
			t.Errorf("queue %d head after drain = %d, want 1", queue, got)
		}
	}
}

func TestHemiGvisorNotifyReleaseDrainOnlyWhenPending(t *testing.T) {
	const queueCount = 2
	mapping := make([]byte, queueCount*linux.HEMI_USERSPACE_RELEASE_QUEUE_STRIDE)
	device := &hemiGvisorDeviceState{
		releaseMapping: mapping,
		releaseCount:   queueCount,
		releaseStride:  linux.HEMI_USERSPACE_RELEASE_QUEUE_STRIDE,
		releaseWake:    make(chan struct{}, 1),
	}

	device.notifyReleaseDrain()
	select {
	case <-device.releaseWake:
		t.Fatal("empty release queues triggered a drain")
	default:
	}

	ring := (*linux.HemiUserspaceReleaseRing)(unsafe.Pointer(
		&mapping[linux.HEMI_USERSPACE_RELEASE_QUEUE_STRIDE]))
	atomic.StoreUint32(&ring.Tail, 1)
	device.notifyReleaseDrain()
	select {
	case <-device.releaseWake:
	default:
		t.Fatal("pending release queue did not trigger a drain")
	}
}

func TestHemiGvisorTranslateFilePages(t *testing.T) {
	const (
		guestOffset = uint64(0x2000)
		hostOffset  = uint64(0x12000)
		pageCount   = uint32(3)
		hostFD      = 37
	)
	file := &hemiGvisorTestFile{fd: hostFD}
	provider := &hemiGvisorTestMapping{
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
	pages, refs, err := hemiGvisorTranslateFilePages(
		context.Background(), provider, guestOffset, pageCount,
		hostarch.AccessType{Write: true})
	if err != nil {
		t.Fatalf("hemiGvisorTranslateFilePages: %v", err)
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
	hemiGvisorReleaseFileRanges(refs)
	if file.refs != 0 {
		t.Fatalf("file refs after release = %d, want 0", file.refs)
	}
}

func TestHemiGvisorContainsUserMem(t *testing.T) {
	tests := []struct {
		name   string
		addr   uint64
		length uint64
		want   bool
	}{
		{name: "empty below range", addr: 0, length: 0, want: true},
		{name: "first byte", addr: linux.HEMI_USERSPACE_VMAR_START, length: 1, want: true},
		{name: "last byte", addr: linux.HEMI_USERSPACE_VMAR_END - 1, length: 1, want: true},
		{name: "entire range", addr: linux.HEMI_USERSPACE_VMAR_START, length: linux.HEMI_USERSPACE_VMAR_END - linux.HEMI_USERSPACE_VMAR_START, want: true},
		{name: "below range", addr: linux.HEMI_USERSPACE_VMAR_START - 1, length: 1, want: false},
		{name: "crosses start", addr: linux.HEMI_USERSPACE_VMAR_START - 1, length: 2, want: false},
		{name: "at end", addr: linux.HEMI_USERSPACE_VMAR_END, length: 1, want: false},
		{name: "crosses end", addr: linux.HEMI_USERSPACE_VMAR_END - 1, length: 2, want: false},
		{name: "overflow", addr: math.MaxUint64 - 1, length: 4, want: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := hemiGvisorContainsUserMem(hostarch.Addr(test.addr), test.length); got != test.want {
				t.Fatalf("hemiGvisorContainsUserMem(%#x, %#x) = %t, want %t", test.addr, test.length, got, test.want)
			}
		})
	}
}

func TestHemiGvisorNativeUnmapRanges(t *testing.T) {
	const (
		start = hostarch.Addr(linux.HEMI_USERSPACE_VMAR_START)
		end   = hostarch.Addr(linux.HEMI_USERSPACE_VMAR_END)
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
			if got := hemiGvisorNativeUnmapRanges(test.ar, true); got != test.want {
				t.Fatalf("reserved unmap(%v) = %v, want %v", test.ar, got, test.want)
			}
			if got := hemiGvisorNativeUnmapRanges(test.ar, false); got != [2]hostarch.AddrRange{test.ar} {
				t.Fatalf("unreserved unmap changed range: %v", got)
			}
		})
	}
}

func TestHemiGvisorUnmapPreservesReservation(t *testing.T) {
	// A reservation may survive a failed INIT without an AS FD. No syscall
	// thread is needed: Unmap must not submit any part of this sealed interval
	// to the Host, independently of whether HEMI is currently active.
	for _, asfd := range []int32{-1, 42} {
		s := subprocess{hemiGvisorReserved: true, hemiGvisorTGID: 1, hemiGvisorASFD: asfd}
		s.Unmap(hostarch.Addr(linux.HEMI_USERSPACE_VMAR_START),
			linux.HEMI_USERSPACE_VMAR_END-linux.HEMI_USERSPACE_VMAR_START)
		s.Unmap(hostarch.Addr(linux.HEMI_USERSPACE_VMAR_START+hostarch.PageSize), hostarch.PageSize)
	}
}

func TestHemiGvisorAddressSpaceIOApplicablePrefix(t *testing.T) {
	const (
		start = hostarch.Addr(linux.HEMI_USERSPACE_VMAR_START)
		end   = hostarch.Addr(linux.HEMI_USERSPACE_VMAR_END)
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

	s := subprocess{hemiGvisorTGID: 1, hemiGvisorASFD: 1}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			gotLength, gotApplicable := s.AddressSpaceIOApplicablePrefix(test.ar)
			if gotLength != test.wantLength || gotApplicable != test.wantApplicable {
				t.Fatalf("AddressSpaceIOApplicablePrefix(%v) = (%d, %t), want (%d, %t)", test.ar, gotLength, gotApplicable, test.wantLength, test.wantApplicable)
			}
		})
	}

	inactive := subprocess{hemiGvisorASFD: -1}
	ar := hostarch.AddrRange{Start: start, End: start + 1}
	if gotLength, gotApplicable := inactive.AddressSpaceIOApplicablePrefix(ar); gotLength != ar.Length() || gotApplicable {
		t.Fatalf("inactive AddressSpaceIOApplicablePrefix(%v) = (%d, %t), want (%d, false)", ar, gotLength, gotApplicable, ar.Length())
	}
}

func TestHemiGvisorKeepSyscallUnpatched(t *testing.T) {
	inactive := subprocess{hemiGvisorASFD: -1}
	active := subprocess{hemiGvisorTGID: 1, hemiGvisorASFD: 1}
	for _, sysno := range []uintptr{
		unix.SYS_MMAP,
		unix.SYS_MUNMAP,
		unix.SYS_MPROTECT,
		unix.SYS_BRK,
		unix.SYS_MADVISE,
	} {
		if inactive.hemiGvisorKeepSyscallUnpatched(sysno) {
			t.Errorf("inactive HEMI subprocess kept memory syscall %d unpatched", sysno)
		}
		if !active.hemiGvisorKeepSyscallUnpatched(sysno) {
			t.Errorf("active HEMI subprocess allowed memory syscall %d to be patched", sysno)
		}
	}
	for _, sysno := range []uintptr{
		unix.SYS_READ,
		unix.SYS_WRITE,
		unix.SYS_FUTEX,
		unix.SYS_GETPID,
	} {
		if active.hemiGvisorKeepSyscallUnpatched(sysno) {
			t.Errorf("active HEMI subprocess kept non-memory syscall %d unpatched", sysno)
		}
	}
}

func TestHemiGvisorUserMemResult(t *testing.T) {
	const addr = hostarch.Addr(linux.HEMI_USERSPACE_VMAR_START)

	if done, err := hemiGvisorUserMemResult(addr, 8192, 8192, 0); err != nil || done != 8192 {
		t.Fatalf("full result = (%d, %v), want (8192, nil)", done, err)
	}
	if done, err := hemiGvisorUserMemResult(addr, 8192, 4096, 0); err == nil || done != 4096 {
		t.Fatalf("short success = (%d, %v), want (4096, error)", done, err)
	}
	if done, err := hemiGvisorUserMemResult(addr, 8192, 4096, -int32(unix.EFAULT)); done != 4096 {
		t.Fatalf("partial fault progress = %d, want 4096", done)
	} else if fault, ok := err.(platform.SegmentationFault); !ok {
		t.Fatalf("partial fault error = %T(%v), want platform.SegmentationFault", err, err)
	} else if want := addr + 4096; fault.Addr != want {
		t.Fatalf("partial fault address = %#x, want %#x", fault.Addr, want)
	}
	if done, err := hemiGvisorUserMemResult(addr, 8192, 8193, 0); err == nil || done != 0 {
		t.Fatalf("invalid progress = (%d, %v), want (0, error)", done, err)
	}
}

func TestHemiGvisorRingABILayout(t *testing.T) {
	for name, size := range map[string]struct{ got, want uintptr }{
		"access":        {unsafe.Sizeof(linux.HemiUserspaceAccess{}), 40},
		"atomic":        {unsafe.Sizeof(linux.HemiUserspaceAtomicU32{}), 32},
		"probe":         {unsafe.Sizeof(linux.HemiUserspaceProbeUser{}), 32},
		"alias resolve": {unsafe.Sizeof(linux.HemiUserspaceHotAliasResolve{}), 32},
	} {
		if size.got != size.want {
			t.Errorf("%s size = %d, want %d", name, size.got, size.want)
		}
	}
	key := linux.HemiUserspaceFutexKey{}
	if unsafe.Sizeof(key) != 24 || key.SizeBytes() != 24 ||
		unsafe.Offsetof(key.Access) != 8 || unsafe.Offsetof(key.Key) != 16 ||
		linux.HEMI_USERSPACE_ENABLE_SHARED != 0x480f ||
		linux.HEMI_USERSPACE_FUTEX_KEY != 0xc0184810 {
		t.Fatalf("shared futex UAPI layout/ioctl mismatch: %+v", key)
	}
	setup := linux.HemiUserspaceRingSetup{}
	if got, want := unsafe.Sizeof(setup), uintptr(16); got != want {
		t.Fatalf("sizeof(HemiUserspaceRingSetup) = %d, want %d", got, want)
	}
	if got, want := unsafe.Offsetof(setup.MmapOffset), uintptr(8); got != want {
		t.Fatalf("offsetof(HemiUserspaceRingSetup.MmapOffset) = %d, want %d", got, want)
	}

	descriptor := linux.HemiUserspaceRingDescriptor{}
	if got, want := unsafe.Sizeof(descriptor), uintptr(64); got != want {
		t.Fatalf("sizeof(HemiUserspaceRingDescriptor) = %d, want %d", got, want)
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
			t.Errorf("offsetof(HemiUserspaceRingDescriptor.%s) = %d, want %d", name, got, want)
		}
	}

	enter := linux.HemiUserspaceRingEnter{}
	if got, want := unsafe.Sizeof(enter), uintptr(16); got != want {
		t.Fatalf("sizeof(HemiUserspaceRingEnter) = %d, want %d", got, want)
	}
	if got, want := unsafe.Offsetof(enter.Reserved), uintptr(12); got != want {
		t.Fatalf("offsetof(HemiUserspaceRingEnter.Reserved) = %d, want %d", got, want)
	}

	alloc := linux.HemiUserspaceInitMM{}
	if got, want := unsafe.Sizeof(alloc), uintptr(8); got != want {
		t.Fatalf("sizeof(HemiUserspaceInitMM) = %d, want %d", got, want)
	}
	if got, want := unsafe.Offsetof(alloc.TargetTGID), uintptr(0); got != want {
		t.Fatalf("offsetof(HemiUserspaceInitMM.TargetTGID) = %d, want %d", got, want)
	}

	fork := linux.HemiUserspaceForkIntoMM{}
	if got, want := unsafe.Sizeof(fork), uintptr(8); got != want {
		t.Fatalf("sizeof(HemiUserspaceForkIntoMM) = %d, want %d", got, want)
	}
	if got, want := unsafe.Offsetof(fork.Reserved), uintptr(4); got != want {
		t.Fatalf("offsetof(HemiUserspaceForkIntoMM.Reserved) = %d, want %d", got, want)
	}
	if got, want := unsafe.Sizeof(linux.HemiUserspaceMapFile{}), uintptr(80); got != want {
		t.Fatalf("sizeof(HemiUserspaceMapFile) = %d, want %d", got, want)
	}
	filePage := linux.HemiUserspaceFilePage{}
	if got, want := unsafe.Sizeof(filePage), uintptr(16); got != want {
		t.Fatalf("sizeof(HemiUserspaceFilePage) = %d, want %d", got, want)
	}
	if got, want := unsafe.Offsetof(filePage.HostOffset), uintptr(8); got != want {
		t.Fatalf("offsetof(HemiUserspaceFilePage.HostOffset) = %d, want %d", got, want)
	}
	fileFault := linux.HemiUserspaceFileFault{}
	invalidate := linux.HemiUserspaceFileInvalidate{}
	if got, want := unsafe.Sizeof(invalidate), uintptr(40); got != want {
		t.Fatalf("sizeof(HemiUserspaceFileInvalidate) = %d, want %d", got, want)
	}
	if got, want := unsafe.Offsetof(invalidate.Ticket), uintptr(24); got != want {
		t.Fatalf("offsetof(HemiUserspaceFileInvalidate.Ticket) = %d, want %d", got, want)
	}
	if got, want := unsafe.Sizeof(fileFault), uintptr(320); got != want {
		t.Fatalf("sizeof(HemiUserspaceFileFault) = %d, want %d", got, want)
	}
	if got, want := unsafe.Offsetof(fileFault.PageSource), uintptr(44); got != want {
		t.Fatalf("offsetof(HemiUserspaceFileFault.PageSource) = %d, want %d", got, want)
	}
	if got, want := unsafe.Offsetof(fileFault.CookieInstance), uintptr(304); got != want {
		t.Fatalf("offsetof(HemiUserspaceFileFault.CookieInstance) = %d, want %d", got, want)
	}
	releaseRing := linux.HemiUserspaceReleaseRing{}
	if got, want := unsafe.Sizeof(releaseRing), uintptr(1664); got != want {
		t.Fatalf("sizeof(HemiUserspaceReleaseRing) = %d, want %d", got, want)
	}
	if got, want := unsafe.Offsetof(releaseRing.Tail), uintptr(64); got != want {
		t.Fatalf("offsetof(HemiUserspaceReleaseRing.Tail) = %d, want %d", got, want)
	}
	if got, want := unsafe.Offsetof(releaseRing.Records), uintptr(128); got != want {
		t.Fatalf("offsetof(HemiUserspaceReleaseRing.Records) = %d, want %d", got, want)
	}
	if got, want := unsafe.Sizeof(linux.HemiUserspaceReleaseSetup{}), uintptr(24); got != want {
		t.Fatalf("sizeof(HemiUserspaceReleaseSetup) = %d, want %d", got, want)
	}
}

func TestHemiGvisorHotAliasMmapABI(t *testing.T) {
	if linux.HEMI_USERSPACE_HOT_ALIAS_PROTOCOL != 6 ||
		linux.HEMI_USERSPACE_HOT_ALIAS_MMAP_OFFSET != 6*4096 {
		t.Fatal("alias mmap protocol/offset does not match Host UAPI")
	}
	if unsafe.Sizeof(linux.HemiUserspaceHotAliasDescriptor{}) != 80 ||
		unsafe.Sizeof(linux.HemiUserspaceHotAliasReader{}) != 8 ||
		linux.HEMI_USERSPACE_RESOLVE_HOT_ALIAS != 0xc020480e {
		t.Fatal("alias descriptor/reader/resolve ABI does not match Host UAPI")
	}
}

func TestHemiGvisorRingTransferThreshold(t *testing.T) {
	for _, test := range []struct {
		length int
		want   bool
	}{
		{length: 0, want: false},
		{length: 4, want: false},
		{length: hemiGvisorRingMinBytes - 1, want: false},
		{length: hemiGvisorRingMinBytes, want: true},
		{length: hemiGvisorRingSlotBytes, want: true},
	} {
		if got := hemiGvisorUseRing(test.length); got != test.want {
			t.Errorf("hemiGvisorUseRing(%d) = %t, want %t", test.length, got, test.want)
		}
	}
}

func newTestHemiGvisorRingLane() *hemiGvisorRingLane {
	mapping := make([]byte, hemiGvisorRingMapSize)
	return &hemiGvisorRingLane{ringID: 17, mapping: mapping}
}

func newTestHemiGvisorRingPool(lanes ...*hemiGvisorRingLane) *hemiGvisorRingPool {
	return newHemiGvisorRingPool(lanes)
}

func TestHemiGvisorRingPoolLeasesLanesIndependently(t *testing.T) {
	lanes := make([]*hemiGvisorRingLane, 4)
	for i := range lanes {
		lanes[i] = newTestHemiGvisorRingLane()
	}
	pool := newHemiGvisorRingPool(lanes)
	leased := make(map[*hemiGvisorRingLane]struct{}, len(lanes))
	for range lanes {
		lane := pool.tryAcquire(7, hostarch.Addr(linux.HEMI_USERSPACE_VMAR_START))
		if lane == nil {
			t.Fatal("ring pool ran out before every lane was leased")
		}
		if _, ok := leased[lane]; ok {
			t.Fatalf("ring lane %p was leased twice", lane)
		}
		leased[lane] = struct{}{}
	}
	if lane := pool.tryAcquire(7, hostarch.Addr(linux.HEMI_USERSPACE_VMAR_START)); lane != nil {
		t.Fatalf("fully leased ring pool returned lane %p", lane)
	}
	for lane := range leased {
		pool.release(lane)
	}
}

func TestHemiGvisorRingReadBatches(t *testing.T) {
	lane := newTestHemiGvisorRingLane()
	const (
		asFD = int32(23)
		base = hostarch.Addr(linux.HEMI_USERSPACE_VMAR_START)
	)
	dst := make([]byte, hemiGvisorRingBatchBytes+123)
	enterCalls := 0
	totalDescriptors := 0
	n, err := lane.transfer(asFD, base, dst, linux.HEMI_USERSPACE_RING_OP_READ,
		func(gotFD int32, enter *linux.HemiUserspaceRingEnter) unix.Errno {
			enterCalls++
			if gotFD != asFD || enter.RingID != lane.ringID || enter.Reserved != 0 {
				t.Errorf("ENTER = (fd:%d, %+v), want fd:%d ring:%d", gotFD, *enter, asFD, lane.ringID)
			}
			if enter.Count == 0 || enter.Count > hemiGvisorRingEntries {
				t.Fatalf("ENTER count = %d, want 1..%d", enter.Count, hemiGvisorRingEntries)
			}
			for i := 0; i < int(enter.Count); i++ {
				descriptor := lane.descriptor(i)
				if descriptor.Op != linux.HEMI_USERSPACE_RING_OP_READ || descriptor.Flags != 0 {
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
		offset := i * hemiGvisorRingSlotBytes
		if got, want := dst[offset], byte(i+1); got != want {
			t.Errorf("dst[%d] = %d, want %d", offset, got, want)
		}
	}
}

func TestHemiGvisorRingWriteAndPartialRead(t *testing.T) {
	const base = hostarch.Addr(linux.HEMI_USERSPACE_VMAR_START)

	t.Run("write", func(t *testing.T) {
		lane := newTestHemiGvisorRingLane()
		src := make([]byte, hemiGvisorRingBatchBytes+2*hemiGvisorRingSlotBytes+17)
		for i := range src {
			src[i] = byte(i)
		}
		enterCalls := 0
		offset := 0
		n, err := lane.transfer(3, base, src, linux.HEMI_USERSPACE_RING_OP_WRITE,
			func(_ int32, enter *linux.HemiUserspaceRingEnter) unix.Errno {
				enterCalls++
				for i := 0; i < int(enter.Count); i++ {
					descriptor := lane.descriptor(i)
					length := int(descriptor.Len)
					if descriptor.Addr != uint64(base+hostarch.Addr(offset)) ||
						descriptor.Op != linux.HEMI_USERSPACE_RING_OP_WRITE ||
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
		lane := newTestHemiGvisorRingLane()
		dst := bytes.Repeat([]byte{0xcc}, 3*hemiGvisorRingSlotBytes)
		const partial = 37
		n, err := lane.transfer(3, base, dst, linux.HEMI_USERSPACE_RING_OP_READ,
			func(_ int32, enter *linux.HemiUserspaceRingEnter) unix.Errno {
				if enter.Count != 3 {
					t.Fatalf("ENTER count = %d, want 3", enter.Count)
				}
				for i := range lane.data(0, hemiGvisorRingSlotBytes) {
					lane.data(0, hemiGvisorRingSlotBytes)[i] = 0x11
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
		if want := hemiGvisorRingSlotBytes + partial; n != want {
			t.Fatalf("partial ring read progress = %d, want %d", n, want)
		}
		fault, ok := err.(platform.SegmentationFault)
		if !ok {
			t.Fatalf("partial ring read error = %T(%v), want platform.SegmentationFault", err, err)
		}
		if want := base + hostarch.Addr(n); fault.Addr != want {
			t.Fatalf("partial ring fault address = %#x, want %#x", fault.Addr, want)
		}
		if dst[0] != 0x11 || dst[hemiGvisorRingSlotBytes] != 0x22 || dst[n] != 0xcc {
			t.Fatalf("partial ring read copied bytes outside its completed prefix")
		}
	})

	t.Run("partial write", func(t *testing.T) {
		lane := newTestHemiGvisorRingLane()
		src := make([]byte, 3*hemiGvisorRingSlotBytes)
		const partial = 37
		n, err := lane.transfer(3, base, src, linux.HEMI_USERSPACE_RING_OP_WRITE,
			func(_ int32, enter *linux.HemiUserspaceRingEnter) unix.Errno {
				if enter.Count != 3 {
					t.Fatalf("ENTER count = %d, want 3", enter.Count)
				}
				lane.descriptor(0).Done = lane.descriptor(0).Len
				lane.descriptor(1).Done = partial
				lane.descriptor(1).Result = -int32(unix.EFAULT)
				lane.descriptor(2).Result = -int32(unix.ECANCELED)
				return 0
			})
		if want := hemiGvisorRingSlotBytes + partial; n != want {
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

func TestHemiGvisorRingEnterErrorIsReturned(t *testing.T) {
	for _, test := range []struct {
		name         string
		length       int
		failCall     int
		wantProgress int
	}{
		{name: "first batch", length: 16, failCall: 1},
		{name: "second batch", length: hemiGvisorRingBatchBytes + 16, failCall: 2, wantProgress: hemiGvisorRingBatchBytes},
	} {
		t.Run(test.name, func(t *testing.T) {
			lane := newTestHemiGvisorRingLane()
			called := 0
			n, err := lane.transfer(3, hostarch.Addr(linux.HEMI_USERSPACE_VMAR_START), make([]byte, test.length), linux.HEMI_USERSPACE_RING_OP_READ,
				func(_ int32, enter *linux.HemiUserspaceRingEnter) unix.Errno {
					called++
					if called == test.failCall {
						return unix.EIO
					}
					for i := 0; i < int(enter.Count); i++ {
						lane.descriptor(i).Done = lane.descriptor(i).Len
					}
					return 0
				})
			var enterErr *hemiGvisorRingEnterError
			if n != test.wantProgress || !errors.Is(err, unix.EIO) || !errors.As(err, &enterErr) || called != test.failCall {
				t.Fatalf("ring ENTER error = (%d, %T(%v), calls:%d), want (%d, *hemiGvisorRingEnterError(EIO), %d)", n, err, err, called, test.wantProgress, test.failCall)
			}
		})
	}
}

func TestHemiGvisorAddressSpaceIOIterUsesRingBuffer(t *testing.T) {
	lane := newTestHemiGvisorRingLane()
	ringPool := newTestHemiGvisorRingPool(lane)
	const (
		deviceFD = int32(3)
		asFD     = int32(5)
		base     = hostarch.Addr(linux.HEMI_USERSPACE_VMAR_START)
	)
	length := hemiGvisorRingBatchBytes + 123
	source := make([]byte, length)
	for i := range source {
		source[i] = byte(i)
	}

	var ringWrite []byte
	device := &hemiGvisorDeviceState{fd: deviceFD, ringPool: ringPool}
	enterFn := func(gotFD int32, enter *linux.HemiUserspaceRingEnter) unix.Errno {
		if gotFD != asFD {
			t.Fatalf("ENTER fd = %d, want %d", gotFD, asFD)
		}
		for i := 0; i < int(enter.Count); i++ {
			desc := lane.descriptor(i)
			switch desc.Op {
			case linux.HEMI_USERSPACE_RING_OP_WRITE:
				ringWrite = append(ringWrite, lane.data(i, int(desc.Len))...)
			case linux.HEMI_USERSPACE_RING_OP_READ:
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
		hemiGvisorDevice: device,
		hemiGvisorTGID:   1,
		hemiGvisorASFD:   asFD,
	}
	ars := hostarch.AddrRangeSeqOf(hostarch.AddrRange{Start: base, End: base + hostarch.Addr(length)})

	readerState := safemem.BlockSeqReader{Blocks: safemem.BlockSeqOf(safemem.BlockFromSafeSlice(source))}
	readerCalls := 0
	reader := safemem.ReaderFunc(func(dsts safemem.BlockSeq) (uint64, error) {
		readerCalls++
		block := dsts.Head().ToSlice()
		if len(block) == 0 || &block[0] != &lane.mapping[hemiGvisorRingDataOffset] {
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
		if len(block) == 0 || &block[0] != &lane.mapping[hemiGvisorRingDataOffset] {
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

func TestHemiGvisorForkIOError(t *testing.T) {
	device := &hemiGvisorDeviceState{}
	parent := &subprocess{hemiGvisorDevice: device, hemiGvisorTGID: 1, hemiGvisorASFD: math.MaxInt32 - 1}
	child := &subprocess{hemiGvisorDevice: device, hemiGvisorTGID: 2, hemiGvisorASFD: math.MaxInt32}
	// Both targets are already initialized. An invalid FD exercises the
	// actual ioctl failure path, without INIT or a running HEMI host.
	if err := child.ForkAddressSpaceFrom(parent); err != linuxerr.EBADF {
		t.Fatalf("fork ioctl error = %T(%v), want EBADF", err, err)
	}
	if child.hemiGvisorASFD != math.MaxInt32 {
		t.Fatal("failed fork replaced the target binding")
	}
	if err := (&subprocess{}).ForkAddressSpaceFrom(&subprocess{}); err != nil {
		t.Fatalf("HEMI-disabled fork: %v", err)
	}
}

func TestHemiGvisorPooledBinding(t *testing.T) {
	device := &hemiGvisorDeviceState{fd: -1}
	hemiGvisorDevice.Lock()
	previous := hemiGvisorDevice.state
	hemiGvisorDevice.state = device
	hemiGvisorDevice.Unlock()
	defer func() {
		hemiGvisorDevice.Lock()
		hemiGvisorDevice.state = previous
		hemiGvisorDevice.Unlock()
	}()
	s := subprocess{
		syscallThread:  &syscallThread{thread: &thread{tgid: 123}},
		hemiGvisorTGID: 123, hemiGvisorASFD: 7,
		hemiGvisorDevice: device, hemiGvisorReserved: true,
	}
	cache := new(hemiGvisorHotAliasCache)
	s.hemiGvisorHotAlias.Store(cache)
	for i := 0; i < 8; i++ {
		if err := s.hemiGvisorPrepareAddressSpace(); err != nil {
			t.Fatalf("prepare pooled binding: %v", err)
		}
		// The deliberately invalid FD proves reuse does not issue INIT again.
		if err := s.InitializeAddressSpace(); err != nil {
			t.Fatalf("initialize pooled binding: %v", err)
		}
		if s.hemiGvisorASFD != 7 || s.hemiGvisorHotAlias.Load() != cache {
			t.Fatal("reuse replaced a binding/cache or allocated another ASFD")
		}
	}
	if err := s.hemiGvisorClearMM(); err == nil {
		t.Fatal("CLEAR error was ignored")
	}
	if s.hemiGvisorASFD != 7 || s.hemiGvisorHotAlias.Load() != cache {
		t.Fatal("failed CLEAR discarded binding/cache ownership")
	}
	s.syscallThread.thread.tgid++
	if err := s.hemiGvisorPrepareAddressSpace(); err == nil || !s.hemiGvisorPoisoned {
		t.Fatal("changed host identity was accepted for pool reuse")
	}
}

func TestHemiGvisorLifecycleCommandNumbers(t *testing.T) {
	for name, pair := range map[string][2]uint32{
		"INIT":  {linux.HEMI_USERSPACE_INIT_MM, 0x40084820},
		"FORK":  {linux.HEMI_USERSPACE_FORK_INTO_MM, 0x40084821},
		"CLEAR": {linux.HEMI_USERSPACE_CLEAR_MM, 0x00004822},
	} {
		if pair[0] != pair[1] {
			t.Errorf("%s ioctl = %#x, want %#x", name, pair[0], pair[1])
		}
	}
}

func TestHemiGvisorHotAliasLazyAdmission(t *testing.T) {
	const addr = hostarch.Addr(linux.HEMI_USERSPACE_VMAR_START)
	var s subprocess

	for i := 1; i < hemiGvisorAliasCacheWarmup; i++ {
		if _, err, ok := s.hemiGvisorGetHotAlias(addr, hemiGvisorHotAliasMinBytes, 0); ok || err != nil {
			t.Fatalf("attempt %d = (%t, %v), want (false, nil)", i, ok, err)
		}
		if cache := s.hemiGvisorHotAlias.Load(); cache != nil {
			t.Fatalf("attempt %d allocated cache before warmup", i)
		}
	}
	if _, err, ok := s.hemiGvisorGetHotAlias(addr, hemiGvisorHotAliasMinBytes, 0); ok || err != nil {
		t.Fatalf("warmup attempt = (%t, %v), want (false, nil)", ok, err)
	}
	if cache := s.hemiGvisorHotAlias.Load(); cache == nil {
		t.Fatal("warmup attempt did not allocate cache")
	}
}

func TestHemiGvisorHotAliasAdmissionDoesNotStarveAlternatingLanes(t *testing.T) {
	s := &subprocess{hemiGvisorASFD: -1}
	base := hostarch.Addr(linux.HEMI_USERSPACE_VMAR_START)
	other := base + hostarch.Addr(hemiGvisorAliasLaneSize)
	for i := 0; i < hemiGvisorAliasCacheWarmup; i++ {
		addr := base
		if i&1 != 0 {
			addr = other
		}
		if _, err, ok := s.hemiGvisorGetHotAlias(addr, hemiGvisorHotAliasMinBytes, 0); ok || err != nil {
			t.Fatalf("prepare(%#x) = (%t, %v), want (false, nil)", addr, ok, err)
		}
	}
	if cache := s.hemiGvisorHotAlias.Load(); cache == nil {
		t.Fatal("alternating hot lanes starved cache initialization")
	}
}

func TestHemiGvisorHotAliasAdmissionAggregatesLaneAccesses(t *testing.T) {
	base := hostarch.Addr(linux.HEMI_USERSPACE_VMAR_START)
	other := base + hostarch.PageSize
	cache := new(hemiGvisorHotAliasCache)
	s := subprocess{hemiGvisorASFD: -1}
	s.hemiGvisorHotAlias.Store(cache)

	for i := 0; i < hemiGvisorAliasLaneWarmup-1; i++ {
		addr := base
		if i&1 != 0 {
			addr = other
		}
		if _, err, ok := s.hemiGvisorGetHotAlias(addr, hemiGvisorHotAliasMinBytes, 0); ok || err != nil {
			t.Fatalf("prepare(%#x) = (%t, %v), want (false, nil)", addr, ok, err)
		}
	}
	for _, addr := range []hostarch.Addr{base, other} {
		state := cache.seen[hemiGvisorHotAliasCandidate(addr)].Load()
		if got := state & uint64(hemiGvisorAliasLaneSize-1); got != hemiGvisorAliasLaneWarmup-1 {
			t.Fatalf("candidate(%#x) count = %d, want %d", addr, got, hemiGvisorAliasLaneWarmup-1)
		}
	}
}

func TestHemiGvisorHotAliasReplacesCollisionAfterProbation(t *testing.T) {
	cache := &hemiGvisorHotAliasCache{
		ready:   1,
		mapping: make([]byte, int(hemiGvisorAliasMetaSize)),
	}
	addr := hostarch.Addr(linux.HEMI_USERSPACE_VMAR_START)
	for phase := 0; phase < 2; phase++ {
		for i := 0; i < hemiGvisorCollisionWarmup; i++ {
			admitted := cache.admitLane(addr, 1, true)
			if admitted != (phase == 1 && i == hemiGvisorCollisionWarmup-1) {
				t.Fatalf("collision admission in phase %d at access %d = %t", phase, i, admitted)
			}
		}
	}
}

func TestHemiGvisorHotAliasReadmitsPublishedLaneMiss(t *testing.T) {
	base := hostarch.Addr(linux.HEMI_USERSPACE_VMAR_START)
	cache := &hemiGvisorHotAliasCache{
		ready:   1,
		mapping: make([]byte, int(hemiGvisorAliasMetaSize)),
	}
	desc := cache.descriptor(hemiGvisorHotAliasSlot(base))
	desc.PageBase = hemiGvisorAliasPageBase(base)
	desc.Access = uint32(hemiGvisorHotAliasClass(0))
	desc.Present[0] = 1
	desc.Generation = 1
	s := subprocess{hemiGvisorASFD: -1}
	s.hemiGvisorHotAlias.Store(cache)

	missing := base + hostarch.PageSize
	if _, err, ok := s.hemiGvisorGetHotAlias(missing, hemiGvisorHotAliasMinBytes, 0); ok || err != nil {
		t.Fatalf("published lane miss = (%t, %v), want (false, nil)", ok, err)
	}
	state := cache.seen[hemiGvisorHotAliasCandidate(missing)].Load()
	if got := state & uint64(hemiGvisorAliasLaneSize-1); got != 1 {
		t.Fatalf("published lane miss admission count = %d, want 1", got)
	}
}

func TestHemiGvisorHotAliasSlotUsesDirectLaneIndex(t *testing.T) {
	base := hostarch.Addr(linux.HEMI_USERSPACE_VMAR_START)
	stride := hostarch.Addr(hemiGvisorHotAliasSlots * hemiGvisorAliasLaneSize)
	if first, second := hemiGvisorHotAliasSlot(base), hemiGvisorHotAliasSlot(base+stride); first != second {
		t.Fatalf("ranges one cache span apart use slots %d and %d, want the same slot", first, second)
	}
}

func TestHemiGvisorHotAliasRejectsCrossLaneRange(t *testing.T) {
	base := hostarch.Addr(linux.HEMI_USERSPACE_VMAR_START)
	addr := base + hostarch.Addr(hemiGvisorAliasLaneSize-hostarch.PageSize)
	slot := hemiGvisorHotAliasSlot(addr)
	cache := &hemiGvisorHotAliasCache{
		ready:   1,
		mapping: make([]byte, int(hemiGvisorAliasMetaSize)),
	}
	desc := cache.descriptor(slot)
	desc.PageBase = uint64(base)
	desc.Access = uint32(hemiGvisorHotAliasClass(0))
	desc.Generation = 1
	desc.Present[len(desc.Present)-1] = uint64(1) << 63

	if _, _, ok := cache.load(addr, hostarch.PageSize+1, 0); ok {
		t.Fatal("cross-lane range unexpectedly hit a hot alias")
	}
}

func TestHemiGvisorHotAliasAcceptsCrossPageRange(t *testing.T) {
	base := hostarch.Addr(linux.HEMI_USERSPACE_VMAR_START)
	addr := base + hostarch.PageSize - 128
	slot := hemiGvisorHotAliasSlot(addr)
	cache := &hemiGvisorHotAliasCache{
		ready: 1,
		mapping: make([]byte, int(hemiGvisorAliasMetaSize)+
			(int(slot)+1)*int(hemiGvisorAliasLaneSize)),
	}
	desc := cache.descriptor(slot)
	desc.PageBase = uint64(base)
	desc.Access = uint32(hemiGvisorHotAliasClass(0))
	desc.Present[0] = 3
	desc.Generation = 1
	s := subprocess{hemiGvisorASFD: -1}
	s.hemiGvisorHotAlias.Store(cache)

	alias, err, ok := s.hemiGvisorGetHotAlias(addr, 256, 0)
	if !ok || err != nil {
		t.Fatalf("cross-page alias = (%t, %v), want (true, nil)", ok, err)
	}
	alias.release()
}

func TestHemiGvisorHotAliasWaitsForMappingPublication(t *testing.T) {
	cache := new(hemiGvisorHotAliasCache)
	done := make(chan struct{})
	go func() {
		// Publish an immutable mapping while a reader still sees the cache's
		// already-published Go object. A zero descriptor remains a miss.
		cache.mapping = make([]byte, int(hemiGvisorAliasMetaSize))
		atomic.StoreUint32(&cache.ready, 1)
		close(done)
	}()
	for i := 0; i < 1000; i++ {
		if _, _, hit := cache.load(hostarch.Addr(linux.HEMI_USERSPACE_VMAR_START), 1, 0); hit {
			t.Fatal("unpopulated mapping produced an alias hit")
		}
	}
	<-done
}

func TestHemiGvisorHotAliasReaderGuardsGeneration(t *testing.T) {
	const base = hostarch.Addr(linux.HEMI_USERSPACE_VMAR_START)
	slot := hemiGvisorHotAliasSlot(base)
	cache := &hemiGvisorHotAliasCache{
		ready: 1,
		mapping: make([]byte, int(hemiGvisorAliasMetaSize)+
			(int(slot)+1)*int(hemiGvisorAliasLaneSize)),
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

func TestHemiGvisorHotAliasBusyGenerationFallsBack(t *testing.T) {
	const base = hostarch.Addr(linux.HEMI_USERSPACE_VMAR_START)
	slot := hemiGvisorHotAliasSlot(base)
	cache := &hemiGvisorHotAliasCache{
		ready: 1,
		mapping: make([]byte, int(hemiGvisorAliasMetaSize)+
			(int(slot)+1)*int(hemiGvisorAliasLaneSize)),
	}
	desc := cache.descriptor(slot)
	desc.PageBase = uint64(base)
	desc.Present[0] = 1
	desc.Generation = 1
	for shard := uint32(0); shard < linux.HEMI_USERSPACE_HOT_ALIAS_READER_SHARDS; shard++ {
		atomic.StoreUint64(&cache.reader(slot, shard).State, 1)
	}

	if _, _, ok := cache.load(base, 1, 0); ok {
		t.Fatal("hot alias acquired without a free reader record")
	}
}

func TestHemiGvisorHotAliasIterUsesGenerationalAliasesDirectly(t *testing.T) {
	const base = hostarch.Addr(linux.HEMI_USERSPACE_VMAR_START)
	source := bytes.Repeat([]byte{0x5a}, hostarch.PageSize+512)
	slot := hemiGvisorHotAliasSlot(base)
	cache := &hemiGvisorHotAliasCache{
		ready: 1,
		mapping: make([]byte, int(hemiGvisorAliasMetaSize)+
			(int(slot)+1)*int(hemiGvisorAliasLaneSize)),
	}
	desc := cache.descriptor(slot)
	desc.PageBase = hemiGvisorAliasPageBase(base)
	desc.Present[0] = 3
	desc.Access = uint32(hemiGvisorHotAliasClass(linux.HEMI_USERSPACE_ACCESS_WRITE))
	desc.Generation = 1
	s := subprocess{hemiGvisorASFD: -1}
	s.hemiGvisorHotAlias.Store(cache)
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
	n, err, ok := s.hemiGvisorTryHotAliasCopyOutFromIter(ars, reader, nil)
	if !ok || err != nil || n != int64(len(source)) || readerCalls != 1 {
		t.Fatalf("hot-alias CopyOutFromIter = (%d, %v, %t, calls:%d), want (%d, nil, true, calls:1)", n, err, ok, readerCalls, len(source))
	}
	offset := int(hemiGvisorAliasMetaSize) + int(slot)*int(hemiGvisorAliasLaneSize)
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
	n, err, ok = s.hemiGvisorTryHotAliasCopyInToIter(ars, writer, nil)
	if !ok || err != nil || n != int64(len(source)) || writerCalls != 1 {
		t.Fatalf("hot-alias CopyInToIter = (%d, %v, %t, calls:%d), want (%d, nil, true, calls:1)", n, err, ok, writerCalls, len(source))
	}
	if !bytes.Equal(got.Bytes(), source) {
		t.Fatal("hot-alias CopyInToIter copied incorrect data")
	}

	failingReader := safemem.ReaderFunc(func(safemem.BlockSeq) (uint64, error) {
		return 0, linuxerr.EFAULT
	})
	if n, err, ok := s.hemiGvisorTryHotAliasCopyOutFromIter(ars, failingReader, nil); ok || err != nil || n != 0 {
		t.Fatalf("faulted hot-alias CopyOutFromIter = (%d, %v, %t), want (0, nil, false)", n, err, ok)
	}
	failingWriter := safemem.WriterFunc(func(safemem.BlockSeq) (uint64, error) {
		return 0, linuxerr.EFAULT
	})
	if n, err, ok := s.hemiGvisorTryHotAliasCopyInToIter(ars, failingWriter, nil); ok || err != nil || n != 0 {
		t.Fatalf("faulted hot-alias CopyInToIter = (%d, %v, %t), want (0, nil, false)", n, err, ok)
	}
}

func TestHemiGvisorHotAliasVectorHitAndMiss(t *testing.T) {
	const base = hostarch.Addr(linux.HEMI_USERSPACE_VMAR_START)
	const second = base + hostarch.Addr(hemiGvisorAliasLaneSize)
	cache := &hemiGvisorHotAliasCache{
		ready:   1,
		mapping: make([]byte, int(hemiGvisorAliasMetaSize)+2*int(hemiGvisorAliasLaneSize)),
	}
	for _, addr := range []hostarch.Addr{base, second} {
		desc := cache.descriptor(hemiGvisorHotAliasSlot(addr))
		desc.PageBase = uint64(addr)
		desc.Generation = 1
		desc.Present[0] = 1
		desc.Access = uint32(hemiGvisorHotAliasClass(linux.HEMI_USERSPACE_ACCESS_WRITE))
	}
	s := subprocess{hemiGvisorASFD: -1}
	s.hemiGvisorHotAlias.Store(cache)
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
	if n, err, ok := s.hemiGvisorTryHotAliasCopyOutFromIter(ars, reader, nil); n != 4000 || err != nil || !ok || calls != 1 {
		t.Fatalf("vector write = (%d, %v, %t), calls=%d", n, err, ok, calls)
	}
	var got bytes.Buffer
	if n, err, ok := s.hemiGvisorTryHotAliasCopyInToIter(ars, safemem.FromIOWriter{Writer: &got}, nil); n != 4000 || err != nil || !ok || !bytes.Equal(got.Bytes(), data) {
		t.Fatalf("vector read = (%d, %v, %t), equal=%t", n, err, ok, bytes.Equal(got.Bytes(), data))
	}
	cache.descriptor(hemiGvisorHotAliasSlot(second)).Generation = 0
	if n, err, ok := s.hemiGvisorTryHotAliasCopyOutFromIter(ars, reader, nil); n != 0 || err != nil || ok || calls != 1 {
		t.Fatalf("vector miss consumed stream: (%d, %v, %t), calls=%d", n, err, ok, calls)
	}
	for slot := uint32(0); slot < 2; slot++ {
		for shard := uint32(0); shard < linux.HEMI_USERSPACE_HOT_ALIAS_READER_SHARDS; shard++ {
			if cache.reader(slot, shard).State != 0 {
				t.Fatal("vector leaked a reader on hit or miss")
			}
		}
	}
}

func TestHemiGvisorDirectIOBorrowsAliasOnce(t *testing.T) {
	const base = hostarch.Addr(linux.HEMI_USERSPACE_VMAR_START)
	const size = 65536
	slot := hemiGvisorHotAliasSlot(base)
	cache := &hemiGvisorHotAliasCache{
		ready: 1,
		mapping: make([]byte, int(hemiGvisorAliasMetaSize)+
			(int(slot)+1)*int(hemiGvisorAliasLaneSize)),
	}
	desc := cache.descriptor(slot)
	desc.PageBase = uint64(base)
	desc.Generation = 1
	desc.Present[0] = 0xffff
	desc.Access = uint32(hemiGvisorHotAliasClass(linux.HEMI_USERSPACE_ACCESS_WRITE))
	s := subprocess{hemiGvisorASFD: -1}
	s.hemiGvisorHotAlias.Store(cache)
	ars := hostarch.AddrRangeSeqOf(hostarch.AddrRange{Start: base, End: base + size})
	calls := 0
	callback := func(blocks safemem.BlockSeq) (uint64, error) {
		calls++
		if unsafe.Pointer(&blocks.Head().ToSlice()[0]) != cache.pointer(slot, base) {
			t.Fatal("direct I/O did not borrow the alias")
		}
		held := false
		for shard := uint32(0); shard < linux.HEMI_USERSPACE_HOT_ALIAS_READER_SHARDS; shard++ {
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
	desc.Access = uint32(hemiGvisorHotAliasClass(linux.HEMI_USERSPACE_ACCESS_READ))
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
	for shard := uint32(0); shard < linux.HEMI_USERSPACE_HOT_ALIAS_READER_SHARDS; shard++ {
		if cache.reader(slot, shard).State != 0 {
			t.Fatal("direct I/O leaked alias reader")
		}
	}
}

func TestHemiGvisorHotAliasAtomicUint32(t *testing.T) {
	const base = hostarch.Addr(linux.HEMI_USERSPACE_VMAR_START)
	slot := hemiGvisorHotAliasSlot(base)
	cache := &hemiGvisorHotAliasCache{
		ready: 1,
		mapping: make([]byte, int(hemiGvisorAliasMetaSize)+
			(int(slot)+1)*int(hemiGvisorAliasLaneSize)),
	}
	desc := cache.descriptor(slot)
	desc.PageBase = hemiGvisorAliasPageBase(base)
	desc.Present[0] = 1
	desc.Access = uint32(hemiGvisorHotAliasClass(linux.HEMI_USERSPACE_ACCESS_WRITE))
	desc.Generation = 1
	s := subprocess{hemiGvisorASFD: -1}
	s.hemiGvisorHotAlias.Store(cache)

	word := (*uint32)(cache.pointer(slot, base))
	*word = 7
	if value, err, ok := s.hemiGvisorTryHotAliasAtomicUint32(
		base, linux.HEMI_USERSPACE_ATOMIC_U32_CMPXCHG, 7, 11); !ok || err != nil || value != 7 {
		t.Fatalf("hot-alias cmpxchg = (%d, %v, %t), want (7, nil, true)", value, err, ok)
	}
	if value, err, ok := s.hemiGvisorTryHotAliasAtomicUint32(
		base, linux.HEMI_USERSPACE_ATOMIC_U32_ADD, 0, 5); !ok || err != nil || value != 11 {
		t.Fatalf("hot-alias add = (%d, %v, %t), want (11, nil, true)", value, err, ok)
	}
	if value := atomic.LoadUint32(word); value != 16 {
		t.Fatalf("hot-alias atomic value = %d, want 16", value)
	}
}

func TestHemiGvisorAddressSpaceIOIterWaitsForRingLane(t *testing.T) {
	lane := newTestHemiGvisorRingLane()
	ringPool := newTestHemiGvisorRingPool(lane)
	held := ringPool.acquire(5, hostarch.Addr(linux.HEMI_USERSPACE_VMAR_START))
	device := &hemiGvisorDeviceState{ringPool: ringPool}
	s := subprocess{
		hemiGvisorDevice: device,
		hemiGvisorTGID:   1,
		hemiGvisorASFD:   5,
	}
	ars := hostarch.AddrRangeSeqOf(hostarch.AddrRange{
		Start: hostarch.Addr(linux.HEMI_USERSPACE_VMAR_START),
		End:   hostarch.Addr(linux.HEMI_USERSPACE_VMAR_START + hemiGvisorRingMinBytes),
	})
	type result struct {
		n   int64
		err error
	}
	resultCh := make(chan result, 1)
	go func() {
		n, err := s.copyOutFromIter(ars, safemem.ReaderFunc(func(dsts safemem.BlockSeq) (uint64, error) {
			return safemem.ZeroSeq(dsts)
		}), nil, func(_ int32, enter *linux.HemiUserspaceRingEnter) unix.Errno {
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
	if got.n != hemiGvisorRingMinBytes || got.err != nil {
		t.Fatalf("stream after ring lane release = (%d, %v), want (%d, nil)", got.n, got.err, hemiGvisorRingMinBytes)
	}
}

func TestHemiGvisorAddressSpaceIOIterRetriesFileFaultWithoutRereading(t *testing.T) {
	lane := newTestHemiGvisorRingLane()
	ringPool := newTestHemiGvisorRingPool(lane)
	const (
		deviceFD = int32(3)
		asFD     = int32(5)
		base     = hostarch.Addr(linux.HEMI_USERSPACE_VMAR_START)
	)
	device := &hemiGvisorDeviceState{fd: deviceFD, ringPool: ringPool}
	s := subprocess{
		hemiGvisorDevice: device,
		hemiGvisorTGID:   1,
		hemiGvisorASFD:   asFD,
	}
	source := bytes.Repeat([]byte{0x5a}, hostarch.PageSize)
	ars := hostarch.AddrRangeSeqOf(hostarch.AddrRange{Start: base, End: base + hostarch.Addr(len(source))})

	readerCalls := 0
	reader := safemem.ReaderFunc(func(dsts safemem.BlockSeq) (uint64, error) {
		readerCalls++
		return safemem.CopySeq(dsts, safemem.BlockSeqOf(safemem.BlockFromSafeSlice(source)))
	})
	enterCalls := 0
	enterFn := func(int32, *linux.HemiUserspaceRingEnter) unix.Errno {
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

func TestHemiGvisorAddressSpaceIOIterRetriesPartialWriteFileFault(t *testing.T) {
	lane := newTestHemiGvisorRingLane()
	s := subprocess{
		hemiGvisorDevice: &hemiGvisorDeviceState{fd: 3, ringPool: newTestHemiGvisorRingPool(lane)},
		hemiGvisorTGID:   1,
		hemiGvisorASFD:   5,
	}
	const base = hostarch.Addr(linux.HEMI_USERSPACE_VMAR_START)
	source := make([]byte, 3*hostarch.PageSize)
	for i := range source {
		source[i] = byte(i / hostarch.PageSize)
	}
	readerCalls, enterCalls, faultCalls := 0, 0, 0
	reader := safemem.ReaderFunc(func(dsts safemem.BlockSeq) (uint64, error) {
		readerCalls++
		return safemem.CopySeq(dsts, safemem.BlockSeqOf(safemem.BlockFromSafeSlice(source)))
	})
	enter := func(int32, *linux.HemiUserspaceRingEnter) unix.Errno {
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

func TestHemiGvisorAddressSpaceIOIterRetriesInitialReadFileFault(t *testing.T) {
	lane := newTestHemiGvisorRingLane()
	ringPool := newTestHemiGvisorRingPool(lane)
	const (
		deviceFD = int32(3)
		asFD     = int32(5)
		base     = hostarch.Addr(linux.HEMI_USERSPACE_VMAR_START)
	)
	device := &hemiGvisorDeviceState{fd: deviceFD, ringPool: ringPool}
	s := subprocess{
		hemiGvisorDevice: device,
		hemiGvisorTGID:   1,
		hemiGvisorASFD:   asFD,
	}
	source := bytes.Repeat([]byte{0x5a}, hostarch.PageSize)
	copy(lane.data(0, len(source)), source)
	ars := hostarch.AddrRangeSeqOf(hostarch.AddrRange{Start: base, End: base + hostarch.Addr(len(source))})

	enterCalls := 0
	enterFn := func(int32, *linux.HemiUserspaceRingEnter) unix.Errno {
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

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
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fd"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/hostsyscall"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/memutil"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/platform"
)

const offrampGvisorDevicePath = "/dev/offramp_userspace"

const offrampGvisorUserMemMax = 16 * hostarch.PageSize

const (
	offrampGvisorRingLaneCount        = 32
	offrampGvisorRingEntries          = linux.OFFRAMP_USERSPACE_RING_ENTRIES
	offrampGvisorRingDescriptorOffset = linux.OFFRAMP_USERSPACE_RING_DESCRIPTOR_OFFSET
	offrampGvisorRingDescriptorSize   = linux.OFFRAMP_USERSPACE_RING_DESCRIPTOR_SIZE
	offrampGvisorRingDataOffset       = linux.OFFRAMP_USERSPACE_RING_DATA_OFFSET
	offrampGvisorRingDataStride       = linux.OFFRAMP_USERSPACE_RING_DATA_STRIDE
	offrampGvisorRingSlotBytes        = offrampGvisorRingDataStride
	offrampGvisorRingMapSize          = linux.OFFRAMP_USERSPACE_RING_MMAP_SIZE
	offrampGvisorRingBatchBytes       = linux.OFFRAMP_USERSPACE_RING_MAX_BYTES
	// Small portal operations are cheaper through the legacy ioctl, which
	// avoids ring lane acquisition and descriptor validation. This threshold
	// keeps syscall metadata and futex-adjacent copies off the batching path.
	offrampGvisorRingMinBytes     = 256
	offrampGvisorHotAliasMinBytes = 1
	// The hot-alias window for the per-syscall user-memory path covers one
	// alias batch of up to 16 pages (64 KiB): the Host adaptor and core accept a
	// resolve of at most that many pages, and the lease itself still spans the
	// whole 2 MiB lane. A hit here removes both the ring lane acquisition and
	// the ENTER_RING ioctl, which is what makes 64 KiB pipe/socket copies fast.
	offrampGvisorHotAliasMaxBytes = 16 * hostarch.PageSize
	// Stream copies (AddressSpaceIOIter) batch through a 512 KiB ring lane, so
	// the per-request ioctl saving is small while a copied store through the
	// alias lane is measurably slower than filling the bounce buffer and
	// letting the kernel write the application memory. Keep streaming copies at
	// the page-sized window: they hit an already resident lane but never grow a
	// large alias window of their own.
	offrampGvisorStreamHotAliasMaxBytes = hostarch.PageSize
	offrampGvisorHotAliasHitBytes       = offrampGvisorRingBatchBytes
	offrampGvisorHotAliasSlots          = linux.OFFRAMP_USERSPACE_HOT_ALIAS_SLOTS
	offrampGvisorAtomicAliasWeight      = 4
	offrampGvisorAliasLaneSize          = linux.OFFRAMP_USERSPACE_HOT_ALIAS_LANE_SIZE
	offrampGvisorAliasMetaSize          = linux.OFFRAMP_USERSPACE_HOT_ALIAS_DATA_OFFSET
	offrampGvisorAliasCacheWarmup       = 256
	offrampGvisorAliasLaneWarmup        = 16
	offrampGvisorCollisionWarmup        = 128
	offrampGvisorAliasCandidates        = 2048
)

var offrampGvisorZeroBuffer [offrampGvisorRingBatchBytes]byte

var (
	_ platform.AddressSpaceInitializer               = (*subprocess)(nil)
	_ platform.AddressSpaceForker                    = (*subprocess)(nil)
	_ platform.AddressSpaceFilePager                 = (*subprocess)(nil)
	_ platform.AddressSpaceIOIter                    = (*subprocess)(nil)
	_ platform.AddressSpaceIODirect                  = (*subprocess)(nil)
	_ platform.AddressSpaceIOWriteIgnoresPermissions = (*subprocess)(nil)
	_ platform.AddressSpacePrivateFileMapper         = (*subprocess)(nil)
)

type offrampGvisorRingEnterFunc func(int32, *linux.OfframpUserspaceRingEnter) unix.Errno

// offrampGvisorRingEnterError reports an ENTER ioctl rejected before the kernel
// processed any descriptor in the submitted batch. Previously completed
// batches remain reflected in the progress returned alongside this error.
type offrampGvisorRingEnterError struct {
	errno unix.Errno
}

// offrampGvisorHotAliasCache is direct-mapped by 2 MiB source range. Reader
// announcements let the Host safely replace a cold published generation.
type offrampGvisorHotAliasCache struct {
	setupMu  sync.Mutex
	setupErr error
	ready    uint32 // Publishes mapping after successful AS-FD mmap.
	mapping  []byte
	seen     [offrampGvisorAliasCandidates]atomic.Uint64
	observed [offrampGvisorAliasCandidates]atomic.Uint64
}

type offrampGvisorHotAliasAccess struct {
	cache  *offrampGvisorHotAliasCache
	reader *linux.OfframpUserspaceHotAliasReader
	ptr    unsafe.Pointer
}

func (a offrampGvisorHotAliasAccess) release() {
	runtime.KeepAlive(a.cache.mapping)
	offrampGvisorReleaseAliasReader(&a.reader.State)
}

func (e *offrampGvisorRingEnterError) Error() string {
	return fmt.Sprintf("OFFRAMP gVisor ring enter: %v", e.errno)
}

func (e *offrampGvisorRingEnterError) Unwrap() error {
	return e.errno
}

type offrampGvisorRingLane struct {
	leased  atomic.Uint32
	_       [60]byte // Keep independently written lease words off shared cache lines.
	ringID  uint64
	mapping []byte
}

// offrampGvisorRingPool keeps the uncontended acquire/release path local to a
// lane. The condition variable is used only when every lane is leased.
type offrampGvisorRingPool struct {
	lanes   []*offrampGvisorRingLane
	waitMu  sync.Mutex
	wait    *sync.Cond
	waiters atomic.Int32
}

type offrampGvisorDeviceState struct {
	file             *fd.FD
	fd               int32
	sharedAnonymous  bool
	fileInvalidation bool

	ringPool *offrampGvisorRingPool

	tokenMu   sync.Mutex
	nextToken uint64
	tokens    map[uint64]offrampGvisorToken
	inodes    map[platform.PrivateFileIdentity]uint64

	releaseMapping []byte
	releaseCount   uint32
	releaseStride  uint32
	releaseWake    chan struct{}
}

type offrampGvisorToken struct {
	kind     uint32
	provider platform.PrivateFileProvider
	identity platform.PrivateFileIdentity
	refs     uint64
}

var offrampGvisorDevice = struct {
	sync.Mutex
	state *offrampGvisorDeviceState
}{}

func offrampGvisorOpenDevice(devicePath string) (*fd.FD, error) {
	if devicePath == "" {
		devicePath = offrampGvisorDevicePath
	}
	f, err := fd.Open(devicePath, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENODEV) {
			return nil, nil
		}
		return nil, fmt.Errorf("opening OFFRAMP gVisor device file (%s): %w", devicePath, err)
	}
	return f, nil
}

func offrampGvisorSetDeviceFD(deviceFile *fd.FD) {
	if deviceFile == nil {
		return
	}
	deviceFD := int32(deviceFile.FD())
	releaseMapping, releaseSetup, err := offrampGvisorSetupReleaseQueues(deviceFD)
	if err != nil {
		log.Warningf("OFFRAMP release queue setup failed; disabling OFFRAMP: %v", err)
		return
	}
	state := &offrampGvisorDeviceState{
		file:           deviceFile,
		fd:             deviceFD,
		tokens:         make(map[uint64]offrampGvisorToken),
		inodes:         make(map[platform.PrivateFileIdentity]uint64),
		releaseMapping: releaseMapping,
		releaseCount:   releaseSetup.QueueCount,
		releaseStride:  releaseSetup.QueueStride,
		releaseWake:    make(chan struct{}, 1),
	}
	state.ringPool = offrampGvisorSetupRingPool(state.fd)
	// Opt in only after supporting stable shared futex keys. An older Host
	// rejects the ioctl and continues forwarding shared mmap to the Sentry.
	state.sharedAnonymous = hostsyscall.RawSyscallErrno6(
		unix.SYS_IOCTL, uintptr(state.fd), uintptr(linux.OFFRAMP_USERSPACE_ENABLE_SHARED),
		0, 0, 0, 0) == 0
	fileInvalidation := linux.OfframpUserspaceFileInvalidate{
		Phase: linux.OFFRAMP_USERSPACE_FILE_INVALIDATE_ENABLE,
	}
	state.fileInvalidation = hostsyscall.RawSyscallErrno6(
		unix.SYS_IOCTL, uintptr(state.fd), uintptr(linux.OFFRAMP_USERSPACE_FILE_INVALIDATE),
		uintptr(unsafe.Pointer(&fileInvalidation)), 0, 0, 0) == 0

	offrampGvisorDevice.Lock()
	offrampGvisorDevice.state = state
	offrampGvisorDevice.Unlock()
	go state.drainReleaseLoop()
}

func (d *offrampGvisorDeviceState) drainReleaseLoop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
		case <-d.releaseWake:
		}
		if err := d.drainReleases(context.Background()); err != nil {
			log.Warningf("OFFRAMP gVisor periodic release drain failed: %v", err)
		}
	}
}

func (d *offrampGvisorDeviceState) notifyReleaseDrain() {
	if d == nil || d.releaseWake == nil || !d.releasesPending() {
		return
	}
	select {
	case d.releaseWake <- struct{}{}:
	default:
	}
}

func (d *offrampGvisorDeviceState) releasesPending() bool {
	for queue := uint32(0); queue < d.releaseCount; queue++ {
		offset := uint64(queue) * uint64(d.releaseStride)
		ring := (*linux.OfframpUserspaceReleaseRing)(
			unsafe.Pointer(&d.releaseMapping[offset]))
		if atomic.LoadUint32(&ring.Head) != atomic.LoadUint32(&ring.Tail) {
			return true
		}
	}
	return false
}

func offrampGvisorCurrentDevice() *offrampGvisorDeviceState {
	offrampGvisorDevice.Lock()
	defer offrampGvisorDevice.Unlock()
	return offrampGvisorDevice.state
}

func offrampGvisorSetupReleaseQueues(deviceFD int32) ([]byte, linux.OfframpUserspaceReleaseSetup, error) {
	setup := linux.OfframpUserspaceReleaseSetup{}
	errno := hostsyscall.RawSyscallErrno6(
		unix.SYS_IOCTL, uintptr(deviceFD), uintptr(linux.OFFRAMP_USERSPACE_SETUP_RELEASES),
		uintptr(unsafe.Pointer(&setup)), 0, 0, 0)
	if errno != 0 {
		return nil, setup, errno
	}
	ringSize := uint64((*linux.OfframpUserspaceReleaseRing)(nil).SizeBytes())
	required := uint64(setup.QueueCount) * uint64(setup.QueueStride)
	if setup.QueueCount == 0 ||
		setup.QueueStride < uint32(ringSize) ||
		setup.QueueStride != linux.OFFRAMP_USERSPACE_RELEASE_QUEUE_STRIDE ||
		required > setup.MmapSize ||
		setup.MmapSize == 0 ||
		setup.MmapSize%uint64(hostarch.PageSize) != 0 ||
		setup.MmapOffset%uint64(hostarch.PageSize) != 0 ||
		uint64(uintptr(setup.MmapSize)) != setup.MmapSize ||
		uint64(uintptr(setup.MmapOffset)) != setup.MmapOffset {
		return nil, setup, fmt.Errorf("invalid OFFRAMP release queue setup: %+v", setup)
	}
	mapping, err := memutil.MapSlice(
		0, uintptr(setup.MmapSize), unix.PROT_READ|unix.PROT_WRITE,
		unix.MAP_SHARED, uintptr(uint32(deviceFD)), uintptr(setup.MmapOffset))
	if err != nil {
		return nil, setup, err
	}
	return mapping, setup, nil
}

func offrampGvisorHotAliasClass(access uint32) uint64 {
	if access&linux.OFFRAMP_USERSPACE_ACCESS_WRITE == 0 {
		return 0
	}
	if access&linux.OFFRAMP_USERSPACE_ACCESS_IGNORE_PERMISSIONS != 0 {
		return 1
	}
	return 2
}

func offrampGvisorAliasPageBase(addr hostarch.Addr) uint64 {
	return uint64(addr) &^ uint64(offrampGvisorAliasLaneSize-1)
}

func (s *subprocess) offrampGvisorAdmitHotAliasCache() bool {
	// Count workload activity, not consecutive accesses to one lane: a busy
	// workload can alternate stack and heap forever without such a streak.
	// Per-lane admission below still decides which pages deserve aliases.
	return s.offrampGvisorHotAliasAdmission.Add(1) >= offrampGvisorAliasCacheWarmup
}

func offrampGvisorHotAliasSlot(addr hostarch.Addr) uint32 {
	return uint32(uint64(addr)/uint64(offrampGvisorAliasLaneSize)) &
		(offrampGvisorHotAliasSlots - 1)
}

func offrampGvisorHotAliasCandidate(addr hostarch.Addr) uint32 {
	return uint32(uint64(addr)/uint64(offrampGvisorAliasLaneSize)) &
		(offrampGvisorAliasCandidates - 1)
}

func (c *offrampGvisorHotAliasCache) descriptor(slot uint32) *linux.OfframpUserspaceHotAliasDescriptor {
	offset := uintptr(slot) * unsafe.Sizeof(linux.OfframpUserspaceHotAliasDescriptor{})
	return (*linux.OfframpUserspaceHotAliasDescriptor)(unsafe.Pointer(&c.mapping[offset]))
}

func (c *offrampGvisorHotAliasCache) reader(slot, shard uint32) *linux.OfframpUserspaceHotAliasReader {
	offset := uintptr(linux.OFFRAMP_USERSPACE_HOT_ALIAS_READER_OFFSET) +
		uintptr(slot*linux.OFFRAMP_USERSPACE_HOT_ALIAS_READER_SHARDS+shard)*
			unsafe.Sizeof(linux.OfframpUserspaceHotAliasReader{})
	return (*linux.OfframpUserspaceHotAliasReader)(unsafe.Pointer(&c.mapping[offset]))
}

func (c *offrampGvisorHotAliasCache) acquireReader(slot, generation uint32) *linux.OfframpUserspaceHotAliasReader {
	var marker byte
	start := uint32(uintptr(unsafe.Pointer(&marker))>>6) &
		(linux.OFFRAMP_USERSPACE_HOT_ALIAS_READER_SHARDS - 1)
	for i := uint32(0); i < linux.OFFRAMP_USERSPACE_HOT_ALIAS_READER_SHARDS; i++ {
		reader := c.reader(slot, (start+i)&(linux.OFFRAMP_USERSPACE_HOT_ALIAS_READER_SHARDS-1))
		// A reader owns one sharded record until the direct access finishes.
		// Publishing the generation before rechecking the descriptor closes
		// the race with Host revocation without a refcounted CAS loop.
		if atomic.CompareAndSwapUint64(&reader.State, 0, uint64(generation)) {
			return reader
		}
	}
	return nil
}

func (c *offrampGvisorHotAliasCache) pointer(slot uint32, addr hostarch.Addr) unsafe.Pointer {
	offset := int(offrampGvisorAliasMetaSize) + int(slot)*int(offrampGvisorAliasLaneSize) +
		int(uint64(addr)&uint64(offrampGvisorAliasLaneSize-1))
	return unsafe.Pointer(&c.mapping[offset])
}

func (c *offrampGvisorHotAliasCache) loadSlot(slot uint32, addr hostarch.Addr, length int, access uint32) (offrampGvisorHotAliasAccess, bool) {
	// Borrowed PTEs enforce the source mapping's actual permissions.
	if access&linux.OFFRAMP_USERSPACE_ACCESS_IGNORE_PERMISSIONS != 0 {
		return offrampGvisorHotAliasAccess{}, false
	}
	desc := c.descriptor(slot)
	generation := atomic.LoadUint32(&desc.Generation)
	if generation == 0 {
		return offrampGvisorHotAliasAccess{}, false
	}
	if desc.PageBase != offrampGvisorAliasPageBase(addr) ||
		uint64(desc.Access) < offrampGvisorHotAliasClass(access) {
		return offrampGvisorHotAliasAccess{}, false
	}
	offset := uint64(addr) - desc.PageBase
	if length <= 0 || uint64(length) > uint64(offrampGvisorAliasLaneSize)-offset {
		return offrampGvisorHotAliasAccess{}, false
	}
	first := offset >> hostarch.PageShift
	last := (offset + uint64(length) - 1) >> hostarch.PageShift
	firstWord := first / 64
	lastWord := last / 64
	reader := c.acquireReader(slot, generation)
	if reader == nil {
		return offrampGvisorHotAliasAccess{}, false
	}
	if atomic.LoadUint32(&desc.Generation) != generation {
		(offrampGvisorHotAliasAccess{cache: c, reader: reader}).release()
		return offrampGvisorHotAliasAccess{}, false
	}
	for word := firstWord; word <= lastWord; word++ {
		mask := ^uint64(0) << (first & 63)
		if word != firstWord {
			mask = ^uint64(0)
		}
		if word == lastWord && last&63 != 63 {
			mask &= uint64(1)<<((last&63)+1) - 1
		}
		if atomic.LoadUint64(&desc.Present[word])&mask != mask {
			(offrampGvisorHotAliasAccess{cache: c, reader: reader}).release()
			return offrampGvisorHotAliasAccess{}, false
		}
	}
	return offrampGvisorHotAliasAccess{
		cache:  c,
		reader: reader,
		ptr:    c.pointer(slot, addr),
	}, true
}

func (c *offrampGvisorHotAliasCache) load(addr hostarch.Addr, length int, access uint32) (uint32, offrampGvisorHotAliasAccess, bool) {
	slot := offrampGvisorHotAliasSlot(addr)
	if atomic.LoadUint32(&c.ready) == 0 {
		return slot, offrampGvisorHotAliasAccess{}, false
	}
	if alias, ok := c.loadSlot(slot, addr, length, access); ok {
		return slot, alias, true
	}
	return slot, offrampGvisorHotAliasAccess{}, false
}

func (c *offrampGvisorHotAliasCache) admitLane(addr hostarch.Addr, generation uint32, collision bool) bool {
	index := offrampGvisorHotAliasCandidate(addr)
	candidate := &c.seen[index]
	base := offrampGvisorAliasPageBase(addr)
	warmup := uint64(offrampGvisorAliasLaneWarmup)
	if collision {
		warmup = offrampGvisorCollisionWarmup
	}
	for {
		state := candidate.Load()
		count := state & uint64(offrampGvisorAliasLaneSize-1)
		next := base | 1
		if state&^uint64(offrampGvisorAliasLaneSize-1) == base {
			if count >= warmup {
				if !collision {
					return true
				}
				// Require two full admission periods before replacing a
				// resident generation. This keeps slots recyclable without
				// adding an atomic activity update to every cache hit.
				if c.observed[index].Load() == uint64(generation) {
					return true
				}
				c.observed[index].Store(uint64(generation))
				candidate.Store(base)
				return false
			}
			next = base | (count + 1)
		}
		if candidate.CompareAndSwap(state, next) {
			if state&^uint64(offrampGvisorAliasLaneSize-1) != base {
				c.observed[index].Store(0)
			}
			if collision && next&uint64(offrampGvisorAliasLaneSize-1) >= warmup {
				continue
			}
			return next&uint64(offrampGvisorAliasLaneSize-1) >= warmup
		}
	}
}

func (c *offrampGvisorHotAliasCache) resetLaneAdmission(addr hostarch.Addr) {
	index := offrampGvisorHotAliasCandidate(addr)
	c.seen[index].Store(offrampGvisorAliasPageBase(addr))
	c.observed[index].Store(0)
}

func (s *subprocess) offrampGvisorMapHotAlias(cache *offrampGvisorHotAliasCache) error {
	device := s.offrampGvisorDevice
	if device == nil || !s.offrampGvisorActive() {
		return platform.AddressSpaceIOUnavailable{}
	}
	// The mmap offset selects the protocol. A mismatched Host rejects mmap,
	// leaving host-mediated access available without a half-created cache.
	mapping, err := memutil.MapSlice(
		0, uintptr(linux.OFFRAMP_USERSPACE_HOT_ALIAS_MMAP_SIZE), unix.PROT_READ|unix.PROT_WRITE,
		unix.MAP_SHARED, uintptr(s.offrampGvisorASFD), uintptr(linux.OFFRAMP_USERSPACE_HOT_ALIAS_MMAP_OFFSET))
	if err != nil {
		return err
	}
	cache.mapping = mapping
	atomic.StoreUint32(&cache.ready, 1)
	return nil
}

func (s *subprocess) offrampGvisorEnsureHotAlias(cache *offrampGvisorHotAliasCache) error {
	if atomic.LoadUint32(&cache.ready) != 0 {
		return nil
	}
	cache.setupMu.Lock()
	defer cache.setupMu.Unlock()
	if atomic.LoadUint32(&cache.ready) != 0 {
		return nil
	}
	if cache.setupErr != nil {
		return cache.setupErr
	}
	if err := s.offrampGvisorMapHotAlias(cache); err != nil {
		// Mapping changes may temporarily exclude mmap. Fall back for this
		// access and let later lane admission retry, without spinning here.
		if err != unix.EAGAIN {
			log.Debugf("OFFRAMP hot alias unavailable for AS FD %d: %v", s.offrampGvisorASFD, err)
			cache.setupErr = platform.AddressSpaceIOUnavailable{}
		}
		return platform.AddressSpaceIOUnavailable{}
	}
	return nil
}

func (s *subprocess) offrampGvisorResolveHotAlias(addr hostarch.Addr, length int, access uint32) (uint32, offrampGvisorHotAliasAccess, error) {
	cache := s.offrampGvisorHotAlias.Load()
	if cache == nil || s.offrampGvisorDevice == nil || !s.offrampGvisorActive() {
		return 0, offrampGvisorHotAliasAccess{}, platform.AddressSpaceIOUnavailable{}
	}
	slot := offrampGvisorHotAliasSlot(addr)
	if slot, alias, ok := cache.load(addr, length, access); ok {
		return slot, alias, nil
	}
	if err := s.offrampGvisorEnsureHotAlias(cache); err != nil {
		return 0, offrampGvisorHotAliasAccess{}, err
	}

	req := linux.OfframpUserspaceHotAliasResolve{
		Addr:   uint64(addr),
		Slot:   slot,
		Access: access,
		Len:    uint32(length),
	}
	errno := hostsyscall.RawSyscallErrno6(
		unix.SYS_IOCTL, uintptr(s.offrampGvisorASFD), uintptr(linux.OFFRAMP_USERSPACE_RESOLVE_HOT_ALIAS),
		uintptr(unsafe.Pointer(&req)), 0, 0, 0)
	if errno != 0 {
		return 0, offrampGvisorHotAliasAccess{}, fmt.Errorf("OFFRAMP hot-alias resolve ioctl: %w", errno)
	}
	if req.Result > 0 {
		return 0, offrampGvisorHotAliasAccess{}, fmt.Errorf("OFFRAMP hot-alias resolve returned invalid result %d", req.Result)
	}
	if req.Result != 0 {
		faultAddr := hostarch.Addr(req.FaultAddr)
		if faultAddr == 0 {
			faultAddr = addr
		}
		switch unix.Errno(-req.Result) {
		case unix.EFAULT:
			return 0, offrampGvisorHotAliasAccess{}, platform.SegmentationFault{Addr: faultAddr}
		case unix.EAGAIN:
			return 0, offrampGvisorHotAliasAccess{}, platform.AddressSpaceFileFault{Addr: faultAddr}
		case unix.EBUSY, unix.EEXIST:
			return 0, offrampGvisorHotAliasAccess{}, platform.AddressSpaceIOUnavailable{}
		default:
			return 0, offrampGvisorHotAliasAccess{}, fmt.Errorf("OFFRAMP hot-alias resolve: %w", unix.Errno(-req.Result))
		}
	}
	if _, alias, ok := cache.load(addr, length, access); ok {
		return slot, alias, nil
	}
	// Resolve publishes a cache entry, not a reader lease. Revocation or
	// reader contention may win before load(); neither makes the GVA invalid.
	return 0, offrampGvisorHotAliasAccess{}, platform.AddressSpaceIOUnavailable{}
}

func (s *subprocess) offrampGvisorGetHotAlias(addr hostarch.Addr, length int, access uint32) (offrampGvisorHotAliasAccess, error, bool) {
	if access&linux.OFFRAMP_USERSPACE_ACCESS_IGNORE_PERMISSIONS != 0 {
		return offrampGvisorHotAliasAccess{}, nil, false
	}
	if length < offrampGvisorHotAliasMinBytes || length > offrampGvisorHotAliasMaxBytes ||
		offrampGvisorAliasPageBase(addr) != offrampGvisorAliasPageBase(addr+hostarch.Addr(length-1)) {
		return offrampGvisorHotAliasAccess{}, nil, false
	}
	cache := s.offrampGvisorHotAlias.Load()
	if cache == nil {
		if !s.offrampGvisorAdmitHotAliasCache() {
			return offrampGvisorHotAliasAccess{}, nil, false
		}
		candidate := new(offrampGvisorHotAliasCache)
		index := offrampGvisorHotAliasCandidate(addr)
		candidate.seen[index].Store(
			offrampGvisorAliasPageBase(addr) | offrampGvisorAliasLaneWarmup)
		if s.offrampGvisorHotAlias.CompareAndSwap(nil, candidate) {
			cache = candidate
		} else {
			cache = s.offrampGvisorHotAlias.Load()
		}
	}
	if _, alias, hit := cache.load(addr, length, access); hit {
		return alias, nil, true
	}
	slot := offrampGvisorHotAliasSlot(addr)
	var generation uint32
	collision := false
	if atomic.LoadUint32(&cache.ready) != 0 {
		desc := cache.descriptor(slot)
		generation = atomic.LoadUint32(&desc.Generation)
		collision = generation != 0 &&
			desc.PageBase != offrampGvisorAliasPageBase(addr)
	}
	if !cache.admitLane(addr, generation, collision) {
		return offrampGvisorHotAliasAccess{}, nil, false
	}

	_, alias, err := s.offrampGvisorResolveHotAlias(addr, length, access)
	if err != nil {
		if _, unavailable := err.(platform.AddressSpaceIOUnavailable); unavailable {
			cache.resetLaneAdmission(addr)
			return offrampGvisorHotAliasAccess{}, nil, false
		}
		return offrampGvisorHotAliasAccess{}, err, true
	}
	cache.resetLaneAdmission(addr)
	return alias, nil, true
}

func (s *subprocess) offrampGvisorGetHotAliasForCopy(addr hostarch.Addr, length int, access uint32, maxBytes int) (offrampGvisorHotAliasAccess, error, bool) {
	if length > maxBytes && length <= offrampGvisorHotAliasHitBytes {
		if cache := s.offrampGvisorHotAlias.Load(); cache != nil {
			if _, alias, hit := cache.load(addr, length, access); hit {
				return alias, nil, true
			}
		}
		return offrampGvisorHotAliasAccess{}, nil, false
	}
	return s.offrampGvisorGetHotAliasBounded(addr, length, access, maxBytes)
}

// offrampGvisorGetHotAliasBounded is offrampGvisorGetHotAlias with a caller-specific
// window: a request larger than maxBytes never resolves a lane of its own, so a
// streaming copy cannot widen the alias window that the per-syscall path
// established.
func (s *subprocess) offrampGvisorGetHotAliasBounded(addr hostarch.Addr, length int, access uint32, maxBytes int) (offrampGvisorHotAliasAccess, error, bool) {
	if length > maxBytes {
		return offrampGvisorHotAliasAccess{}, nil, false
	}
	return s.offrampGvisorGetHotAlias(addr, length, access)
}

func offrampGvisorHotAliasStreamError(err error) error {
	if err == nil {
		return nil
	}
	return &platform.AddressSpaceIOStreamError{Err: err}
}

func offrampGvisorSetupRingPool(deviceFD int32) *offrampGvisorRingPool {
	lanes := make([]*offrampGvisorRingLane, 0, offrampGvisorRingLaneCount)
	for range offrampGvisorRingLaneCount {
		lane, err := offrampGvisorSetupRingLane(deviceFD)
		if err != nil {
			for _, lane := range lanes {
				_ = memutil.UnmapSlice(lane.mapping)
			}
			return nil
		}
		lanes = append(lanes, lane)
	}
	return newOfframpGvisorRingPool(lanes)
}

func newOfframpGvisorRingPool(lanes []*offrampGvisorRingLane) *offrampGvisorRingPool {
	if len(lanes) == 0 {
		return nil
	}
	pool := &offrampGvisorRingPool{lanes: lanes}
	pool.wait = sync.NewCond(&pool.waitMu)
	return pool
}

func offrampGvisorRingLaneStart(asFD int32, addr hostarch.Addr, count int) int {
	key := uint64(uint32(asFD)) ^ uint64(addr>>6)
	key ^= key >> 33
	key *= 0xff51afd7ed558ccd
	key ^= key >> 33
	return int(key % uint64(count))
}

func (p *offrampGvisorRingPool) tryAcquire(asFD int32, addr hostarch.Addr) *offrampGvisorRingLane {
	if p == nil || len(p.lanes) == 0 {
		return nil
	}
	start := offrampGvisorRingLaneStart(asFD, addr, len(p.lanes))
	for i := range p.lanes {
		lane := p.lanes[(start+i)%len(p.lanes)]
		if lane.leased.CompareAndSwap(0, 1) {
			return lane
		}
	}
	return nil
}

func (p *offrampGvisorRingPool) acquire(asFD int32, addr hostarch.Addr) *offrampGvisorRingLane {
	if lane := p.tryAcquire(asFD, addr); lane != nil {
		return lane
	}

	p.waitMu.Lock()
	p.waiters.Add(1)
	for {
		if lane := p.tryAcquire(asFD, addr); lane != nil {
			p.waiters.Add(-1)
			p.waitMu.Unlock()
			return lane
		}
		p.wait.Wait()
	}
}

func (p *offrampGvisorRingPool) release(lane *offrampGvisorRingLane) {
	lane.leased.Store(0)
	if p.waiters.Load() == 0 {
		return
	}
	p.waitMu.Lock()
	p.wait.Signal()
	p.waitMu.Unlock()
}

func offrampGvisorSetupRingLane(deviceFD int32) (*offrampGvisorRingLane, error) {
	setup := linux.OfframpUserspaceRingSetup{}
	errno := hostsyscall.RawSyscallErrno6(
		unix.SYS_IOCTL, uintptr(deviceFD), uintptr(linux.OFFRAMP_USERSPACE_SETUP_RING),
		uintptr(unsafe.Pointer(&setup)), 0, 0, 0)
	if errno != 0 {
		return nil, errno
	}
	if setup.RingID == 0 ||
		setup.MmapOffset%uint64(hostarch.PageSize) != 0 ||
		uint64(uintptr(setup.MmapOffset)) != setup.MmapOffset {
		return nil, fmt.Errorf("invalid OFFRAMP userspace ring setup: %+v", setup)
	}

	mapping, err := memutil.MapSlice(
		0, uintptr(offrampGvisorRingMapSize), unix.PROT_READ|unix.PROT_WRITE,
		unix.MAP_SHARED, uintptr(uint32(deviceFD)), uintptr(setup.MmapOffset))
	if err != nil {
		return nil, err
	}
	return &offrampGvisorRingLane{ringID: setup.RingID, mapping: mapping}, nil
}

func offrampGvisorRawRingEnter(asFD int32, enter *linux.OfframpUserspaceRingEnter) unix.Errno {
	return hostsyscall.RawSyscallErrno6(
		unix.SYS_IOCTL, uintptr(asFD), uintptr(linux.OFFRAMP_USERSPACE_ENTER_RING),
		uintptr(unsafe.Pointer(enter)), 0, 0, 0)
}

func (l *offrampGvisorRingLane) descriptor(index int) *linux.OfframpUserspaceRingDescriptor {
	offset := offrampGvisorRingDescriptorOffset + index*offrampGvisorRingDescriptorSize
	return (*linux.OfframpUserspaceRingDescriptor)(unsafe.Pointer(&l.mapping[offset]))
}

func (l *offrampGvisorRingLane) data(index, length int) []byte {
	offset := offrampGvisorRingDataOffset + index*offrampGvisorRingDataStride
	return l.mapping[offset : offset+length]
}

func (l *offrampGvisorRingLane) transfer(asFD int32, addr hostarch.Addr, data []byte, op uint16, enterFn offrampGvisorRingEnterFunc) (int, error) {
	return l.transferData(asFD, addr, data, op, true, enterFn)
}

// transferInPlace transfers data already stored in, or to be consumed directly
// from, the lane's shared data area. Keeping the platform bounce buffer as the
// safemem Reader/Writer buffer avoids copying through a second Go slice.
func (l *offrampGvisorRingLane) transferInPlace(asFD int32, addr hostarch.Addr, data []byte, op uint16, enterFn offrampGvisorRingEnterFunc) (int, error) {
	if len(data) == 0 {
		return 0, nil
	}
	if len(data) > offrampGvisorRingBatchBytes || &data[0] != &l.mapping[offrampGvisorRingDataOffset] {
		return 0, fmt.Errorf("OFFRAMP gVisor in-place ring transfer received a non-lane buffer")
	}
	return l.transferData(asFD, addr, data, op, false, enterFn)
}

func (l *offrampGvisorRingLane) transferData(asFD int32, addr hostarch.Addr, data []byte, op uint16, bounce bool, enterFn offrampGvisorRingEnterFunc) (int, error) {
	var done int
	for done < len(data) {
		batchLen := min(len(data)-done, offrampGvisorRingBatchBytes)
		count := (batchLen + offrampGvisorRingSlotBytes - 1) / offrampGvisorRingSlotBytes
		batchAddr := addr + hostarch.Addr(done)

		var described int
		for i := 0; i < count; i++ {
			length := min(batchLen-described, offrampGvisorRingSlotBytes)
			*l.descriptor(i) = linux.OfframpUserspaceRingDescriptor{
				Addr: uint64(batchAddr + hostarch.Addr(described)),
				Len:  uint32(length),
				Op:   op,
			}
			if bounce && op == linux.OFFRAMP_USERSPACE_RING_OP_WRITE {
				copy(l.data(i, length), data[done+described:done+described+length])
			}
			described += length
		}

		enter := linux.OfframpUserspaceRingEnter{
			RingID: l.ringID,
			Count:  uint32(count),
		}
		if errno := enterFn(asFD, &enter); errno != 0 {
			// The ENTER ABI guarantees that an ioctl error is returned before
			// processing this batch, so callers may retry only its suffix via
			// the legacy portal.
			return done, &offrampGvisorRingEnterError{errno: errno}
		}

		var completed int
		for i := 0; i < count; i++ {
			length := min(batchLen-completed, offrampGvisorRingSlotBytes)
			descriptor := l.descriptor(i)
			expectedAddr := batchAddr + hostarch.Addr(completed)
			n, err := offrampGvisorUserMemResult(expectedAddr, length, uint64(descriptor.Done), descriptor.Result)
			if bounce && op == linux.OFFRAMP_USERSPACE_RING_OP_READ && n != 0 {
				copy(data[done+completed:done+completed+n], l.data(i, n))
			}
			completed += n
			if err != nil {
				return done + completed, err
			}
		}
		done += completed
	}
	return done, nil
}

func offrampGvisorUseRing(length int) bool {
	return length >= offrampGvisorRingMinBytes
}

// tryRingTransfer falls back only when the transfer is too small or ring setup
// is unavailable. An eligible transfer waits for a lane instead of spilling
// into the contended scalar portal when all lanes are temporarily busy.
func (d *offrampGvisorDeviceState) tryRingTransfer(asFD int32, addr hostarch.Addr, data []byte, op uint16) (int, error, bool) {
	if d == nil || d.ringPool == nil || !offrampGvisorUseRing(len(data)) {
		return 0, nil, false
	}
	lane := d.ringPool.acquire(asFD, addr)
	n, err := lane.transfer(asFD, addr, data, op, offrampGvisorRawRingEnter)
	d.ringPool.release(lane)
	return n, err, true
}

// offrampGvisorPrepareAddressSpace accepts either a new subprocess or a cleared
// subprocess whose Host mm still has its original OFFRAMP binding.
func (s *subprocess) offrampGvisorPrepareAddressSpace() error {
	device := offrampGvisorCurrentDevice()
	if s.offrampGvisorPoisoned {
		return fmt.Errorf("OFFRAMP gVisor subprocess is not reusable")
	}
	if device == nil && s.offrampGvisorASFD < 0 {
		return nil
	}
	s.syscallThreadMu.Lock()
	t := s.syscallThread
	s.syscallThreadMu.Unlock()
	if t == nil || t.thread == nil {
		return fmt.Errorf("OFFRAMP gVisor subprocess has no host thread")
	}
	if s.offrampGvisorASFD >= 0 &&
		(s.offrampGvisorDevice != device || s.offrampGvisorTGID != int32(t.thread.tgid)) {
		s.offrampGvisorPoisoned = true
		return fmt.Errorf("OFFRAMP gVisor cannot change a bound subprocess's identity")
	}
	s.offrampGvisorDevice = device
	s.offrampGvisorTGID = int32(t.thread.tgid)
	return nil
}

// InitializeAddressSpace implements platform.AddressSpaceInitializer.
// A pooled subprocess is already initialized and was cleared before pooling.
func (s *subprocess) InitializeAddressSpace() error {
	device := s.offrampGvisorDevice
	if device == nil || s.offrampGvisorASFD >= 0 {
		return nil
	}
	if s.offrampGvisorTGID <= 0 {
		return fmt.Errorf("OFFRAMP gVisor init has invalid target %d", s.offrampGvisorTGID)
	}
	req := linux.OfframpUserspaceInitMM{
		TargetTGID: s.offrampGvisorTGID, TargetDeviceFD: device.fd,
	}
	// Even failed construction may leave the sealed native reservation.
	s.offrampGvisorReserved = true
	asFD, errno := hostsyscall.RawSyscall6(
		unix.SYS_IOCTL, uintptr(device.fd), uintptr(linux.OFFRAMP_USERSPACE_INIT_MM),
		uintptr(unsafe.Pointer(&req)), 0, 0, 0)
	if errno != 0 {
		return fmt.Errorf("OFFRAMP gVisor init mm ioctl for tgid %d: %w", s.offrampGvisorTGID, errno)
	}
	s.offrampGvisorASFD = int32(asFD)
	return nil
}

// offrampGvisorClearMM resets mappings and brk without destroying the binding or
// alias cache. The caller has quiesced the old application's AddressSpaceIO.
func (s *subprocess) offrampGvisorClearMM() error {
	if s.offrampGvisorASFD < 0 {
		return nil
	}
	device := s.offrampGvisorDevice
	if device == nil {
		return fmt.Errorf("OFFRAMP gVisor AS FD %d has no control device", s.offrampGvisorASFD)
	}
	errno := hostsyscall.RawSyscallErrno6(
		unix.SYS_IOCTL, uintptr(s.offrampGvisorASFD), uintptr(linux.OFFRAMP_USERSPACE_CLEAR_MM),
		0, 0, 0, 0)
	if errno != 0 {
		return fmt.Errorf("OFFRAMP gVisor clear mm ioctl for AS FD %d: %w", s.offrampGvisorASFD, errno)
	}
	device.notifyReleaseDrain()
	return nil
}

// The mapping is kept across CLEAR; only a dead or unusable subprocess drops it.
// Native mm exit performs final Host-side VMAR/root destruction.
func (s *subprocess) offrampGvisorDropAliasWindow() {
	cache := s.offrampGvisorHotAlias.Swap(nil)
	if cache != nil && len(cache.mapping) != 0 {
		if err := memutil.UnmapSlice(cache.mapping); err != nil {
			log.Debugf("OFFRAMP hot alias unmap for AS FD %d: %v", s.offrampGvisorASFD, err)
		}
	}
}

// The caller has quiesced AddressSpaceIO and will not reuse this subprocess.
func (s *subprocess) offrampGvisorCloseAS() {
	s.offrampGvisorDropAliasWindow()
	if s.offrampGvisorASFD >= 0 {
		unix.Close(int(s.offrampGvisorASFD))
		s.offrampGvisorASFD = -1
	}
}

// ForkAddressSpaceFrom implements platform.AddressSpaceForker. The target
// keeps its own binding/root, whether newly initialized or obtained from the pool.
func (s *subprocess) ForkAddressSpaceFrom(source platform.AddressSpace) error {
	parent, ok := source.(*subprocess)
	if !ok {
		return fmt.Errorf("OFFRAMP gVisor fork source has type %T", source)
	}
	if parent.offrampGvisorDevice == nil && s.offrampGvisorDevice == nil {
		return nil
	}
	if parent.offrampGvisorDevice == nil || parent.offrampGvisorDevice != s.offrampGvisorDevice {
		return fmt.Errorf("OFFRAMP gVisor fork uses different parent and child devices")
	}
	if !parent.offrampGvisorActive() {
		return fmt.Errorf("OFFRAMP gVisor fork source is not initialized")
	}
	if err := s.InitializeAddressSpace(); err != nil {
		return err
	}
	req := linux.OfframpUserspaceForkIntoMM{
		ParentFD: parent.offrampGvisorASFD,
	}
	errno := hostsyscall.RawSyscallErrno6(
		unix.SYS_IOCTL, uintptr(s.offrampGvisorASFD), uintptr(linux.OFFRAMP_USERSPACE_FORK_INTO_MM),
		uintptr(unsafe.Pointer(&req)), 0, 0, 0)
	// Preserve the typed errno for syscall extraction, including real failures.
	return linuxerr.ErrorFromUnix(errno)
}

// offrampGvisorKeepSyscallUnpatched reports whether sysno must continue entering
// the host kernel so that the OFFRAMP direct hook can observe it. All other
// syscalls retain usertrap patching. usertrap only patches call sites with an
// immediate syscall number, so a patched non-memory call site can't later issue
// one of the memory syscalls below.
func (s *subprocess) offrampGvisorKeepSyscallUnpatched(sysno uintptr) bool {
	if !s.offrampGvisorActive() {
		return false
	}
	switch sysno {
	case unix.SYS_MMAP, unix.SYS_MUNMAP, unix.SYS_MPROTECT, unix.SYS_BRK, unix.SYS_MADVISE:
		return true
	default:
		return false
	}
}

// offrampGvisorNativeUnmapRanges removes the reserved interval from native
// unmapping. Without a reservation, retain the ordinary systrap path.
func offrampGvisorNativeUnmapRanges(ar hostarch.AddrRange, reserved bool) [2]hostarch.AddrRange {
	start := hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_START)
	end := hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_END)
	if !reserved || ar.End <= start || ar.Start >= end {
		return [2]hostarch.AddrRange{ar}
	}
	var ranges [2]hostarch.AddrRange
	if ar.Start < start {
		ranges[0] = hostarch.AddrRange{Start: ar.Start, End: start}
	}
	if ar.End > end {
		ranges[1] = hostarch.AddrRange{Start: end, End: ar.End}
	}
	return ranges
}

func (s *subprocess) offrampGvisorActive() bool {
	return s.offrampGvisorTGID > 0 && s.offrampGvisorASFD >= 0
}

func offrampGvisorContainsUserMem(addr hostarch.Addr, length uint64) bool {
	if length == 0 {
		return true
	}
	start := uint64(addr)
	end := start + length
	return start >= linux.OFFRAMP_USERSPACE_VMAR_START &&
		end >= start && end <= linux.OFFRAMP_USERSPACE_VMAR_END
}

func (s *subprocess) offrampGvisorUserMem(addr hostarch.Addr, data []byte, access uint32) (int, error) {
	if len(data) == 0 {
		return 0, nil
	}
	if !offrampGvisorContainsUserMem(addr, uint64(len(data))) {
		return 0, platform.AddressSpaceIOUnavailable{}
	}
	device := s.offrampGvisorDevice
	if device == nil || !s.offrampGvisorActive() {
		return 0, platform.AddressSpaceIOUnavailable{}
	}

	req := linux.OfframpUserspaceAccess{
		Addr:    uint64(addr),
		UserBuf: uint64(uintptr(unsafe.Pointer(&data[0]))),
		Len:     uint64(len(data)),
		Access:  access,
	}
	errno := hostsyscall.RawSyscallErrno6(
		unix.SYS_IOCTL, uintptr(s.offrampGvisorASFD), uintptr(linux.OFFRAMP_USERSPACE_ACCESS),
		uintptr(unsafe.Pointer(&req)), 0, 0, 0)
	runtime.KeepAlive(data)
	if errno != 0 {
		if errno == unix.EFAULT {
			return 0, platform.SegmentationFault{Addr: addr}
		}
		return 0, fmt.Errorf("OFFRAMP gVisor user memory ioctl: %w", errno)
	}
	return offrampGvisorUserMemResult(addr, len(data), req.Done, req.Result)
}

func offrampGvisorUserMemResult(addr hostarch.Addr, length int, doneBytes uint64, result int32) (int, error) {
	if doneBytes > uint64(length) {
		return 0, fmt.Errorf("OFFRAMP gVisor user memory ioctl returned invalid progress %d/%d", doneBytes, length)
	}
	done := int(doneBytes)
	if result == 0 {
		if done != length {
			return done, fmt.Errorf("OFFRAMP gVisor user memory ioctl completed only %d/%d bytes", done, length)
		}
		return done, nil
	}
	resultErrno := unix.Errno(-result)
	if resultErrno == unix.EFAULT {
		return done, platform.SegmentationFault{Addr: addr + hostarch.Addr(done)}
	}
	if resultErrno == unix.EAGAIN {
		return done, platform.AddressSpaceFileFault{Addr: addr + hostarch.Addr(done)}
	}
	return done, fmt.Errorf("OFFRAMP gVisor user memory access: %w", resultErrno)
}

// AddressSpaceIOAllSizes reports that OFFRAMP owns the authoritative user page
// tables, so Sentry internal mappings must not be selected based on size.
func (s *subprocess) AddressSpaceIOAllSizes() bool {
	return s.offrampGvisorActive()
}

// AddressSpaceIOApplicablePrefix partitions ar at OFFRAMP's authoritative
// user-memory boundaries. This lets MemoryManager use internal mappings for
// ordinary Sentry VMAs without sending a mixed range through the OFFRAMP portal.
func (s *subprocess) AddressSpaceIOApplicablePrefix(ar hostarch.AddrRange) (hostarch.Addr, bool) {
	if !s.offrampGvisorActive() {
		return ar.Length(), false
	}
	start := hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_START)
	end := hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_END)
	if ar.Start < start {
		return min(ar.End, start) - ar.Start, false
	}
	if ar.Start < end {
		return min(ar.End, end) - ar.Start, true
	}
	return ar.Length(), false
}

// AddressSpaceIOReadIgnoresPermissions reports that OFFRAMP CopyIn reads through
// OFFRAMP's authoritative page tables and can service instruction-emulation reads.
func (s *subprocess) AddressSpaceIOReadIgnoresPermissions() bool {
	return s.offrampGvisorActive()
}

// AddressSpaceIOBatchSize returns one full ring batch only when this address
// space has a usable ring. Legacy AddressSpaceIO retains MemoryManager's
// smaller default buffer.
func (s *subprocess) AddressSpaceIOBatchSize() int {
	if s.offrampGvisorActive() && s.offrampGvisorDevice != nil && s.offrampGvisorDevice.ringPool != nil {
		return offrampGvisorRingBatchBytes
	}
	return 0
}

func offrampGvisorContainsUserMemSeq(ars hostarch.AddrRangeSeq) bool {
	for !ars.IsEmpty() {
		ar := ars.Head()
		if !offrampGvisorContainsUserMem(ar.Start, uint64(ar.Length())) {
			return false
		}
		ars = ars.Tail()
	}
	return true
}

// offrampGvisorAcquireRingLane waits for a reusable shared bounce buffer without
// invoking the stream. AddressSpaceIOUnavailable is returned only before the
// stream is consumed, when the range or device cannot use the ring at all.
func (s *subprocess) offrampGvisorAcquireRingLane(ars hostarch.AddrRangeSeq) (*offrampGvisorDeviceState, *offrampGvisorRingLane, int32, error) {
	if !offrampGvisorContainsUserMemSeq(ars) {
		return nil, nil, 0, platform.AddressSpaceIOUnavailable{}
	}

	device := s.offrampGvisorDevice
	if device == nil || device.ringPool == nil || !s.offrampGvisorActive() {
		return nil, nil, 0, platform.AddressSpaceIOUnavailable{}
	}
	addr := hostarch.Addr(0)
	for remaining := ars; !remaining.IsEmpty(); remaining = remaining.Tail() {
		if remaining.Head().Length() != 0 {
			addr = remaining.Head().Start
			break
		}
	}
	lane := device.ringPool.acquire(s.offrampGvisorASFD, addr)
	return device, lane, s.offrampGvisorASFD, nil
}

func offrampGvisorTransferRingInPlace(lane *offrampGvisorRingLane, asFD int32, addr hostarch.Addr, data []byte, op uint16, enterFn offrampGvisorRingEnterFunc) (int, error) {
	n, err := lane.transferInPlace(asFD, addr, data, op, enterFn)
	if err != nil {
		return n, &platform.AddressSpaceIOStreamError{Err: err}
	}
	return n, nil
}

func offrampGvisorFileFaultAddr(err error) (hostarch.Addr, bool) {
	if streamErr, ok := err.(*platform.AddressSpaceIOStreamError); ok {
		err = streamErr.Err
	}
	fault, ok := err.(platform.AddressSpaceFileFault)
	return fault.Addr, ok
}

// CopyOutFromIter implements platform.AddressSpaceIOIter.CopyOutFromIter. The
// Reader fills the ring lane directly; ENTER_RING then copies from that same
// shared buffer into OFFRAMP-managed application memory.
func (s *subprocess) CopyOutFromIter(ars hostarch.AddrRangeSeq, src safemem.Reader, handleFault platform.AddressSpaceIOFaultHandler) (int64, error) {
	return s.copyOutFromIter(ars, src, handleFault, offrampGvisorRawRingEnter)
}

// TryCopyOutFrom implements platform.AddressSpaceIODirect. Alias readers span
// the callback, which sees application memory directly instead of a Go buffer.
func (s *subprocess) TryCopyOutFrom(ars hostarch.AddrRangeSeq, src safemem.Reader) (int64, error, bool) {
	return s.offrampGvisorTryHotAliasIOVec(ars, linux.OFFRAMP_USERSPACE_ACCESS_WRITE,
		offrampGvisorHotAliasMaxBytes, src.ReadToBlocks)
}

// TryCopyInTo implements platform.AddressSpaceIODirect.
func (s *subprocess) TryCopyInTo(ars hostarch.AddrRangeSeq, dst safemem.Writer) (int64, error, bool) {
	return s.offrampGvisorTryHotAliasIOVec(ars, linux.OFFRAMP_USERSPACE_ACCESS_READ,
		offrampGvisorHotAliasMaxBytes, dst.WriteFromBlocks)
}

// Vectored hits use one I/O operation, as native internal mappings do.
// Admission is attempted only AFTER releasing the acquired prefix: resolving a
// missing lane while holding another reader could block on that reader's COW
// revocation. A miss consumes no stream data and retains the ring path.
func (s *subprocess) offrampGvisorTryHotAliasIOVec(ars hostarch.AddrRangeSeq, access uint32, maxBytes int, io func(safemem.BlockSeq) (uint64, error)) (int64, error, bool) {
	const maxRanges = 8
	if ars.NumRanges() > maxRanges || ars.NumBytes() <= 0 ||
		ars.NumBytes() > int64(offrampGvisorHotAliasHitBytes) {
		return 0, nil, false
	}
	// Most socket I/O has one range. Avoid allocating a vector of blocks on
	// this path; a BlockSeqOf is a value and borrows the alias without a slice.
	if ars.NumRanges() == 1 {
		ar := ars.Head()
		alias, err, ok := s.offrampGvisorGetHotAliasForCopy(ar.Start, int(ar.Length()), access, maxBytes)
		if !ok || err != nil {
			return 0, nil, false
		}
		defer alias.release()
		n, err := io(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(
			unsafe.Slice((*byte)(alias.ptr), int(ar.Length())))))
		if n > uint64(ar.Length()) {
			return 0, fmt.Errorf("direct I/O transferred %d bytes for a %d-byte alias", n, ar.Length()), true
		}
		return int64(n), err, true
	}
	cache := s.offrampGvisorHotAlias.Load()
	var aliases [maxRanges]offrampGvisorHotAliasAccess
	var blocks [maxRanges]safemem.Block
	count := 0
	release := func() {
		for i := 0; i < count; i++ {
			aliases[i].release()
		}
	}
	for remaining := ars; !remaining.IsEmpty(); remaining = remaining.Tail() {
		ar := remaining.Head()
		if ar.Length() == 0 {
			continue
		}
		var alias offrampGvisorHotAliasAccess
		var hit bool
		if cache != nil {
			_, alias, hit = cache.load(ar.Start, int(ar.Length()), access)
		}
		if !hit {
			release()
			if admitted, err, ok := s.offrampGvisorGetHotAliasBounded(
				ar.Start, int(ar.Length()), access, maxBytes); ok && err == nil {
				admitted.release()
			}
			return 0, nil, false
		}
		aliases[count] = alias
		blocks[count] = safemem.BlockFromSafeSlice(unsafe.Slice((*byte)(alias.ptr), int(ar.Length())))
		count++
	}
	// No fault handling or admission may occur while readers are held. The
	// callback borrows all blocks at once, and must not retain them after return.
	defer release()
	n, err := io(safemem.BlockSeqFromSlice(blocks[:count]))
	if n > uint64(ars.NumBytes()) {
		return 0, fmt.Errorf("stream transferred %d bytes for a %d-byte hot alias vector", n, ars.NumBytes()), true
	}
	return int64(n), err, true
}

func (s *subprocess) offrampGvisorTryHotAliasCopyOutFromIter(ars hostarch.AddrRangeSeq, src safemem.Reader, handleFault platform.AddressSpaceIOFaultHandler) (int64, error, bool) {
	if ars.NumRanges() != 1 {
		return s.offrampGvisorTryHotAliasIOVec(ars, linux.OFFRAMP_USERSPACE_ACCESS_WRITE,
			offrampGvisorStreamHotAliasMaxBytes, src.ReadToBlocks)
	}
	if ars.NumBytes() <= 0 ||
		ars.NumBytes() > int64(offrampGvisorHotAliasHitBytes) {
		return 0, nil, false
	}
	ar := ars.Head()
	for attempt := 0; attempt < 2; attempt++ {
		alias, err, ok := s.offrampGvisorGetHotAliasForCopy(
			ar.Start, int(ar.Length()), linux.OFFRAMP_USERSPACE_ACCESS_WRITE,
			offrampGvisorStreamHotAliasMaxBytes)
		if faultAddr, fault := offrampGvisorFileFaultAddr(err); fault && handleFault != nil {
			if err := handleFault(faultAddr, hostarch.Write); err != nil {
				return 0, offrampGvisorHotAliasStreamError(err), true
			}
			continue
		}
		if !ok || err != nil {
			return 0, offrampGvisorHotAliasStreamError(err), ok
		}
		blocks := unsafe.Slice((*byte)(alias.ptr), int(ar.Length()))
		n, srcErr := src.ReadToBlocks(safemem.BlockSeqOf(
			safemem.BlockFromSafeSlice(blocks)))
		alias.release()
		if n == 0 && srcErr != nil {
			return 0, nil, false
		}
		if n > uint64(ar.Length()) {
			return 0, fmt.Errorf("reader returned %d bytes for a %d-byte hot alias", n, ar.Length()), true
		}
		return int64(n), srcErr, true
	}
	return 0, offrampGvisorHotAliasStreamError(
		platform.SegmentationFault{Addr: ar.Start}), true
}

func (s *subprocess) copyOutFromIter(ars hostarch.AddrRangeSeq, src safemem.Reader, handleFault platform.AddressSpaceIOFaultHandler, enterFn offrampGvisorRingEnterFunc) (int64, error) {
	if n, err, ok := s.offrampGvisorTryHotAliasCopyOutFromIter(ars, src, handleFault); ok {
		return n, err
	}
	device, lane, asFD, err := s.offrampGvisorAcquireRingLane(ars)
	if err != nil {
		return 0, err
	}
	defer device.ringPool.release(lane)

	buf := lane.mapping[offrampGvisorRingDataOffset : offrampGvisorRingDataOffset+offrampGvisorRingBatchBytes]
	var done int64
	for !ars.IsEmpty() {
		ar := ars.Head()
		if ar.Length() == 0 {
			ars = ars.Tail()
			continue
		}
		want := min(int(ar.Length()), len(buf))
		n64, srcErr := src.ReadToBlocks(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(buf[:want])))
		if n64 > uint64(want) {
			return done, fmt.Errorf("reader returned %d bytes for a %d-byte ring buffer", n64, want)
		}
		n := int(n64)
		if n != 0 {
			pending := n
			for pending != 0 {
				progress, targetErr := offrampGvisorTransferRingInPlace(
					lane, asFD, ar.Start+hostarch.Addr(n-pending), buf[:pending],
					linux.OFFRAMP_USERSPACE_RING_OP_WRITE, enterFn)
				pending -= progress
				done += int64(progress)
				ars = ars.DropFirst(progress)
				// A partial file-fault retry must keep the unconsumed bytes
				// at the start of the in-place lane, including on a second
				// partial fault. Never read the stream again for this suffix.
				if progress != 0 && pending != 0 {
					copy(buf[:pending], buf[progress:progress+pending])
				}
				if targetErr == nil {
					continue
				}
				if faultAddr, ok := offrampGvisorFileFaultAddr(targetErr); ok && handleFault != nil {
					if err := handleFault(faultAddr, hostarch.Write); err != nil {
						return done, err
					}
					continue
				}
				return done, targetErr
			}
		}
		if srcErr != nil {
			return done, srcErr
		}
		if n != want {
			return done, nil
		}
	}
	return done, nil
}

// CopyInToIter implements platform.AddressSpaceIOIter.CopyInToIter. The ring
// lane receives OFFRAMP-managed application memory and is passed directly to the
// Writer without an intermediate MemoryManager buffer.
func (s *subprocess) CopyInToIter(ars hostarch.AddrRangeSeq, dst safemem.Writer, handleFault platform.AddressSpaceIOFaultHandler) (int64, error) {
	return s.copyInToIter(ars, dst, handleFault, offrampGvisorRawRingEnter)
}

func (s *subprocess) offrampGvisorTryHotAliasCopyInToIter(ars hostarch.AddrRangeSeq, dst safemem.Writer, handleFault platform.AddressSpaceIOFaultHandler) (int64, error, bool) {
	if ars.NumRanges() != 1 {
		return s.offrampGvisorTryHotAliasIOVec(ars, linux.OFFRAMP_USERSPACE_ACCESS_READ,
			offrampGvisorStreamHotAliasMaxBytes, dst.WriteFromBlocks)
	}
	if ars.NumBytes() <= 0 ||
		ars.NumBytes() > int64(offrampGvisorHotAliasHitBytes) {
		return 0, nil, false
	}
	ar := ars.Head()
	for attempt := 0; attempt < 2; attempt++ {
		alias, err, ok := s.offrampGvisorGetHotAliasForCopy(
			ar.Start, int(ar.Length()), linux.OFFRAMP_USERSPACE_ACCESS_READ,
			offrampGvisorStreamHotAliasMaxBytes)
		if faultAddr, fault := offrampGvisorFileFaultAddr(err); fault && handleFault != nil {
			if err := handleFault(faultAddr, hostarch.Read); err != nil {
				return 0, offrampGvisorHotAliasStreamError(err), true
			}
			continue
		}
		if !ok || err != nil {
			return 0, offrampGvisorHotAliasStreamError(err), ok
		}
		blocks := unsafe.Slice((*byte)(alias.ptr), int(ar.Length()))
		written, dstErr := dst.WriteFromBlocks(safemem.BlockSeqOf(
			safemem.BlockFromSafeSlice(blocks)))
		alias.release()
		if written == 0 && dstErr != nil {
			return 0, nil, false
		}
		if written > uint64(ar.Length()) {
			return 0, fmt.Errorf("writer consumed %d bytes from a %d-byte hot alias", written, ar.Length()), true
		}
		return int64(written), dstErr, true
	}
	return 0, offrampGvisorHotAliasStreamError(
		platform.SegmentationFault{Addr: ar.Start}), true
}

func (s *subprocess) copyInToIter(ars hostarch.AddrRangeSeq, dst safemem.Writer, handleFault platform.AddressSpaceIOFaultHandler, enterFn offrampGvisorRingEnterFunc) (int64, error) {
	if n, err, ok := s.offrampGvisorTryHotAliasCopyInToIter(ars, dst, handleFault); ok {
		return n, err
	}
	device, lane, asFD, err := s.offrampGvisorAcquireRingLane(ars)
	if err != nil {
		return 0, err
	}
	defer device.ringPool.release(lane)

	buf := lane.mapping[offrampGvisorRingDataOffset : offrampGvisorRingDataOffset+offrampGvisorRingBatchBytes]
	var done int64
	for !ars.IsEmpty() {
		ar := ars.Head()
		if ar.Length() == 0 {
			ars = ars.Tail()
			continue
		}
		want := min(int(ar.Length()), len(buf))
		copied, targetErr := offrampGvisorTransferRingInPlace(
			lane, asFD, ar.Start, buf[:want], linux.OFFRAMP_USERSPACE_RING_OP_READ, enterFn)
		if copied == 0 {
			if faultAddr, ok := offrampGvisorFileFaultAddr(targetErr); ok && handleFault != nil {
				if err := handleFault(faultAddr, hostarch.Read); err != nil {
					return done, err
				}
				continue
			}
			if targetErr == nil {
				targetErr = &platform.AddressSpaceIOStreamError{Err: fmt.Errorf("OFFRAMP gVisor ring copied 0/%d bytes without an error", want)}
			}
			return done, targetErr
		}

		written64, writeErr := dst.WriteFromBlocks(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(buf[:copied])))
		if written64 > uint64(copied) {
			return done, fmt.Errorf("writer consumed %d bytes from a %d-byte ring buffer", written64, copied)
		}
		written := int(written64)
		done += int64(written)
		ars = ars.DropFirst(written)
		if writeErr != nil {
			return done, writeErr
		}
		if targetErr != nil {
			if faultAddr, ok := offrampGvisorFileFaultAddr(targetErr); ok && handleFault != nil {
				if err := handleFault(faultAddr, hostarch.Read); err != nil {
					return done, err
				}
				continue
			}
			return done, targetErr
		}
		if written != copied {
			return done, nil
		}
		if copied != want {
			return done, &platform.AddressSpaceIOStreamError{Err: fmt.Errorf("OFFRAMP gVisor ring copied only %d/%d bytes without an error", copied, want)}
		}
	}
	return done, nil
}

// EnsureAccess faults in and validates a OFFRAMP-managed user range without
// consulting the sentry's VMA/PMA metadata.
func (s *subprocess) EnsureAccess(addr hostarch.Addr, length uint64, at hostarch.AccessType) (uint64, error) {
	if !offrampGvisorContainsUserMem(addr, length) {
		return 0, platform.AddressSpaceIOUnavailable{}
	}
	device := s.offrampGvisorDevice
	if device == nil || !s.offrampGvisorActive() {
		return 0, platform.AddressSpaceIOUnavailable{}
	}

	var access uint32
	if at.Read {
		access |= linux.OFFRAMP_USERSPACE_ACCESS_READ
	}
	if at.Write {
		access |= linux.OFFRAMP_USERSPACE_ACCESS_WRITE
	}
	if access == 0 || at.Execute {
		return 0, platform.AddressSpaceIOUnavailable{}
	}

	req := linux.OfframpUserspaceProbeUser{
		Addr:   uint64(addr),
		Len:    length,
		Access: access,
	}
	errno := hostsyscall.RawSyscallErrno6(
		unix.SYS_IOCTL, uintptr(s.offrampGvisorASFD), uintptr(linux.OFFRAMP_USERSPACE_PROBE_USER),
		uintptr(unsafe.Pointer(&req)), 0, 0, 0)
	if errno != 0 {
		return req.Done, fmt.Errorf("OFFRAMP gVisor probe user ioctl: %w", errno)
	}
	if req.Result != 0 {
		if unix.Errno(-req.Result) == unix.EAGAIN {
			return req.Done, platform.AddressSpaceFileFault{Addr: addr + hostarch.Addr(req.Done)}
		}
		return req.Done, platform.SegmentationFault{Addr: addr + hostarch.Addr(req.Done)}
	}
	return req.Done, nil
}

// ReservedAddressRange returns the user virtual-address range owned by OFFRAMP.
func (s *subprocess) ReservedAddressRange() hostarch.AddrRange {
	if !s.offrampGvisorActive() {
		return hostarch.AddrRange{}
	}
	return hostarch.AddrRange{
		Start: hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_START),
		End:   hostarch.Addr(linux.OFFRAMP_USERSPACE_VMAR_END),
	}
}

func (s *subprocess) CopyIn(addr hostarch.Addr, dst []byte) (int, error) {
	if !offrampGvisorContainsUserMem(addr, uint64(len(dst))) {
		return 0, platform.AddressSpaceIOUnavailable{}
	}
	if len(dst) == 0 {
		return 0, nil
	}
	if n, err, ok := s.offrampGvisorTryHotAliasCopy(
		addr, dst, linux.OFFRAMP_USERSPACE_ACCESS_READ); ok {
		return n, err
	}
	return s.offrampGvisorCopy(addr, dst, linux.OFFRAMP_USERSPACE_ACCESS_READ, linux.OFFRAMP_USERSPACE_RING_OP_READ)
}

// offrampGvisorCopy preserves partial ring progress when falling back to scalar
// access. Callers handle alias hits before reaching this path.
func (s *subprocess) offrampGvisorCopy(addr hostarch.Addr, buf []byte, access uint32, op uint16) (int, error) {
	var done int
	if device := s.offrampGvisorDevice; device != nil && s.offrampGvisorActive() {
		if n, err, ok := device.tryRingTransfer(
			s.offrampGvisorASFD, addr, buf, op); ok {
			done += n
			var enterErr *offrampGvisorRingEnterError
			if err == nil || !errors.As(err, &enterErr) {
				return done, err
			}
		}
	}
	for done < len(buf) {
		end := min(done+offrampGvisorUserMemMax, len(buf))
		n, err := s.offrampGvisorUserMem(
			addr+hostarch.Addr(done), buf[done:end], access)
		done += n
		if err != nil {
			return done, err
		}
	}
	return done, nil
}

func (s *subprocess) CopyOut(addr hostarch.Addr, src []byte) (int, error) {
	if !offrampGvisorContainsUserMem(addr, uint64(len(src))) {
		return 0, platform.AddressSpaceIOUnavailable{}
	}
	if len(src) == 0 {
		return 0, nil
	}
	if n, err, ok := s.offrampGvisorTryHotAliasCopy(
		addr, src, linux.OFFRAMP_USERSPACE_ACCESS_WRITE); ok {
		return n, err
	}
	return s.offrampGvisorCopy(addr, src, linux.OFFRAMP_USERSPACE_ACCESS_WRITE, linux.OFFRAMP_USERSPACE_RING_OP_WRITE)
}

func (s *subprocess) offrampGvisorTryHotAliasCopy(addr hostarch.Addr, buf []byte, access uint32) (int, error, bool) {
	if len(buf) > offrampGvisorHotAliasHitBytes ||
		offrampGvisorAliasPageBase(addr) != offrampGvisorAliasPageBase(addr+hostarch.Addr(len(buf)-1)) {
		return 0, nil, false
	}
	alias, err, ok := s.offrampGvisorGetHotAliasForCopy(
		addr, len(buf), access, offrampGvisorHotAliasMaxBytes)
	if !ok || err != nil {
		return 0, err, ok
	}
	direct := unsafe.Slice((*byte)(alias.ptr), len(buf))
	if access&linux.OFFRAMP_USERSPACE_ACCESS_WRITE != 0 {
		copy(direct, buf)
	} else {
		copy(buf, direct)
	}
	alias.release()
	return len(buf), nil, true
}

// CopyOutIgnoringPermissions performs a privileged Sentry write through the
// scalar portal. Unlike ordinary application I/O, this path mutates executable
// mappings while installing syscall patches. Keeping it out of the persistent
// alias cache makes every privileged write revalidate COW ownership in OFFRAMP.
func (s *subprocess) CopyOutIgnoringPermissions(addr hostarch.Addr, src []byte) (int, error) {
	if !offrampGvisorContainsUserMem(addr, uint64(len(src))) {
		return 0, platform.AddressSpaceIOUnavailable{}
	}
	if len(src) == 0 {
		return 0, nil
	}
	done := 0
	for done < len(src) {
		end := min(done+offrampGvisorUserMemMax, len(src))
		n, err := s.offrampGvisorUserMem(
			addr+hostarch.Addr(done), src[done:end],
			linux.OFFRAMP_USERSPACE_ACCESS_WRITE|linux.OFFRAMP_USERSPACE_ACCESS_IGNORE_PERMISSIONS)
		done += n
		if err != nil {
			return done, err
		}
	}
	return done, nil
}

func (s *subprocess) ZeroOut(addr hostarch.Addr, toZero uintptr) (uintptr, error) {
	if !offrampGvisorContainsUserMem(addr, uint64(toZero)) {
		return 0, platform.AddressSpaceIOUnavailable{}
	}
	if toZero == 0 {
		return 0, nil
	}
	var done uintptr
	for done < toZero {
		length := min(toZero-done, uintptr(len(offrampGvisorZeroBuffer)))
		n, err := s.offrampGvisorCopy(
			addr+hostarch.Addr(done), offrampGvisorZeroBuffer[:length],
			linux.OFFRAMP_USERSPACE_ACCESS_WRITE, linux.OFFRAMP_USERSPACE_RING_OP_WRITE)
		done += uintptr(n)
		if err != nil {
			return done, err
		}
	}
	return done, nil
}

func (s *subprocess) SwapUint32(addr hostarch.Addr, value uint32) (uint32, error) {
	return s.offrampGvisorAtomicUint32(addr, linux.OFFRAMP_USERSPACE_ATOMIC_U32_SWAP, 0, value)
}

func (s *subprocess) CompareAndSwapUint32(addr hostarch.Addr, old, value uint32) (uint32, error) {
	return s.offrampGvisorAtomicUint32(addr, linux.OFFRAMP_USERSPACE_ATOMIC_U32_CMPXCHG, old, value)
}

func (s *subprocess) LoadUint32(addr hostarch.Addr) (uint32, error) {
	return s.offrampGvisorAtomicUint32(addr, linux.OFFRAMP_USERSPACE_ATOMIC_U32_LOAD, 0, 0)
}

// SharedFutexKey implements platform.AddressSpaceSharedFutexKey.
func (s *subprocess) SharedFutexKey(addr hostarch.Addr) (uint64, error) {
	device := s.offrampGvisorDevice
	if device == nil || !s.offrampGvisorActive() {
		return 0, unix.EFAULT
	}
	if !device.sharedAnonymous {
		return 0, nil
	}
	req := linux.OfframpUserspaceFutexKey{
		Addr:   uint64(addr),
		Access: linux.OFFRAMP_USERSPACE_ACCESS_READ,
	}
	errno := hostsyscall.RawSyscallErrno6(
		unix.SYS_IOCTL, uintptr(s.offrampGvisorASFD), uintptr(linux.OFFRAMP_USERSPACE_FUTEX_KEY),
		uintptr(unsafe.Pointer(&req)), 0, 0, 0)
	if errno != 0 {
		return 0, errno
	}
	if req.Key < 0 {
		return 0, unix.EFAULT
	}
	return uint64(req.Key), nil
}

func (s *subprocess) offrampGvisorAtomicUint32(addr hostarch.Addr, op, old, new uint32) (uint32, error) {
	if !offrampGvisorContainsUserMem(addr, 4) {
		return 0, platform.AddressSpaceIOUnavailable{}
	}
	if value, err, ok := s.offrampGvisorTryHotAliasAtomicUint32(addr, op, old, new); ok {
		return value, err
	}
	device := s.offrampGvisorDevice
	if device == nil || !s.offrampGvisorActive() {
		return 0, platform.AddressSpaceIOUnavailable{}
	}

	req := linux.OfframpUserspaceAtomicU32{
		Addr: uint64(addr),
		Op:   op,
		Old:  old,
		New:  new,
	}
	errno := hostsyscall.RawSyscallErrno6(
		unix.SYS_IOCTL, uintptr(s.offrampGvisorASFD), uintptr(linux.OFFRAMP_USERSPACE_ATOMIC_U32),
		uintptr(unsafe.Pointer(&req)), 0, 0, 0)
	if errno == 0 {
		return req.Value, nil
	}
	if errno == unix.EFAULT {
		return 0, platform.SegmentationFault{Addr: addr}
	}
	if errno == unix.EAGAIN {
		return 0, platform.AddressSpaceFileFault{Addr: addr}
	}
	return 0, fmt.Errorf("OFFRAMP gVisor atomic u32 ioctl: %w", errno)
}

func (s *subprocess) offrampGvisorTryHotAliasAtomicUint32(addr hostarch.Addr, op, old, new uint32) (uint32, error, bool) {
	if addr&3 != 0 {
		return 0, nil, false
	}
	// Atomic words are normally synchronization state and are revisited much
	// more often than ordinary copy ranges. Reach the shared cache admission
	// threshold sooner without making short-lived copy workloads map it.
	if s.offrampGvisorHotAlias.Load() == nil {
		for i := 1; i < offrampGvisorAtomicAliasWeight; i++ {
			s.offrampGvisorAdmitHotAliasCache()
		}
	}
	access := uint32(linux.OFFRAMP_USERSPACE_ACCESS_WRITE)
	if op == linux.OFFRAMP_USERSPACE_ATOMIC_U32_LOAD {
		access = linux.OFFRAMP_USERSPACE_ACCESS_READ
	}
	alias, err, ok := s.offrampGvisorGetHotAlias(addr, 4, access)
	if !ok || err != nil {
		return 0, err, ok
	}

	word := (*uint32)(alias.ptr)
	var value uint32
	switch op {
	case linux.OFFRAMP_USERSPACE_ATOMIC_U32_LOAD:
		value = atomic.LoadUint32(word)
	case linux.OFFRAMP_USERSPACE_ATOMIC_U32_SWAP:
		value = atomic.SwapUint32(word, new)
	case linux.OFFRAMP_USERSPACE_ATOMIC_U32_CMPXCHG:
		for {
			value = atomic.LoadUint32(word)
			if value != old || atomic.CompareAndSwapUint32(word, old, new) {
				break
			}
		}
	case linux.OFFRAMP_USERSPACE_ATOMIC_U32_ADD:
		value = atomic.AddUint32(word, new) - new
	default:
		alias.release()
		return 0, nil, false
	}
	alias.release()
	return value, nil, true
}

func (d *offrampGvisorDeviceState) registerFileTokens(provider platform.PrivateFileProvider) (uint64, uint64, error) {
	if provider == nil {
		return 0, 0, fmt.Errorf("OFFRAMP gVisor file token has no mapping provider")
	}
	identity := provider.InodeIdentity()
	d.tokenMu.Lock()
	defer d.tokenMu.Unlock()
	inodeToken, inodeExists := d.inodes[identity]
	tokenCount := uint64(1)
	if !inodeExists {
		tokenCount++
	}
	if d.nextToken > ^uint64(0)-tokenCount {
		return 0, 0, fmt.Errorf("OFFRAMP gVisor token space exhausted")
	}
	fileToken := d.nextToken + 1
	d.nextToken = fileToken
	if d.tokens == nil {
		d.tokens = make(map[uint64]offrampGvisorToken)
	}
	if d.inodes == nil {
		d.inodes = make(map[platform.PrivateFileIdentity]uint64)
	}

	// Each file token owns its mapping provider. A stable inode token is shared
	// by mappings of the same file identity and owns one additional provider
	// reference until the core releases its final inode reference.
	provider.IncRef()
	d.tokens[fileToken] = offrampGvisorToken{
		kind:     linux.OFFRAMP_USERSPACE_RELEASE_FILE,
		provider: provider,
		refs:     1,
	}
	if inodeExists {
		entry := d.tokens[inodeToken]
		entry.refs++
		d.tokens[inodeToken] = entry
	} else {
		d.nextToken++
		inodeToken = d.nextToken
		provider.IncRef()
		d.tokens[inodeToken] = offrampGvisorToken{
			kind:     linux.OFFRAMP_USERSPACE_RELEASE_INODE,
			provider: provider,
			identity: identity,
			refs:     1,
		}
		d.inodes[identity] = inodeToken
	}
	return fileToken, inodeToken, nil
}

func (d *offrampGvisorDeviceState) lookupFileToken(token uint64) (platform.PrivateFileProvider, error) {
	d.tokenMu.Lock()
	defer d.tokenMu.Unlock()
	entry, ok := d.tokens[token]
	if !ok || entry.kind != linux.OFFRAMP_USERSPACE_RELEASE_FILE ||
		entry.provider == nil {
		return nil, fmt.Errorf("OFFRAMP gVisor file fault returned stale token %d", token)
	}
	entry.provider.IncRef()
	return entry.provider, nil
}

func (d *offrampGvisorDeviceState) releaseToken(ctx context.Context, token uint64, kind uint32, count uint64) error {
	if count == 0 {
		return fmt.Errorf("OFFRAMP gVisor release token %d has zero count", token)
	}
	d.tokenMu.Lock()
	entry, ok := d.tokens[token]
	if !ok || entry.kind != kind || count > entry.refs {
		d.tokenMu.Unlock()
		return fmt.Errorf("OFFRAMP gVisor release token %d has invalid kind/count %d/%d", token, kind, count)
	}
	entry.refs -= count
	last := entry.refs == 0
	if entry.refs == 0 {
		delete(d.tokens, token)
		if kind == linux.OFFRAMP_USERSPACE_RELEASE_INODE {
			delete(d.inodes, entry.identity)
		}
	} else {
		d.tokens[token] = entry
	}
	d.tokenMu.Unlock()
	switch kind {
	case linux.OFFRAMP_USERSPACE_RELEASE_FILE:
		if entry.provider == nil {
			return fmt.Errorf("OFFRAMP gVisor token %d has no provider", token)
		}
		for range count {
			entry.provider.DecRef(ctx)
		}
	case linux.OFFRAMP_USERSPACE_RELEASE_INODE:
		if entry.provider == nil {
			return fmt.Errorf("OFFRAMP gVisor inode token %d has no provider", token)
		}
		if last {
			entry.provider.DecRef(ctx)
		}
	default:
		return fmt.Errorf("OFFRAMP gVisor release token %d has unknown kind %d", token, kind)
	}
	return nil
}

func (d *offrampGvisorDeviceState) rollbackFileTokens(ctx context.Context, fileToken, inodeToken uint64) {
	if err := d.releaseToken(ctx, fileToken, linux.OFFRAMP_USERSPACE_RELEASE_FILE, 1); err != nil {
		log.Warningf("OFFRAMP gVisor failed to roll back file token: %v", err)
	}
	if err := d.releaseToken(ctx, inodeToken, linux.OFFRAMP_USERSPACE_RELEASE_INODE, 1); err != nil {
		log.Warningf("OFFRAMP gVisor failed to roll back inode token: %v", err)
	}
}

func (d *offrampGvisorDeviceState) drainReleases(ctx context.Context) error {
	for queue := uint32(0); queue < d.releaseCount; queue++ {
		offset := uint64(queue) * uint64(d.releaseStride)
		ring := (*linux.OfframpUserspaceReleaseRing)(
			unsafe.Pointer(&d.releaseMapping[offset]))
		head := atomic.LoadUint32(&ring.Head)
		tail := atomic.LoadUint32(&ring.Tail)
		if head >= linux.OFFRAMP_USERSPACE_RELEASE_RING_ENTRIES ||
			tail >= linux.OFFRAMP_USERSPACE_RELEASE_RING_ENTRIES {
			return fmt.Errorf("OFFRAMP gVisor release queue %d has invalid indices %d/%d", queue, head, tail)
		}
		for head != tail {
			record := ring.Records[head]
			if record.Reserved != 0 || record.Token == 0 || record.Count == 0 {
				return fmt.Errorf("OFFRAMP gVisor release queue %d returned invalid record %+v", queue, record)
			}
			if err := d.releaseToken(ctx, record.Token, record.Type, record.Count); err != nil {
				return err
			}
			head = (head + 1) % linux.OFFRAMP_USERSPACE_RELEASE_RING_ENTRIES
			atomic.StoreUint32(&ring.Head, head)
		}
	}
	return nil
}

func offrampGvisorPageFaultErrorCode(at hostarch.AccessType) uint64 {
	errorCode := uint64(linux.X86_PF_USER)
	if at.Write {
		errorCode |= linux.X86_PF_WRITE
	}
	if at.Execute {
		errorCode |= linux.X86_PF_INSTR
	}
	return errorCode
}

type offrampGvisorFileRangeRef struct {
	file memmap.File
	fr   memmap.FileRange
}

func offrampGvisorReleaseFileRanges(refs []offrampGvisorFileRangeRef) {
	for _, ref := range refs {
		ref.file.DecRef(ref.fr)
	}
}

func offrampGvisorTranslateFilePages(ctx context.Context, provider platform.PrivateFileProvider, offset uint64, count uint32, at hostarch.AccessType) ([]linux.OfframpUserspaceFilePage, []offrampGvisorFileRangeRef, error) {
	end := offset + uint64(count)*uint64(hostarch.PageSize)
	if end < offset {
		return nil, nil, fmt.Errorf("OFFRAMP gVisor file fault range overflows at offset %#x", offset)
	}

	// Private mappings always source data through a readable translation;
	// OFFRAMP performs the write-fault COW after importing the page-cache page.
	perms := at
	perms.Read = true
	perms.Write = false
	required := memmap.MappableRange{Start: offset, End: end}
	optional := required
	ts, translateErr := provider.Translate(ctx, required, optional, perms)

	pages := make([]linux.OfframpUserspaceFilePage, 0, count)
	refs := make([]offrampGvisorFileRangeRef, 0, len(ts))
	for _, t := range ts {
		refs = append(refs, offrampGvisorFileRangeRef{
			file: t.File,
			fr:   t.FileRange(),
		})
	}
	next := offset
	for _, t := range ts {
		if t.Source.End <= next {
			continue
		}
		if t.Source.Start > next {
			break
		}
		sourceEnd := min(t.Source.End, end)
		hostOffset := t.Offset + next - t.Source.Start
		fr := memmap.FileRange{
			Start: hostOffset,
			End:   hostOffset + sourceEnd - next,
		}
		fd, err := t.File.DataFD(fr)
		if err != nil {
			offrampGvisorReleaseFileRanges(refs)
			return nil, nil, err
		}
		if fd < 0 || hostOffset%uint64(hostarch.PageSize) != 0 {
			offrampGvisorReleaseFileRanges(refs)
			return nil, nil, fmt.Errorf("OFFRAMP gVisor translation returned fd=%d offset=%#x", fd, hostOffset)
		}
		for next < sourceEnd {
			pages = append(pages, linux.OfframpUserspaceFilePage{
				HostFD:     int64(fd),
				HostOffset: hostOffset,
			})
			next += uint64(hostarch.PageSize)
			hostOffset += uint64(hostarch.PageSize)
		}
		if next == end {
			break
		}
	}
	if len(pages) == 0 {
		offrampGvisorReleaseFileRanges(refs)
		if translateErr != nil {
			return nil, nil, translateErr
		}
		return nil, nil, fmt.Errorf("OFFRAMP gVisor translation did not cover file offset %#x", offset)
	}
	return pages, refs, nil
}

// ResolveFileFault implements platform.AddressSpaceFilePager. OFFRAMP owns the
// mapping; gVisor only resolves the opaque file token returned by the core.
func (s *subprocess) ResolveFileFault(ctx context.Context, addr hostarch.Addr, at hostarch.AccessType, ignorePermissions bool) (bool, error) {
	if !offrampGvisorContainsUserMem(addr, 1) {
		return false, nil
	}
	device := s.offrampGvisorDevice
	if device == nil || !s.offrampGvisorActive() {
		return false, nil
	}

	req := linux.OfframpUserspaceFileFault{
		Addr:      uint64(addr),
		ErrorCode: offrampGvisorPageFaultErrorCode(at),
		Phase:     linux.OFFRAMP_USERSPACE_FILE_FAULT_QUERY,
	}
	if ignorePermissions {
		req.ErrorCode |= linux.OFFRAMP_USERSPACE_PF_IGNORE_PERMISSIONS
	}
	errno := hostsyscall.RawSyscallErrno6(
		unix.SYS_IOCTL, uintptr(s.offrampGvisorASFD), uintptr(linux.OFFRAMP_USERSPACE_FILE_FAULT),
		uintptr(unsafe.Pointer(&req)), 0, 0, 0)
	if errno != 0 {
		return false, fmt.Errorf("OFFRAMP gVisor file fault query ioctl: %w", errno)
	}
	switch req.Action {
	case linux.OFFRAMP_USERSPACE_FILE_FAULT_RETRY:
		return true, nil
	case linux.OFFRAMP_USERSPACE_FILE_FAULT_HANDLED:
		if req.NumPages != 0 {
			return false, fmt.Errorf("OFFRAMP gVisor handled file fault returned %d pages", req.NumPages)
		}
		return true, nil
	case linux.OFFRAMP_USERSPACE_FILE_FAULT_GUEST_HANDLE:
		if req.NumPages != 0 {
			return false, fmt.Errorf("OFFRAMP gVisor fallback file fault returned %d pages", req.NumPages)
		}
		return false, nil
	case linux.OFFRAMP_USERSPACE_FILE_FAULT_GET_FILE_PAGE:
	default:
		return false, fmt.Errorf("OFFRAMP gVisor file fault query returned unknown action %d", req.Action)
	}
	if req.NumPages == 0 ||
		req.NumPages > linux.OFFRAMP_USERSPACE_FILE_FAULT_MAX_PAGES ||
		req.Offset%uint64(hostarch.PageSize) != 0 {
		return false, fmt.Errorf("OFFRAMP gVisor file fault returned invalid range token=%d offset=%#x pages=%d",
			req.FileToken, req.Offset, req.NumPages)
	}

	provider, err := device.lookupFileToken(req.FileToken)
	var pages []linux.OfframpUserspaceFilePage
	var refs []offrampGvisorFileRangeRef
	if err == nil {
		defer provider.DecRef(ctx)
		pages, refs, err = offrampGvisorTranslateFilePages(
			ctx, provider, req.Offset, req.NumPages, at)
	}
	// Even negative translations must be checked against the Host cookie.
	// This includes tokens released by a concurrent munmap while QUERY was
	// in flight: a stale failure must not SIGBUS a replacement mapping.
	translateErr := err
	defer offrampGvisorReleaseFileRanges(refs)

	req.Phase = linux.OFFRAMP_USERSPACE_FILE_FAULT_COMPLETE
	req.PageSource = linux.OFFRAMP_USERSPACE_FILE_PAGES_HOST_FD
	req.NumPages = uint32(len(pages))
	copy(req.Pages[:], pages)
	errno = hostsyscall.RawSyscallErrno6(
		unix.SYS_IOCTL, uintptr(s.offrampGvisorASFD), uintptr(linux.OFFRAMP_USERSPACE_FILE_FAULT),
		uintptr(unsafe.Pointer(&req)), 0, 0, 0)
	runtime.KeepAlive(pages)
	if errno != 0 {
		switch errno {
		case unix.ENXIO:
			if translateErr != nil {
				return true, &memmap.BusError{Err: translateErr}
			}
			return true, &memmap.BusError{Err: linuxerr.EIO}
		case unix.EALREADY:
			// Retry the access if it faults again, never resubmit this reply.
			return true, nil
		case unix.EAGAIN:
			return false, nil
		default:
			return false, fmt.Errorf("OFFRAMP gVisor file fault complete ioctl: %w", errno)
		}
	}

	// COMPLETE synchronously acquires Host page-cache references. gVisor may
	// drop its temporary memmap.File references when the ioctl returns.
	switch req.Action {
	case linux.OFFRAMP_USERSPACE_FILE_FAULT_RETRY:
		// The mapping changed while Translate was running. The old pages
		// were consumed, not installed. Retry the access (and QUERY if it
		// still faults), never COMPLETE again with these pages.
		return true, nil
	case linux.OFFRAMP_USERSPACE_FILE_FAULT_HANDLED:
		return true, nil
	case linux.OFFRAMP_USERSPACE_FILE_FAULT_GUEST_HANDLE:
		return false, nil
	default:
		return false, fmt.Errorf("OFFRAMP gVisor file fault complete returned unknown action %d", req.Action)
	}
}

// MapPrivateFile implements platform.AddressSpacePrivateFileMapper. gVisor
// validates the Guest file and returns provider tokens; OFFRAMP remains the only
// owner of the resulting VMA.
func (s *subprocess) MapPrivateFile(ctx context.Context, addr hostarch.Addr, length, prot, flags uint64, guestFD int32, offset uint64, provider platform.PrivateFileProvider) (hostarch.Addr, bool, error) {
	if flags&linux.MAP_PRIVATE == 0 || flags&linux.MAP_SHARED != 0 {
		return 0, false, nil
	}

	device := s.offrampGvisorDevice
	if device == nil || !device.fileInvalidation || !s.offrampGvisorActive() {
		return 0, false, nil
	}
	fileToken, inodeToken, err := device.registerFileTokens(provider)
	if err != nil {
		return 0, true, err
	}
	if err := provider.AddMapping(ctx, length, offset, func(r memmap.MappableRange, cows bool) {
		device.invalidateFile(inodeToken, r, cows)
	}); err != nil {
		device.rollbackFileTokens(ctx, fileToken, inodeToken)
		return 0, true, err
	}
	req := linux.OfframpUserspaceMapFile{
		Args: [6]uint64{
			uint64(addr),
			length,
			prot,
			flags,
			uint64(int64(guestFD)),
			offset,
		},
		FileToken:  fileToken,
		InodeToken: inodeToken,
	}
	errno := hostsyscall.RawSyscallErrno6(
		unix.SYS_IOCTL, uintptr(s.offrampGvisorASFD), uintptr(linux.OFFRAMP_USERSPACE_MAP_FILE),
		uintptr(unsafe.Pointer(&req)), 0, 0, 0)
	if errno != 0 {
		if errno == unix.EALREADY {
			// Host owns the tokens, but the mapping result was lost.
			device.notifyReleaseDrain()
		} else {
			device.rollbackFileTokens(ctx, fileToken, inodeToken)
		}
		return 0, true, fmt.Errorf("OFFRAMP gVisor map file ioctl: %w", errno)
	}

	// Core owns the tokens once MAP_FILE reaches it, including GuestHandle
	// and semantic-error results. The release goroutine owns them from here.
	device.notifyReleaseDrain()
	if req.Reserved != 0 {
		return 0, true, fmt.Errorf("OFFRAMP gVisor map file returned reserved data")
	}
	switch req.Action {
	case linux.OFFRAMP_USERSPACE_MAP_GUEST_HANDLE:
		if req.Result != 0 {
			return 0, true, fmt.Errorf("OFFRAMP gVisor map fallback returned result %#x", req.Result)
		}
		return 0, false, nil
	case linux.OFFRAMP_USERSPACE_MAP_HANDLED:
		if req.Result < 0 {
			return 0, true, linuxerr.ErrorFromUnix(unix.Errno(-req.Result))
		}
		return hostarch.Addr(req.Result), true, nil
	default:
		return 0, true, fmt.Errorf("OFFRAMP gVisor map returned unknown action %d", req.Action)
	}
}

func (d *offrampGvisorDeviceState) invalidateFile(inode uint64, r memmap.MappableRange, cows bool) {
	req := linux.OfframpUserspaceFileInvalidate{
		InodeToken: inode,
		Start:      r.Start,
		End:        r.End,
	}
	if cows {
		req.Flags = linux.OFFRAMP_USERSPACE_FILE_INVALIDATE_COW
	}
	for _, phase := range []uint32{linux.OFFRAMP_USERSPACE_FILE_INVALIDATE_BEGIN, linux.OFFRAMP_USERSPACE_FILE_INVALIDATE_END} {
		req.Phase = phase
		errno := hostsyscall.RawSyscallErrno6(
			unix.SYS_IOCTL, uintptr(d.fd), uintptr(linux.OFFRAMP_USERSPACE_FILE_INVALIDATE),
			uintptr(unsafe.Pointer(&req)), 0, 0, 0)
		if errno != 0 {
			// MappingSpace cannot report failure to the filesystem. Continuing
			// would acknowledge invalidation with stale Host mappings.
			panic(fmt.Sprintf("OFFRAMP file invalidation failed: %v", errno))
		}
	}
	d.notifyReleaseDrain()
}

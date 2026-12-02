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

package linux

import "structs"

const (
	OFFRAMP_USERSPACE_IOCTL_TYPE = uint32('H')

	OFFRAMP_USERSPACE_VMAR_START = uint64(0x0000610000000000)
	OFFRAMP_USERSPACE_VMAR_END   = uint64(0x0000620000000000)
)

// OfframpUserspaceInitMM binds a target mm and returns a close-on-exec AS FD.
//
// +marshal
type OfframpUserspaceInitMM struct {
	_              structs.HostLayout
	TargetTGID     int32
	TargetDeviceFD int32
}

// OfframpUserspaceForkIntoMM is struct offramp_userspace_fork_into_mm.
//
// +marshal
type OfframpUserspaceForkIntoMM struct {
	_        structs.HostLayout
	ParentFD int32
	Reserved uint32
}

var (
	OFFRAMP_USERSPACE_INIT_MM      = IOW(OFFRAMP_USERSPACE_IOCTL_TYPE, 0x20, uint32((*OfframpUserspaceInitMM)(nil).SizeBytes()))
	OFFRAMP_USERSPACE_FORK_INTO_MM = IOW(OFFRAMP_USERSPACE_IOCTL_TYPE, 0x21, uint32((*OfframpUserspaceForkIntoMM)(nil).SizeBytes()))
	OFFRAMP_USERSPACE_CLEAR_MM     = IO(OFFRAMP_USERSPACE_IOCTL_TYPE, 0x22)
)

const (
	OFFRAMP_USERSPACE_ACCESS_READ               = uint32(1)
	OFFRAMP_USERSPACE_ACCESS_WRITE              = uint32(2)
	OFFRAMP_USERSPACE_ACCESS_NOFAULT            = uint32(4)
	OFFRAMP_USERSPACE_ACCESS_IGNORE_PERMISSIONS = uint32(8)

	OFFRAMP_USERSPACE_PF_IGNORE_PERMISSIONS = uint64(1) << 63
)

// OfframpUserspaceAccess is struct offramp_userspace_access.
//
// +marshal
type OfframpUserspaceAccess struct {
	_       structs.HostLayout
	Addr    uint64
	UserBuf uint64
	Len     uint64
	Done    uint64
	Result  int32
	Access  uint32
}

var OFFRAMP_USERSPACE_ACCESS = IOWR(OFFRAMP_USERSPACE_IOCTL_TYPE, 0x05, uint32((*OfframpUserspaceAccess)(nil).SizeBytes()))

const (
	OFFRAMP_USERSPACE_ATOMIC_U32_LOAD    = uint32(0)
	OFFRAMP_USERSPACE_ATOMIC_U32_SWAP    = uint32(1)
	OFFRAMP_USERSPACE_ATOMIC_U32_CMPXCHG = uint32(2)
	OFFRAMP_USERSPACE_ATOMIC_U32_ADD     = uint32(3)
	OFFRAMP_USERSPACE_ATOMIC_U32_OR      = uint32(4)
	OFFRAMP_USERSPACE_ATOMIC_U32_AND     = uint32(5)
	OFFRAMP_USERSPACE_ATOMIC_U32_XOR     = uint32(6)

	OFFRAMP_USERSPACE_ATOMIC_U32_NOFAULT = uint32(1)
)

// OfframpUserspaceAtomicU32 is struct offramp_userspace_atomic_u32.
//
// +marshal
type OfframpUserspaceAtomicU32 struct {
	_        structs.HostLayout
	Addr     uint64
	Op       uint32
	Old      uint32
	New      uint32
	Value    uint32
	Flags    uint32
	Reserved uint32
}

var OFFRAMP_USERSPACE_ATOMIC_U32 = IOWR(OFFRAMP_USERSPACE_IOCTL_TYPE, 0x06, uint32((*OfframpUserspaceAtomicU32)(nil).SizeBytes()))

// OfframpUserspaceFutexKey is struct offramp_userspace_futex_key.
//
// +marshal
type OfframpUserspaceFutexKey struct {
	_        structs.HostLayout
	Addr     uint64
	Access   uint32
	Reserved uint32
	Key      int64
}

var (
	OFFRAMP_USERSPACE_ENABLE_SHARED = IO(OFFRAMP_USERSPACE_IOCTL_TYPE, 0x0f)
	OFFRAMP_USERSPACE_FUTEX_KEY     = IOWR(OFFRAMP_USERSPACE_IOCTL_TYPE, 0x10, uint32((*OfframpUserspaceFutexKey)(nil).SizeBytes()))
)

// OfframpUserspaceProbeUser is struct offramp_userspace_probe_user.
//
// +marshal
type OfframpUserspaceProbeUser struct {
	_      structs.HostLayout
	Addr   uint64
	Len    uint64
	Done   uint64
	Result int32
	Access uint32
}

var OFFRAMP_USERSPACE_PROBE_USER = IOWR(OFFRAMP_USERSPACE_IOCTL_TYPE, 0x07, uint32((*OfframpUserspaceProbeUser)(nil).SizeBytes()))

const (
	OFFRAMP_USERSPACE_RING_ENTRIES           = 8
	OFFRAMP_USERSPACE_RING_DESCRIPTOR_OFFSET = 0
	OFFRAMP_USERSPACE_RING_DESCRIPTOR_SIZE   = 64
	OFFRAMP_USERSPACE_RING_DATA_OFFSET       = 4096
	OFFRAMP_USERSPACE_RING_DATA_STRIDE       = 64 * 1024
	OFFRAMP_USERSPACE_RING_MAX_BYTES         = OFFRAMP_USERSPACE_RING_ENTRIES * OFFRAMP_USERSPACE_RING_DATA_STRIDE
	OFFRAMP_USERSPACE_RING_MMAP_SIZE         = OFFRAMP_USERSPACE_RING_DATA_OFFSET + OFFRAMP_USERSPACE_RING_MAX_BYTES

	OFFRAMP_USERSPACE_RING_OP_READ  = uint16(OFFRAMP_USERSPACE_ACCESS_READ)
	OFFRAMP_USERSPACE_RING_OP_WRITE = uint16(OFFRAMP_USERSPACE_ACCESS_WRITE)
)

// OfframpUserspaceRingDescriptor is struct offramp_userspace_ring_descriptor.
//
// +marshal
type OfframpUserspaceRingDescriptor struct {
	_        structs.HostLayout
	Addr     uint64
	Len      uint32
	Op       uint16
	Flags    uint16
	Done     uint32
	Result   int32
	Reserved [5]uint64
}

// OfframpUserspaceRingSetup is struct offramp_userspace_ring_setup.
//
// +marshal
type OfframpUserspaceRingSetup struct {
	_          structs.HostLayout
	RingID     uint64
	MmapOffset uint64
}

// OfframpUserspaceRingEnter is struct offramp_userspace_ring_enter.
//
// +marshal
type OfframpUserspaceRingEnter struct {
	_        structs.HostLayout
	RingID   uint64
	Count    uint32
	Reserved uint32
}

var (
	OFFRAMP_USERSPACE_SETUP_RING = IOR(OFFRAMP_USERSPACE_IOCTL_TYPE, 0x08, uint32((*OfframpUserspaceRingSetup)(nil).SizeBytes()))
	OFFRAMP_USERSPACE_ENTER_RING = IOW(OFFRAMP_USERSPACE_IOCTL_TYPE, 0x09, uint32((*OfframpUserspaceRingEnter)(nil).SizeBytes()))
)

const (
	OFFRAMP_USERSPACE_MAP_GUEST_HANDLE = uint32(0)
	OFFRAMP_USERSPACE_MAP_HANDLED      = uint32(1)
)

// OfframpUserspaceMapFile is struct offramp_userspace_map_file.
// A zero ioctl return or EALREADY transfers both tokens to Host, including
// fallback and mapping errors. EALREADY leaves the mapping result unavailable;
// callers must neither roll back the tokens nor resubmit the request.
//
// +marshal
type OfframpUserspaceMapFile struct {
	_          structs.HostLayout
	Args       [6]uint64
	FileToken  uint64
	InodeToken uint64
	Result     int64
	Action     uint32
	Reserved   uint32
}

var OFFRAMP_USERSPACE_MAP_FILE = IOWR(OFFRAMP_USERSPACE_IOCTL_TYPE, 0x0a, uint32((*OfframpUserspaceMapFile)(nil).SizeBytes()))

const (
	OFFRAMP_USERSPACE_FILE_FAULT_MAX_PAGES = 16

	OFFRAMP_USERSPACE_FILE_FAULT_QUERY    = uint32(0)
	OFFRAMP_USERSPACE_FILE_FAULT_COMPLETE = uint32(1)

	OFFRAMP_USERSPACE_FILE_FAULT_GUEST_HANDLE  = uint32(0)
	OFFRAMP_USERSPACE_FILE_FAULT_HANDLED       = uint32(1)
	OFFRAMP_USERSPACE_FILE_FAULT_GET_FILE_PAGE = uint32(2)
	OFFRAMP_USERSPACE_FILE_FAULT_RETRY         = uint32(3)

	OFFRAMP_USERSPACE_FILE_PAGES_GUEST   = uint32(0)
	OFFRAMP_USERSPACE_FILE_PAGES_HOST_FD = uint32(1)
)

// OfframpUserspaceFilePage is struct offramp_userspace_file_page.
//
// +marshal
type OfframpUserspaceFilePage struct {
	_          structs.HostLayout
	HostFD     int64
	HostOffset uint64
}

// OfframpUserspaceFileFault is struct offramp_userspace_file_fault.
// COMPLETE transfers supplied page tokens on success or EALREADY (output copy
// or post-transfer Guest failure). Other ioctl errors leave them with the caller.
//
// +marshal
type OfframpUserspaceFileFault struct {
	_              structs.HostLayout
	Addr           uint64
	ErrorCode      uint64
	FileToken      uint64
	Offset         uint64
	NumPages       uint32
	Phase          uint32
	Action         uint32
	PageSource     uint32
	Pages          [OFFRAMP_USERSPACE_FILE_FAULT_MAX_PAGES]OfframpUserspaceFilePage
	CookieInstance uint64
	CookieSequence uint64
}

var OFFRAMP_USERSPACE_FILE_FAULT = IOWR(OFFRAMP_USERSPACE_IOCTL_TYPE, 0x0b, uint32((*OfframpUserspaceFileFault)(nil).SizeBytes()))

const (
	OFFRAMP_USERSPACE_FILE_INVALIDATE_BEGIN  = uint32(0)
	OFFRAMP_USERSPACE_FILE_INVALIDATE_END    = uint32(1)
	OFFRAMP_USERSPACE_FILE_INVALIDATE_ENABLE = uint32(2)
	OFFRAMP_USERSPACE_FILE_INVALIDATE_COW    = uint32(1)
)

// OfframpUserspaceFileInvalidate is struct offramp_userspace_file_invalidate.
//
// +marshal
type OfframpUserspaceFileInvalidate struct {
	_          structs.HostLayout
	InodeToken uint64
	Start      uint64
	End        uint64
	Ticket     uint64
	Phase      uint32
	Flags      uint32
}

var OFFRAMP_USERSPACE_FILE_INVALIDATE = IOWR(OFFRAMP_USERSPACE_IOCTL_TYPE, 0x11, uint32((*OfframpUserspaceFileInvalidate)(nil).SizeBytes()))

const (
	OFFRAMP_USERSPACE_RELEASE_PAGE  = uint32(1)
	OFFRAMP_USERSPACE_RELEASE_FILE  = uint32(2)
	OFFRAMP_USERSPACE_RELEASE_INODE = uint32(3)

	OFFRAMP_USERSPACE_RELEASE_RING_ENTRIES = 64
	OFFRAMP_USERSPACE_RELEASE_QUEUE_STRIDE = 2048
)

// OfframpUserspaceReleaseRecord is struct offramp_userspace_release_record.
//
// +marshal
type OfframpUserspaceReleaseRecord struct {
	_        structs.HostLayout
	Token    uint64
	Count    uint64
	Type     uint32
	Reserved uint32
}

// OfframpUserspaceReleaseRing is struct offramp_userspace_release_ring.
//
// +marshal
type OfframpUserspaceReleaseRing struct {
	_            structs.HostLayout
	Head         uint32
	HeadReserved [15]uint32
	Tail         uint32
	TailReserved [15]uint32
	Records      [OFFRAMP_USERSPACE_RELEASE_RING_ENTRIES]OfframpUserspaceReleaseRecord
}

// OfframpUserspaceReleaseSetup is struct offramp_userspace_release_setup.
//
// +marshal
type OfframpUserspaceReleaseSetup struct {
	_           structs.HostLayout
	MmapOffset  uint64
	MmapSize    uint64
	QueueCount  uint32
	QueueStride uint32
}

var OFFRAMP_USERSPACE_SETUP_RELEASES = IOR(OFFRAMP_USERSPACE_IOCTL_TYPE, 0x0c, uint32((*OfframpUserspaceReleaseSetup)(nil).SizeBytes()))

const (
	OFFRAMP_USERSPACE_HOT_ALIAS_SLOTS         = 1024
	OFFRAMP_USERSPACE_HOT_ALIAS_LANE_SIZE     = 2 * 1024 * 1024
	OFFRAMP_USERSPACE_HOT_ALIAS_PAGES         = 512
	OFFRAMP_USERSPACE_HOT_ALIAS_BITMAP_WORDS  = OFFRAMP_USERSPACE_HOT_ALIAS_PAGES / 64
	OFFRAMP_USERSPACE_HOT_ALIAS_PROTOCOL      = 6
	OFFRAMP_USERSPACE_HOT_ALIAS_MMAP_OFFSET   = OFFRAMP_USERSPACE_HOT_ALIAS_PROTOCOL * 4096
	OFFRAMP_USERSPACE_HOT_ALIAS_READER_SHARDS = 16
	OFFRAMP_USERSPACE_HOT_ALIAS_READER_OFFSET = 20 * 4096
	OFFRAMP_USERSPACE_HOT_ALIAS_META_SIZE     = 52 * 4096
	OFFRAMP_USERSPACE_HOT_ALIAS_DATA_OFFSET   = OFFRAMP_USERSPACE_HOT_ALIAS_LANE_SIZE
	OFFRAMP_USERSPACE_HOT_ALIAS_MMAP_SIZE     = OFFRAMP_USERSPACE_HOT_ALIAS_DATA_OFFSET + OFFRAMP_USERSPACE_HOT_ALIAS_SLOTS*OFFRAMP_USERSPACE_HOT_ALIAS_LANE_SIZE
)

// OfframpUserspaceHotAliasDescriptor is a Host-published generational lane snapshot.
type OfframpUserspaceHotAliasDescriptor struct {
	PageBase   uint64
	Present    [OFFRAMP_USERSPACE_HOT_ALIAS_BITMAP_WORDS]uint64
	Access     uint32
	Generation uint32
}

// OfframpUserspaceHotAliasReader contains the generation held by one reader.
type OfframpUserspaceHotAliasReader struct {
	State uint64
}

// OfframpUserspaceHotAliasResolve is struct offramp_userspace_hot_alias_resolve.
//
// +marshal
type OfframpUserspaceHotAliasResolve struct {
	_         structs.HostLayout
	Addr      uint64
	FaultAddr uint64
	Slot      uint32
	Access    uint32
	Result    int32
	Len       uint32
}

// Former SETUP_HOT_ALIAS ioctl number 0x0d is reserved and rejected.
var OFFRAMP_USERSPACE_RESOLVE_HOT_ALIAS = IOWR(OFFRAMP_USERSPACE_IOCTL_TYPE, 0x0e, uint32((*OfframpUserspaceHotAliasResolve)(nil).SizeBytes()))

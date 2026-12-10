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
	SAMO_USERSPACE_IOCTL_TYPE = uint32('H')

	SAMO_USERSPACE_VMAR_START = uint64(0x0000610000000000)
	SAMO_USERSPACE_VMAR_END   = uint64(0x0000620000000000)
)

// SamoUserspaceInitMM binds a target mm and returns a close-on-exec AS FD.
//
// +marshal
type SamoUserspaceInitMM struct {
	_              structs.HostLayout
	TargetTGID     int32
	TargetDeviceFD int32
}

// SamoUserspaceForkIntoMM is struct samo_userspace_fork_into_mm.
//
// +marshal
type SamoUserspaceForkIntoMM struct {
	_        structs.HostLayout
	ParentFD int32
	Reserved uint32
}

var (
	SAMO_USERSPACE_INIT_MM      = IOW(SAMO_USERSPACE_IOCTL_TYPE, 0x20, uint32((*SamoUserspaceInitMM)(nil).SizeBytes()))
	SAMO_USERSPACE_FORK_INTO_MM = IOW(SAMO_USERSPACE_IOCTL_TYPE, 0x21, uint32((*SamoUserspaceForkIntoMM)(nil).SizeBytes()))
	SAMO_USERSPACE_CLEAR_MM     = IO(SAMO_USERSPACE_IOCTL_TYPE, 0x22)
)

const (
	SAMO_USERSPACE_ACCESS_READ               = uint32(1)
	SAMO_USERSPACE_ACCESS_WRITE              = uint32(2)
	SAMO_USERSPACE_ACCESS_NOFAULT            = uint32(4)
	SAMO_USERSPACE_ACCESS_IGNORE_PERMISSIONS = uint32(8)

	SAMO_USERSPACE_PF_IGNORE_PERMISSIONS = uint64(1) << 63
)

// SamoUserspaceAccess is struct samo_userspace_access.
//
// +marshal
type SamoUserspaceAccess struct {
	_       structs.HostLayout
	Addr    uint64
	UserBuf uint64
	Len     uint64
	Done    uint64
	Result  int32
	Access  uint32
}

var SAMO_USERSPACE_ACCESS = IOWR(SAMO_USERSPACE_IOCTL_TYPE, 0x05, uint32((*SamoUserspaceAccess)(nil).SizeBytes()))

const (
	SAMO_USERSPACE_ATOMIC_U32_LOAD    = uint32(0)
	SAMO_USERSPACE_ATOMIC_U32_SWAP    = uint32(1)
	SAMO_USERSPACE_ATOMIC_U32_CMPXCHG = uint32(2)
	SAMO_USERSPACE_ATOMIC_U32_ADD     = uint32(3)
	SAMO_USERSPACE_ATOMIC_U32_OR      = uint32(4)
	SAMO_USERSPACE_ATOMIC_U32_AND     = uint32(5)
	SAMO_USERSPACE_ATOMIC_U32_XOR     = uint32(6)

	SAMO_USERSPACE_ATOMIC_U32_NOFAULT = uint32(1)
)

// SamoUserspaceAtomicU32 is struct samo_userspace_atomic_u32.
//
// +marshal
type SamoUserspaceAtomicU32 struct {
	_        structs.HostLayout
	Addr     uint64
	Op       uint32
	Old      uint32
	New      uint32
	Value    uint32
	Flags    uint32
	Reserved uint32
}

var SAMO_USERSPACE_ATOMIC_U32 = IOWR(SAMO_USERSPACE_IOCTL_TYPE, 0x06, uint32((*SamoUserspaceAtomicU32)(nil).SizeBytes()))

// SamoUserspaceFutexKey is struct samo_userspace_futex_key.
//
// +marshal
type SamoUserspaceFutexKey struct {
	_        structs.HostLayout
	Addr     uint64
	Access   uint32
	Reserved uint32
	Key      int64
}

var (
	SAMO_USERSPACE_ENABLE_SHARED = IO(SAMO_USERSPACE_IOCTL_TYPE, 0x0f)
	SAMO_USERSPACE_FUTEX_KEY     = IOWR(SAMO_USERSPACE_IOCTL_TYPE, 0x10, uint32((*SamoUserspaceFutexKey)(nil).SizeBytes()))
)

// SamoUserspaceProbeUser is struct samo_userspace_probe_user.
//
// +marshal
type SamoUserspaceProbeUser struct {
	_      structs.HostLayout
	Addr   uint64
	Len    uint64
	Done   uint64
	Result int32
	Access uint32
}

var SAMO_USERSPACE_PROBE_USER = IOWR(SAMO_USERSPACE_IOCTL_TYPE, 0x07, uint32((*SamoUserspaceProbeUser)(nil).SizeBytes()))

const (
	SAMO_USERSPACE_RING_ENTRIES           = 8
	SAMO_USERSPACE_RING_DESCRIPTOR_OFFSET = 0
	SAMO_USERSPACE_RING_DESCRIPTOR_SIZE   = 64
	SAMO_USERSPACE_RING_DATA_OFFSET       = 4096
	SAMO_USERSPACE_RING_DATA_STRIDE       = 64 * 1024
	SAMO_USERSPACE_RING_MAX_BYTES         = SAMO_USERSPACE_RING_ENTRIES * SAMO_USERSPACE_RING_DATA_STRIDE
	SAMO_USERSPACE_RING_MMAP_SIZE         = SAMO_USERSPACE_RING_DATA_OFFSET + SAMO_USERSPACE_RING_MAX_BYTES

	SAMO_USERSPACE_RING_OP_READ  = uint16(SAMO_USERSPACE_ACCESS_READ)
	SAMO_USERSPACE_RING_OP_WRITE = uint16(SAMO_USERSPACE_ACCESS_WRITE)
)

// SamoUserspaceRingDescriptor is struct samo_userspace_ring_descriptor.
//
// +marshal
type SamoUserspaceRingDescriptor struct {
	_        structs.HostLayout
	Addr     uint64
	Len      uint32
	Op       uint16
	Flags    uint16
	Done     uint32
	Result   int32
	Reserved [5]uint64
}

// SamoUserspaceRingSetup is struct samo_userspace_ring_setup.
//
// +marshal
type SamoUserspaceRingSetup struct {
	_          structs.HostLayout
	RingID     uint64
	MmapOffset uint64
}

// SamoUserspaceRingEnter is struct samo_userspace_ring_enter.
//
// +marshal
type SamoUserspaceRingEnter struct {
	_        structs.HostLayout
	RingID   uint64
	Count    uint32
	Reserved uint32
}

var (
	SAMO_USERSPACE_SETUP_RING = IOR(SAMO_USERSPACE_IOCTL_TYPE, 0x08, uint32((*SamoUserspaceRingSetup)(nil).SizeBytes()))
	SAMO_USERSPACE_ENTER_RING = IOW(SAMO_USERSPACE_IOCTL_TYPE, 0x09, uint32((*SamoUserspaceRingEnter)(nil).SizeBytes()))
)

const (
	SAMO_USERSPACE_MAP_GUEST_HANDLE = uint32(0)
	SAMO_USERSPACE_MAP_HANDLED      = uint32(1)
)

// SamoUserspaceMapFile is struct samo_userspace_map_file.
// A zero ioctl return or EALREADY transfers both tokens to Host, including
// fallback and mapping errors. EALREADY leaves the mapping result unavailable;
// callers must neither roll back the tokens nor resubmit the request.
//
// +marshal
type SamoUserspaceMapFile struct {
	_          structs.HostLayout
	Args       [6]uint64
	FileToken  uint64
	InodeToken uint64
	Result     int64
	Action     uint32
	Reserved   uint32
}

var SAMO_USERSPACE_MAP_FILE = IOWR(SAMO_USERSPACE_IOCTL_TYPE, 0x0a, uint32((*SamoUserspaceMapFile)(nil).SizeBytes()))

const (
	SAMO_USERSPACE_FILE_FAULT_MAX_PAGES = 16

	SAMO_USERSPACE_FILE_FAULT_QUERY    = uint32(0)
	SAMO_USERSPACE_FILE_FAULT_COMPLETE = uint32(1)

	SAMO_USERSPACE_FILE_FAULT_GUEST_HANDLE  = uint32(0)
	SAMO_USERSPACE_FILE_FAULT_HANDLED       = uint32(1)
	SAMO_USERSPACE_FILE_FAULT_GET_FILE_PAGE = uint32(2)
	SAMO_USERSPACE_FILE_FAULT_RETRY         = uint32(3)

	SAMO_USERSPACE_FILE_PAGES_GUEST   = uint32(0)
	SAMO_USERSPACE_FILE_PAGES_HOST_FD = uint32(1)
)

// SamoUserspaceFilePage is struct samo_userspace_file_page.
//
// +marshal
type SamoUserspaceFilePage struct {
	_          structs.HostLayout
	HostFD     int64
	HostOffset uint64
}

// SamoUserspaceFileFault is struct samo_userspace_file_fault.
// COMPLETE transfers supplied page tokens on success or EALREADY (output copy
// or post-transfer Guest failure). Other ioctl errors leave them with the caller.
//
// +marshal
type SamoUserspaceFileFault struct {
	_              structs.HostLayout
	Addr           uint64
	ErrorCode      uint64
	FileToken      uint64
	Offset         uint64
	NumPages       uint32
	Phase          uint32
	Action         uint32
	PageSource     uint32
	Pages          [SAMO_USERSPACE_FILE_FAULT_MAX_PAGES]SamoUserspaceFilePage
	CookieInstance uint64
	CookieSequence uint64
}

var SAMO_USERSPACE_FILE_FAULT = IOWR(SAMO_USERSPACE_IOCTL_TYPE, 0x0b, uint32((*SamoUserspaceFileFault)(nil).SizeBytes()))

const (
	SAMO_USERSPACE_FILE_INVALIDATE_BEGIN  = uint32(0)
	SAMO_USERSPACE_FILE_INVALIDATE_END    = uint32(1)
	SAMO_USERSPACE_FILE_INVALIDATE_ENABLE = uint32(2)
	SAMO_USERSPACE_FILE_INVALIDATE_COW    = uint32(1)
)

// SamoUserspaceFileInvalidate is struct samo_userspace_file_invalidate.
//
// +marshal
type SamoUserspaceFileInvalidate struct {
	_          structs.HostLayout
	InodeToken uint64
	Start      uint64
	End        uint64
	Ticket     uint64
	Phase      uint32
	Flags      uint32
}

var SAMO_USERSPACE_FILE_INVALIDATE = IOWR(SAMO_USERSPACE_IOCTL_TYPE, 0x11, uint32((*SamoUserspaceFileInvalidate)(nil).SizeBytes()))

const (
	SAMO_USERSPACE_RELEASE_PAGE  = uint32(1)
	SAMO_USERSPACE_RELEASE_FILE  = uint32(2)
	SAMO_USERSPACE_RELEASE_INODE = uint32(3)

	SAMO_USERSPACE_RELEASE_RING_ENTRIES = 64
	SAMO_USERSPACE_RELEASE_QUEUE_STRIDE = 2048
)

// SamoUserspaceReleaseRecord is struct samo_userspace_release_record.
//
// +marshal
type SamoUserspaceReleaseRecord struct {
	_        structs.HostLayout
	Token    uint64
	Count    uint64
	Type     uint32
	Reserved uint32
}

// SamoUserspaceReleaseRing is struct samo_userspace_release_ring.
//
// +marshal
type SamoUserspaceReleaseRing struct {
	_            structs.HostLayout
	Head         uint32
	HeadReserved [15]uint32
	Tail         uint32
	TailReserved [15]uint32
	Records      [SAMO_USERSPACE_RELEASE_RING_ENTRIES]SamoUserspaceReleaseRecord
}

// SamoUserspaceReleaseSetup is struct samo_userspace_release_setup.
//
// +marshal
type SamoUserspaceReleaseSetup struct {
	_           structs.HostLayout
	MmapOffset  uint64
	MmapSize    uint64
	QueueCount  uint32
	QueueStride uint32
}

var SAMO_USERSPACE_SETUP_RELEASES = IOR(SAMO_USERSPACE_IOCTL_TYPE, 0x0c, uint32((*SamoUserspaceReleaseSetup)(nil).SizeBytes()))

const (
	SAMO_USERSPACE_HOT_ALIAS_SLOTS         = 1024
	SAMO_USERSPACE_HOT_ALIAS_LANE_SIZE     = 2 * 1024 * 1024
	SAMO_USERSPACE_HOT_ALIAS_PAGES         = 512
	SAMO_USERSPACE_HOT_ALIAS_BITMAP_WORDS  = SAMO_USERSPACE_HOT_ALIAS_PAGES / 64
	SAMO_USERSPACE_HOT_ALIAS_PROTOCOL      = 6
	SAMO_USERSPACE_HOT_ALIAS_MMAP_OFFSET   = SAMO_USERSPACE_HOT_ALIAS_PROTOCOL * 4096
	SAMO_USERSPACE_HOT_ALIAS_READER_SHARDS = 16
	SAMO_USERSPACE_HOT_ALIAS_READER_OFFSET = 20 * 4096
	SAMO_USERSPACE_HOT_ALIAS_META_SIZE     = 52 * 4096
	SAMO_USERSPACE_HOT_ALIAS_DATA_OFFSET   = SAMO_USERSPACE_HOT_ALIAS_LANE_SIZE
	SAMO_USERSPACE_HOT_ALIAS_MMAP_SIZE     = SAMO_USERSPACE_HOT_ALIAS_DATA_OFFSET + SAMO_USERSPACE_HOT_ALIAS_SLOTS*SAMO_USERSPACE_HOT_ALIAS_LANE_SIZE
)

// SamoUserspaceHotAliasDescriptor is a Host-published generational lane snapshot.
type SamoUserspaceHotAliasDescriptor struct {
	PageBase   uint64
	Present    [SAMO_USERSPACE_HOT_ALIAS_BITMAP_WORDS]uint64
	Access     uint32
	Generation uint32
}

// SamoUserspaceHotAliasReader contains the generation held by one reader.
type SamoUserspaceHotAliasReader struct {
	State uint64
}

// SamoUserspaceHotAliasResolve is struct samo_userspace_hot_alias_resolve.
//
// +marshal
type SamoUserspaceHotAliasResolve struct {
	_         structs.HostLayout
	Addr      uint64
	FaultAddr uint64
	Slot      uint32
	Access    uint32
	Result    int32
	Len       uint32
}

// Former SETUP_HOT_ALIAS ioctl number 0x0d is reserved and rejected.
var SAMO_USERSPACE_RESOLVE_HOT_ALIAS = IOWR(SAMO_USERSPACE_IOCTL_TYPE, 0x0e, uint32((*SamoUserspaceHotAliasResolve)(nil).SizeBytes()))

//go:build windows

package ebpf

import (
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modFwpuclnt              = windows.NewLazySystemDLL("fwpuclnt.dll")
	procFwpmEngineOpen0      = modFwpuclnt.NewProc("FwpmEngineOpen0")
	procFwpmEngineClose0     = modFwpuclnt.NewProc("FwpmEngineClose0")
	procFwpmSubLayerAdd0     = modFwpuclnt.NewProc("FwpmSubLayerAdd0")
	procFwpmSubLayerDelete0  = modFwpuclnt.NewProc("FwpmSubLayerDeleteByKey0")
	procFwpmFilterAdd0       = modFwpuclnt.NewProc("FwpmFilterAdd0")
	procFwpmFilterDeleteById = modFwpuclnt.NewProc("FwpmFilterDeleteById0")
)

const (
	rpcCAuthnDefault       = 0xffffffff
	fwpmSessionFlagDynamic = 0x00000001

	fwpActionBlock  = 0x00001001
	fwpActionPermit = 0x00001002

	fwpMatchEqual   = 0
	fwpUint8        = 1
	fwpV4AddrMask   = 14
	fwpEmpty        = 0
)

// Well-known WFP layer and condition GUIDs (Windows SDK fwpmu.h / fwpmtypes.h).
var (
	fwpmLayerALEAuthConnectV4    = windows.GUID{Data1: 0xc38d57d1, Data2: 0x05a7, Data3: 0x4c33, Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82}}
	fwpmLayerALEAuthRecvAcceptV4 = windows.GUID{Data1: 0xe1cd9fe7, Data2: 0xf4b5, Data3: 0x4273, Data4: [8]byte{0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50}}

	fwpmConditionIPRemoteAddress = windows.GUID{Data1: 0xb235ae9a, Data2: 0x1d64, Data3: 0x49b8, Data4: [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45}}
	fwpmConditionIPLocalAddress  = windows.GUID{Data1: 0xd9ee00de, Data2: 0xc1ef, Data3: 0x4617, Data4: [8]byte{0xbf, 0xe3, 0xff, 0xd8, 0xf5, 0xa0, 0x89, 0x57}}
	fwpmConditionIPProtocol      = windows.GUID{Data1: 0x3971ef2b, Data2: 0x623e, Data3: 0x4f9a, Data4: [8]byte{0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7}}

	homeSnitchSublayerGUID = windows.GUID{Data1: 0x8a4d2c10, Data2: 0x5e71, Data3: 0x4b93, Data4: [8]byte{0x9a, 0x12, 0x48, 0x73, 0x53, 0x4e, 0x54, 0x01}}
)

type fwpmDisplayData0 struct {
	Name        *uint16
	Description *uint16
}

type fwpmSession0 struct {
	SessionKey           windows.GUID
	DisplayData          fwpmDisplayData0
	Flags                uint32
	TxnWaitTimeoutInMSec uint32
	ProcessID            uint32
	_                    uint32
	SID                  uintptr
	Username             *uint16
	KernelMode           int32
	_                    uint32
}

type fwpByteBlob struct {
	Size uint32
	_    uint32
	Data *byte
}

type fwpmSublayer0 struct {
	SubLayerKey  windows.GUID
	DisplayData  fwpmDisplayData0
	Flags        uint16
	_            uint16
	_            uint32
	ProviderKey  *windows.GUID
	ProviderData fwpByteBlob
	Weight       uint16
	_            [6]byte
}

type fwpValue0 struct {
	Type  uint32
	_     uint32
	Value uint64
}

type fwpV4AddrAndMask struct {
	Addr uint32
	Mask uint32
}

type fwpmFilterCondition0 struct {
	FieldKey       windows.GUID
	MatchType      uint32
	ConditionValue fwpValue0
}

type fwpmAction0 struct {
	Type       uint32
	FilterType windows.GUID
}

type fwpmFilter0 struct {
	FilterKey           windows.GUID
	DisplayData         fwpmDisplayData0
	Flags               uint32
	_                   uint32
	ProviderKey         *windows.GUID
	ProviderData        fwpByteBlob
	LayerKey            windows.GUID
	SubLayerKey         windows.GUID
	Weight              fwpValue0
	NumFilterConditions uint32
	_                   uint32
	FilterCondition     *fwpmFilterCondition0
	Action              fwpmAction0
	Context             uint64
	Reserved            uintptr
	FilterID            uint64
	EffectiveWeight     fwpValue0
}

type wfpEngine struct {
	mu      sync.Mutex
	handle  uintptr
	filters map[string][]uint64 // device IP -> active WFP filter IDs
	closed  bool
}

// openWFPDynamic opens a dynamic Windows Filtering Platform session.
// Because FWPM_SESSION_FLAG_DYNAMIC is set, Windows kernel automatically drops
// all HomeSnitch filters if the process terminates unexpectedly.
func openWFPDynamic() (*wfpEngine, error) {
	if err := modFwpuclnt.Load(); err != nil {
		return nil, err
	}
	name, _ := windows.UTF16PtrFromString("HomeSnitch Guard")
	desc, _ := windows.UTF16PtrFromString("HomeSnitch dynamic fail-safe packet enforcement")
	sess := fwpmSession0{
		DisplayData: fwpmDisplayData0{Name: name, Description: desc},
		Flags:       fwpmSessionFlagDynamic,
	}
	var handle uintptr
	r1, _, _ := procFwpmEngineOpen0.Call(
		0,
		rpcCAuthnDefault,
		0,
		uintptr(unsafe.Pointer(&sess)),
		uintptr(unsafe.Pointer(&handle)),
	)
	if r1 != 0 || handle == 0 {
		return nil, fmt.Errorf("FwpmEngineOpen0 failed: 0x%x", uint32(r1))
	}

	sub := fwpmSublayer0{
		SubLayerKey: homeSnitchSublayerGUID,
		DisplayData: fwpmDisplayData0{Name: name, Description: desc},
		Weight:      0x4000,
	}
	r2, _, _ := procFwpmSubLayerAdd0.Call(handle, uintptr(unsafe.Pointer(&sub)), 0)
	// FWP_E_ALREADY_EXISTS = 0x80320009
	if r2 != 0 && uint32(r2) != 0x80320009 {
		procFwpmEngineClose0.Call(handle)
		return nil, fmt.Errorf("FwpmSubLayerAdd0 failed: 0x%x", uint32(r2))
	}
	return &wfpEngine{
		handle:  handle,
		filters: map[string][]uint64{},
	}, nil
}

func (w *wfpEngine) setPolicy(ipStr string, flags uint32) error {
	ip := net.ParseIP(ipStr).To4()
	if ip == nil {
		return fmt.Errorf("invalid IPv4 %q", ipStr)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || w.handle == 0 {
		return nil
	}
	w.deleteLocked(ipStr)

	dropAll := flags&1 != 0
	dropWAN := flags&2 != 0
	if !dropAll && !dropWAN {
		return nil
	}

	addrHost := binary.BigEndian.Uint32(ip)
	var added []uint64
	addForLayer := func(layer, condField windows.GUID, action uint32, ipVal, mask uint32, weight uint8) error {
		v4 := fwpV4AddrAndMask{Addr: ipVal, Mask: mask}
		cond := fwpmFilterCondition0{
			FieldKey:  condField,
			MatchType: fwpMatchEqual,
			ConditionValue: fwpValue0{
				Type:  fwpV4AddrMask,
				Value: uint64(uintptr(unsafe.Pointer(&v4))),
			},
		}
		name, _ := windows.UTF16PtrFromString("HomeSnitch Policy " + ipStr)
		flt := fwpmFilter0{
			DisplayData:         fwpmDisplayData0{Name: name},
			LayerKey:            layer,
			SubLayerKey:         homeSnitchSublayerGUID,
			Weight:              fwpValue0{Type: fwpUint8, Value: uint64(weight)},
			NumFilterConditions: 1,
			FilterCondition:     &cond,
			Action:              fwpmAction0{Type: action},
		}
		var id uint64
		r1, _, _ := procFwpmFilterAdd0.Call(
			w.handle,
			uintptr(unsafe.Pointer(&flt)),
			0,
			uintptr(unsafe.Pointer(&id)),
		)
		if r1 != 0 {
			return fmt.Errorf("FwpmFilterAdd0: 0x%x", uint32(r1))
		}
		added = append(added, id)
		return nil
	}

	// Permit RFC1918 destinations at higher weight when only WAN is blocked.
	if dropWAN && !dropAll {
		rfc1918 := [][2]uint32{
			{0x0A000000, 0xFF000000}, // 10.0.0.0/8
			{0xAC100000, 0xFFF00000}, // 172.16.0.0/12
			{0xC0A80000, 0xFFFF0000}, // 192.168.0.0/16
		}
		for _, n := range rfc1918 {
			if err := addForLayer(fwpmLayerALEAuthConnectV4, fwpmConditionIPRemoteAddress, fwpActionPermit, n[0], n[1], 10); err != nil {
				w.deleteIDsLocked(added)
				return err
			}
			if err := addForLayer(fwpmLayerALEAuthRecvAcceptV4, fwpmConditionIPRemoteAddress, fwpActionPermit, n[0], n[1], 10); err != nil {
				w.deleteIDsLocked(added)
				return err
			}
		}
	}

	// Block remote connections to/from target device IP (and local address match
	// when running directly on the guarded endpoint).
	for _, spec := range []struct {
		layer windows.GUID
		field windows.GUID
	}{
		{fwpmLayerALEAuthConnectV4, fwpmConditionIPRemoteAddress},
		{fwpmLayerALEAuthRecvAcceptV4, fwpmConditionIPRemoteAddress},
		{fwpmLayerALEAuthConnectV4, fwpmConditionIPLocalAddress},
	} {
		if err := addForLayer(spec.layer, spec.field, fwpActionBlock, addrHost, 0xFFFFFFFF, 5); err != nil {
			w.deleteIDsLocked(added)
			return err
		}
	}
	w.filters[ipStr] = added
	return nil
}

func (w *wfpEngine) deleteIDsLocked(ids []uint64) {
	for _, id := range ids {
		if id != 0 {
			procFwpmFilterDeleteById.Call(w.handle, uintptr(id))
		}
	}
}

func (w *wfpEngine) deleteLocked(ipStr string) {
	if ids, ok := w.filters[ipStr]; ok {
		w.deleteIDsLocked(ids)
		delete(w.filters, ipStr)
	}
}

func (w *wfpEngine) close() error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true
	for ip := range w.filters {
		w.deleteLocked(ip)
	}
	if w.handle != 0 {
		procFwpmSubLayerDelete0.Call(w.handle, uintptr(unsafe.Pointer(&homeSnitchSublayerGUID)))
		procFwpmEngineClose0.Call(w.handle)
		w.handle = 0
	}
	return nil
}

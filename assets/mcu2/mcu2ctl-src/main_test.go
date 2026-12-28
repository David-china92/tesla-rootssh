package main

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"unsafe"
)

// A tiny synthetic x86-64 ELF with just enough code for findSwitches. It
// mirrors the fixture in upstream MCU2-Model-Manager tests/test_models.cpp.
func fakeLibrary(t *testing.T, newer bool, called string) []byte {
	t.Helper()
	const (
		kFn0  = 0x400
		kFn1  = 0x500
		kPlt  = 0x600
		kData = 0x10000
		kGot  = kData + 0x800
		size  = 0x11000
	)
	b := make([]byte, size)
	put16 := func(at int, v uint16) { binary.LittleEndian.PutUint16(b[at:], v) }
	put32 := func(at int, v uint32) { binary.LittleEndian.PutUint32(b[at:], v) }
	put64 := func(at int, v uint64) { binary.LittleEndian.PutUint64(b[at:], v) }
	rel := func(at int, next, to uint64) {
		put32(at, uint32(int32(int64(to-next))))
	}
	// ELF64 header
	copy(b[0:], []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	put16(16, 3)  // ET_DYN
	put16(18, 62) // EM_X86_64
	put32(20, 1)
	put64(32, 0x40)  // e_phoff
	put64(40, 0x100) // e_shoff
	put16(52, 64)    // e_ehsize
	put16(54, 56)    // e_phentsize
	put16(56, 2)     // e_phnum
	put16(58, 64)    // e_shentsize
	put16(60, 4)     // e_shnum
	// Program headers
	put32(0x40, 1) // PT_LOAD
	put32(0x44, 5) // PF_R | PF_X
	put64(0x48, 0)
	put64(0x50, 0)
	put64(0x58, 0)
	put64(0x60, size)
	put64(0x68, size)
	put64(0x70, 0x1000)
	put32(0x40+56, 1)   // PT_LOAD
	put32(0x44+56, 6)   // PF_R | PF_W
	put64(0x50+56, kData)
	put64(0x68+56, 0x1000)
	put64(0x60+56, 0)
	// dynamic strings
	str := []byte{0}
	addName := func(s string) uint32 {
		off := uint32(len(str))
		str = append(str, s...)
		str = append(str, 0)
		return off
	}
	n0 := addName(fullscreenSymbols[0])
	n1 := addName(fullscreenSymbols[1])
	n2 := addName(called)
	// symbols at 0x700
	put32(0x700+24*1, n0)
	b[0x700+24*1+4] = 0x12
	put16(0x700+24*1+6, 1)
	put64(0x700+24*1+8, kFn0)
	put64(0x700+24*1+16, 0x80)
	put32(0x700+24*2, n1)
	b[0x700+24*2+4] = 0x12
	put16(0x700+24*2+6, 1)
	put64(0x700+24*2+8, kFn1)
	put64(0x700+24*2+16, 0x80)
	put32(0x700+24*3, n2)
	copy(b[0x800:], str)
	// one RELA entry at 0xa00: GOT slot -> ConfigBoolValue::value()
	put64(0xa00, kGot)
	put64(0xa08, uint64(3)<<32|7)
	// section headers at 0x100
	// [1] .dynsym, [2] .dynstr, [3] .rela.dyn
	put32(0x100+64+4, 11)    // SHT_DYNSYM
	put64(0x100+64+24, 0x700) // sh_offset
	put64(0x100+64+32, 24*4)  // sh_size
	put32(0x100+64+40, 2)    // sh_link
	put32(0x100+128+4, 3)    // SHT_STRTAB
	put64(0x100+128+24, 0x800)
	put64(0x100+128+32, uint64(len(str)))
	put32(0x100+192+4, 4) // SHT_RELA
	put64(0x100+192+24, 0xa00)
	put64(0x100+192+32, 24)
	put32(0x100+192+40, 1)
	// code at kPlt: jmp *slot(%rip)
	b[kPlt] = 0xff
	b[kPlt+1] = 0x25
	rel(kPlt+2, kPlt+6, kGot)
	for i, fn := range []uint64{kFn0, kFn1} {
		at := fn + 0x10 + uint64(i)*7
		set := uint64(kData + 0x100 + i*0x40)
		if newer {
			copy(b[at:], []byte{0x80, 0x3d, 0, 0, 0, 0, 0, 0x74, 0x20, 0x0f, 0xb6, 0x05, 0, 0, 0, 0, 0x84, 0xc0})
			rel(int(at+2), at+7, set+0x29)
			rel(int(at+12), at+16, set+0x38)
		} else {
			copy(b[at:], []byte{0x48, 0x8d, 0x3d, 0, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0x84, 0xc0})
			rel(int(at+3), at+7, set)
			rel(int(at+8), at+12, kPlt)
		}
	}
	return b
}

func TestFindSwitches(t *testing.T) {
	const set = 0x10100
	check := func(b []byte) switches {
		t.Helper()
		f, err := elf.NewFile(bytes.NewReader(b))
		if err != nil {
			t.Fatalf("open fake ELF: %v", err)
		}
		l, err := newLibrary(f, bytes.NewReader(b), nil)
		if err != nil {
			t.Fatalf("parse fake ELF: %v", err)
		}
		return findSwitches(l)
	}
	n := check(fakeLibrary(t, true, configBoolValueSymbol))
	if n.Kind != "opens" || n.Slots[0] != (slot{set + 0x29, set + 0x38}) ||
		n.Slots[1] != (slot{set + 0x69, set + 0x78}) {
		t.Fatalf("newer slots = %+v", n)
	}
	o := check(fakeLibrary(t, false, configBoolValueSymbol))
	if o.Kind != "byhand" || o.Slots[0].Value != set || o.Slots[1].Value != set+0x40 {
		t.Fatalf("older slots = %+v", o)
	}
	u := check(fakeLibrary(t, false, "_ZN14ConfigIntValue5valueEv"))
	if u.Kind != "unsupported" {
		t.Fatalf("unexpected kind with wrong callee: %s", u.Kind)
	}
}

func TestParseLastWord(t *testing.T) {
	if got := parseLastWord("GUI_clusterState = \"Expanded\"\n"); got != "EXPANDED" {
		t.Fatalf("assignment text: got %q", got)
	}
	if got := parseLastWord("Expanded\n"); got != "EXPANDED" {
		t.Fatalf("bare Expanded: got %q", got)
	}
	if got := parseLastWord("Normal"); got == "EXPANDED" {
		t.Fatalf("Normal unexpectedly parsed as %q", got)
	}
}

func TestWriteSwitchesInProcess(t *testing.T) {
	mem := make([]byte, 0x80)
	base := uint64(uintptr(unsafe.Pointer(&mem[0])))
	reset := func() {
		for i := range mem {
			mem[i] = 0
		}
		for _, at := range []int{0, 0x40} {
			mem[at+0x08] = 1
			mem[at+0x18] = 1
		}
	}
	reset()
	old := switches{Kind: "byhand", Slots: [2]slot{{Value: 0}, {Value: 0x40}}}
	if err := writeSwitches(os.Getpid(), base, old, true); err != nil {
		t.Fatalf("byhand on: %v", err)
	}
	if mem[0] != 1 || mem[0x40] != 1 {
		t.Fatalf("byhand on wrote %d,%d", mem[0], mem[0x40])
	}
	if !runtimeUnlocked(os.Getpid(), base, old) {
		t.Fatal("byhand on not reported as runtime-unlocked")
	}
	if err := writeSwitches(os.Getpid(), base, old, false); err != nil {
		t.Fatalf("byhand off: %v", err)
	}
	if mem[0] != 0 || mem[0x40] != 0 {
		t.Fatalf("byhand off wrote %d,%d", mem[0], mem[0x40])
	}
	if runtimeUnlocked(os.Getpid(), base, old) {
		t.Fatal("byhand off reported as runtime-unlocked")
	}
	// The setting is looked up elsewhere / has the wrong type: refuse before
	// touching either slot.
	reset()
	mem[0x48] = 4
	if err := writeSwitches(os.Getpid(), base, old, true); err == nil {
		t.Fatal("invalid setting should be rejected")
	}
	if mem[0] != 0 || mem[0x40] != 0 {
		t.Fatal("writeSwitches wrote before validating both settings")
	}

	newer := switches{Kind: "opens", Slots: [2]slot{
		{Init: 0x29, Value: 0x38}, {Init: 0x69, Value: 0x78},
	}}
	reset()
	if err := writeSwitches(os.Getpid(), base, newer, true); err != nil {
		t.Fatalf("opens on: %v", err)
	}
	if mem[0x29] != 1 || mem[0x38] != 1 || mem[0x69] != 1 || mem[0x78] != 1 {
		t.Fatalf("opens on bytes = %v", mem)
	}
	if !runtimeUnlocked(os.Getpid(), base, newer) {
		t.Fatal("opens on not reported as runtime-unlocked")
	}
	// Gear-dependent second slot collapsing must not make the global switch
	// look disabled while driving.
	mem[0x78] = 0
	if !runtimeUnlocked(os.Getpid(), base, newer) {
		t.Fatal("opens global switch should not depend on second slot")
	}
	if err := writeSwitches(os.Getpid(), base, newer, false); err != nil {
		t.Fatalf("opens off: %v", err)
	}
	if mem[0x29] != 1 || mem[0x38] != 0 || mem[0x69] != 1 || mem[0x78] != 0 {
		t.Fatalf("opens off bytes = %v", mem)
	}
	if runtimeUnlocked(os.Getpid(), base, newer) {
		t.Fatal("opens off reported as runtime-unlocked")
	}
}

func TestUpdateStatePreservesFieldsAndMode(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("only runs in the Linux test container")
	}
	dir := filepath.Dir(statePath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Skipf("cannot prepare state dir: %v", err)
	}
	old, readErr := os.ReadFile(statePath)
	oldMode := os.FileMode(0)
	if st, err := os.Stat(statePath); err == nil {
		oldMode = st.Mode().Perm()
	}
	t.Cleanup(func() {
		if readErr == nil {
			_ = os.WriteFile(statePath, old, oldMode)
		} else {
			_ = os.Remove(statePath)
		}
	})
	if err := os.WriteFile(statePath, []byte(`{"active":"repo/model","content":"abc","fullscreen_ui":false}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := updateState(func(m map[string]any) { m["fullscreen_ui"] = true }); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got["fullscreen_ui"] != true || got["active"] != "repo/model" || got["content"] != "abc" {
		t.Fatalf("state not preserved: %#v", got)
	}
	st, err := os.Stat(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("state mode changed to %o", st.Mode().Perm())
	}
	if _, err := os.Stat(statePath + ".mcu2ctl.tmp"); !os.IsNotExist(err) {
		t.Fatalf("legacy fixed temp file exists: %v", err)
	}
}

// mcu2ctl is a small on-car helper for MCU2-Model-Manager.
//
// It only ports the runtime Fullscreen UI switch and factory-model restore
// from DooperJ/MCU2-Model-Manager (GPL-3.0). Everything is checked before a
// byte is written: the two known libQtCarGUI function shapes are located from
// symbols and machine-code patterns, never from firmware-specific offsets.
package main

import (
	"context"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	helperVersion = "0.2.0-helper.1"
	libPath       = "/usr/tesla/UI/lib/libQtCarGUI.so"
	statePath     = "/home/thirdparty/apviz-models/data/state/state.json"
	mountPath     = "/usr/tesla/UI/assets/ap_visualization.zip"
)

var fullscreenSymbols = [2]string{
	"_ZN12VehicleUtils28supportsExtendedAutopilotVizEv",
	"_ZN12VehicleUtils45allowExtendedAutopilotVizForCurrentShiftStateEv",
}

const configBoolValueSymbol = "_ZN15ConfigBoolValue5valueEv"

type slot struct {
	Init  uint64
	Value uint64
}

type switches struct {
	Kind  string // opens / byhand / unsupported
	Slots [2]slot
}

type rawSym struct {
	Name uint32
	Info uint8
	Val  uint64
	Size uint64
}

type library struct {
	f       *elf.File
	r       io.ReaderAt
	closer  io.Closer
	syms    []rawSym
	strtab  []byte
	progs   []*elf.Prog
	sections []*elf.Section
}

func newLibrary(f *elf.File, r io.ReaderAt, closer io.Closer) (*library, error) {
	if f.Class != elf.ELFCLASS64 || f.Machine != elf.EM_X86_64 {
		return nil, errors.New("not an x86-64 ELF64 library")
	}
	l := &library{f: f, r: r, closer: closer}
	for _, p := range f.Progs {
		if p.Type == elf.PT_LOAD {
			l.progs = append(l.progs, p)
		}
	}
	for _, s := range f.Sections {
		l.sections = append(l.sections, s)
		if s.Type != elf.SHT_DYNSYM {
			continue
		}
		if int(s.Link) >= len(f.Sections) {
			return nil, errors.New("bad dynsym string-table link")
		}
		d, err := s.Data()
		if err != nil {
			return nil, err
		}
		str, err := f.Sections[s.Link].Data()
		if err != nil {
			return nil, err
		}
		l.strtab = str
		for off := 0; off+24 <= len(d); off += 24 {
			l.syms = append(l.syms, rawSym{
				Name: binary.LittleEndian.Uint32(d[off : off+4]),
				Info: d[off+4],
				Val:  binary.LittleEndian.Uint64(d[off+8 : off+16]),
				Size: binary.LittleEndian.Uint64(d[off+16 : off+24]),
			})
		}
	}
	if len(l.syms) == 0 || len(l.strtab) == 0 {
		return nil, errors.New("no dynamic symbol table")
	}
	return l, nil
}

func openLibraryFile(path string) (*library, error) {
	f, err := elf.Open(path)
	if err != nil {
		return nil, err
	}
	raw, err := os.Open(path)
	if err != nil {
		f.Close()
		return nil, err
	}
	l, err := newLibrary(f, raw, raw)
	if err != nil {
		raw.Close()
		f.Close()
		return nil, err
	}
	return l, nil
}

func (l *library) Close() {
	if l.closer != nil {
		_ = l.closer.Close()
	}
	if l.f != nil {
		_ = l.f.Close()
	}
}

func (l *library) named(s rawSym, name string) bool {
	if uint64(s.Name) >= uint64(len(l.strtab)) {
		return false
	}
	rest := l.strtab[s.Name:]
	if len(rest) < len(name)+1 {
		return false
	}
	return string(rest[:len(name)]) == name && rest[len(name)] == 0
}

func (l *library) function(name string) (rawSym, bool) {
	for _, s := range l.syms {
		if s.Val != 0 && l.named(s, name) {
			return s, true
		}
	}
	return rawSym{}, false
}

func (l *library) code(va, size uint64) ([]byte, bool) {
	for _, p := range l.progs {
		if p.Type != elf.PT_LOAD || va < p.Vaddr || size > p.Filesz || va-p.Vaddr > p.Filesz-size {
			continue
		}
		buf := make([]byte, size)
		if _, err := l.r.ReadAt(buf, int64(p.Off+(va-p.Vaddr))); err == nil {
			return buf, true
		}
	}
	return nil, false
}

func (l *library) writable(va, size uint64) bool {
	for _, p := range l.progs {
		if p.Type == elf.PT_LOAD && p.Flags&elf.PF_W != 0 && va >= p.Vaddr && size <= p.Memsz && va-p.Vaddr <= p.Memsz-size {
			return true
		}
	}
	return false
}

func relAt(next uint64, d []byte) uint64 {
	delta := int64(int32(binary.LittleEndian.Uint32(d[:4])))
	return uint64(int64(next) + delta)
}

func (l *library) jumpsTo(va uint64, name string) bool {
	c, ok := l.code(va, 6)
	if !ok || c[0] != 0xff || c[1] != 0x25 {
		return false
	}
	slotVA := relAt(va+6, c[2:6])
	for _, s := range l.sections {
		if s.Type != elf.SHT_RELA {
			continue
		}
		d, err := s.Data()
		if err != nil {
			continue
		}
		for off := 0; off+24 <= len(d); off += 24 {
			if binary.LittleEndian.Uint64(d[off:off+8]) != slotVA {
				continue
			}
			rInfo := binary.LittleEndian.Uint64(d[off+8 : off+16])
			idx := rInfo >> 32
			return idx < uint64(len(l.syms)) && l.named(l.syms[idx], name)
		}
	}
	return false
}

// 2026.26: reading the setting is compiled into the function, keeping
// "was read" and the result:
//
//	cmpb $0,init(%rip); je; movzbl value(%rip),%eax; test %al,%al
func findCached(l *library, fn rawSym) (slot, bool) {
	c, ok := l.code(fn.Val, fn.Size)
	if !ok || fn.Size < 18 {
		return slot{}, false
	}
	for k := uint64(0); k+18 <= fn.Size; k++ {
		if c[k] != 0x80 || c[k+1] != 0x3d || c[k+6] != 0x00 || c[k+7] != 0x74 ||
			c[k+9] != 0x0f || c[k+10] != 0xb6 || c[k+11] != 0x05 ||
			c[k+16] != 0x84 || c[k+17] != 0xc0 {
			continue
		}
		out := slot{
			Init:  relAt(fn.Val+k+7, c[k+2:k+6]),
			Value: relAt(fn.Val+k+16, c[k+12:k+16]),
		}
		if l.writable(out.Init, 1) && l.writable(out.Value, 1) {
			return out, true
		}
		// Match upstream: the first matching machine-code shape decides;
		// if its targets are not writable, do not accept a later lookalike.
		break
	}
	return slot{}, false
}

// 2025.45: asks the setting itself each time, nothing is kept:
//
//	lea setting(%rip),%rdi; call ConfigBoolValue::value(); test %al,%al
const settingSize = 0x28

func findSetting(l *library, fn rawSym) (slot, bool) {
	c, ok := l.code(fn.Val, fn.Size)
	found := 0
	var out slot
	if ok && fn.Size >= 14 {
		for k := uint64(0); k+14 <= fn.Size; k++ {
			if c[k] != 0x48 || c[k+1] != 0x8d || c[k+2] != 0x3d ||
				c[k+7] != 0xe8 || c[k+12] != 0x84 || c[k+13] != 0xc0 {
				continue
			}
			if !l.jumpsTo(relAt(fn.Val+k+12, c[k+8:k+12]), configBoolValueSymbol) {
				continue
			}
			out.Value = relAt(fn.Val+k+7, c[k+3:k+7])
			found++
		}
	}
	if found != 1 || !l.writable(out.Value, settingSize) {
		return slot{}, false
	}
	return out, true
}

func findSwitches(l *library) switches {
	var out switches
	out.Kind = "unsupported"
	f0, ok0 := l.function(fullscreenSymbols[0])
	f1, ok1 := l.function(fullscreenSymbols[1])
	if !ok0 || !ok1 {
		return out
	}
	t := switches{Kind: "opens"}
	if a, ok := findCached(l, f0); ok {
		t.Slots[0] = a
		if b, ok := findCached(l, f1); ok {
			t.Slots[1] = b
			return t
		}
	}
	t = switches{Kind: "byhand"}
	if a, ok := findSetting(l, f0); ok {
		t.Slots[0] = a
		if b, ok := findSetting(l, f1); ok {
			t.Slots[1] = b
			return t
		}
	}
	return out
}

func detectFullscreen() (switches, error) {
	l, err := openLibraryFile(libPath)
	if err != nil {
		return switches{Kind: "unsupported"}, err
	}
	defer l.Close()
	return findSwitches(l), nil
}

func findQtCarPID() (int, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0, err
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		comm, err := os.ReadFile("/proc/" + e.Name() + "/comm")
		if err == nil && strings.TrimSpace(string(comm)) == "QtCar" {
			return pid, nil
		}
	}
	return 0, errors.New("QtCar process not found")
}

func findLibBase(pid int) (uint64, error) {
	maps, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/maps")
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(maps), "\n") {
		if !strings.Contains(line, "libQtCarGUI.so") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		a := strings.SplitN(fields[0], "-", 2)[0]
		return strconv.ParseUint(a, 16, 64)
	}
	return 0, errors.New("libQtCarGUI.so is not mapped in QtCar")
}

func readProc(pid int, addr uint64, n int) ([]byte, error) {
	f, err := os.Open("/proc/" + strconv.Itoa(pid) + "/mem")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, n)
	if _, err := f.ReadAt(buf, int64(addr)); err != nil {
		return nil, err
	}
	return buf, nil
}

type iovec struct {
	Base *byte
	Len  uint64
}

func writeProcByte(pid int, addr uint64, val byte) error {
	f, err := os.OpenFile("/proc/"+strconv.Itoa(pid)+"/mem", os.O_RDWR, 0)
	if err == nil {
		n, werr := f.WriteAt([]byte{val}, int64(addr))
		_ = f.Close()
		if werr == nil && n == 1 {
			return nil
		}
	}
	local := iovec{Base: &val, Len: 1}
	remote := iovec{Base: (*byte)(unsafe.Pointer(uintptr(addr))), Len: 1}
	// Linux x86-64 syscall number for process_vm_writev. The Go syscall
	// package does not expose this constant on every toolchain version.
	const sysProcessVMWritev = 311
	r1, _, errno := syscall.Syscall6(sysProcessVMWritev,
		uintptr(pid), uintptr(unsafe.Pointer(&local)), 1,
		uintptr(unsafe.Pointer(&remote)), 1, 0)
	if errno != 0 || r1 != 1 {
		return fmt.Errorf("writing /proc/%d/mem at 0x%x failed: %v", pid, addr, errno)
	}
	return nil
}

func plainSetting(p []byte) bool {
	if len(p) < settingSize {
		return false
	}
	typ := binary.LittleEndian.Uint32(p[0x08:0x0c])
	fallback := binary.LittleEndian.Uint32(p[0x18:0x1c])
	lookup := binary.LittleEndian.Uint32(p[0x24:0x28])
	return p[0] <= 1 && typ == 1 && fallback == 1 && lookup == 0
}

func writeSwitches(pid int, base uint64, sw switches, on bool) error {
	switch sw.Kind {
	case "byhand":
		for _, sl := range sw.Slots {
			buf, err := readProc(pid, base+sl.Value, settingSize)
			if err != nil || !plainSetting(buf) {
				return errors.New("the fullscreen setting in QtCar is not the expected plain bool; nothing written")
			}
		}
	case "opens":
		// Current firmware keeps init + value in the library; no pre-read needed.
	default:
		return errors.New("unsupported car software: fullscreen symbols not found")
	}
	var value byte
	if on {
		value = 1
	}
	for _, sl := range sw.Slots {
		if sw.Kind == "opens" {
			if err := writeProcByte(pid, base+sl.Init, 1); err != nil {
				return err
			}
		}
		if err := writeProcByte(pid, base+sl.Value, value); err != nil {
			return err
		}
	}
	return nil
}

// runtimeUnlocked reports whether the global "show extended visualization"
// switch is currently on in QtCar. The second slot is gear-dependent and may
// legitimately turn itself off while driving, so it is not used here.
func runtimeUnlocked(pid int, base uint64, sw switches) bool {
	switch sw.Kind {
	case "opens":
		init, err := readProc(pid, base+sw.Slots[0].Init, 1)
		if err != nil || init[0] != 1 {
			return false
		}
		val, err := readProc(pid, base+sw.Slots[0].Value, 1)
		return err == nil && val[0] == 1
	case "byhand":
		p, err := readProc(pid, base+sw.Slots[0].Value, settingSize)
		return err == nil && plainSetting(p) && p[0] == 1
	default:
		return false
	}
}

func parseLastWord(text string) string {
	var b strings.Builder
	previousSpace := false
	for _, r := range text {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' {
			b.WriteRune(r)
			previousSpace = false
		} else if !previousSpace && b.Len() > 0 {
			b.WriteByte(' ')
			previousSpace = true
		}
	}
	t := strings.TrimSpace(b.String())
	if i := strings.LastIndex(t, " "); i >= 0 {
		t = t[i+1:]
	}
	return strings.ToUpper(t)
}

func runCommand(timeout time.Duration, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

func clusterExpanded() (bool, error) {
	out, err := runCommand(2*time.Second, "/usr/local/bin/lv", "GUI_clusterState")
	if err != nil {
		return false, err
	}
	return parseLastWord(string(out)) == "EXPANDED", nil
}

func requestClusterExpanded(on bool) error {
	arg := "Collapsed"
	if on {
		arg = "Expanded"
	}
	out, err := runCommand(2*time.Second, "/usr/local/bin/sdv", "GUI_clusterStateRequest", arg)
	if err != nil {
		return fmt.Errorf("sdv GUI_clusterStateRequest %s: %v (%s)", arg, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func updateState(change func(map[string]any)) error {
	dir := filepath.Dir(statePath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(dir, ".mcu2ctl.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer func() { _ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN) }()

	raw, err := os.ReadFile(statePath)
	m := map[string]any{}
	mode := os.FileMode(0o644)
	if err == nil {
		if st, statErr := os.Stat(statePath); statErr == nil {
			mode = st.Mode().Perm()
		}
		if err := json.Unmarshal(raw, &m); err != nil {
			return fmt.Errorf("state.json is not valid JSON: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	change(m)
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".state-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, statePath); err != nil {
		return err
	}
	if df, err := os.Open(dir); err == nil {
		_ = df.Sync()
		_ = df.Close()
	}
	return nil
}

func isMounted() bool {
	raw, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[1] == mountPath {
			return true
		}
	}
	return false
}

func restoreFactory() error {
	if isMounted() {
		var last string
		for i := 0; i < 8 && isMounted(); i++ {
			out, err := runCommand(8*time.Second, "umount", "-l", mountPath)
			if err != nil {
				last = fmt.Sprintf("%v (%s)", err, strings.TrimSpace(string(out)))
			}
			time.Sleep(150 * time.Millisecond)
		}
		if isMounted() {
			return fmt.Errorf("model overlay is still mounted after 8 lazy unmounts: %s", last)
		}
		if out, err := runCommand(20*time.Second, "sv", "restart", "apviz"); err != nil {
			return fmt.Errorf("apviz restart failed: %v (%s)", err, strings.TrimSpace(string(out)))
		}
		// Give the native renderer a moment to load the factory model. The
		// upstream app performs a deeper log/frame check when it drives this.
		time.Sleep(1200 * time.Millisecond)
	}
	return updateState(func(m map[string]any) {
		m["active"] = ""
		m["content"] = ""
		m["pending"] = ""
	})
}

type result struct {
	OK       bool   `json:"ok"`
	Kind     string `json:"kind,omitempty"`
	Expanded bool   `json:"expanded,omitempty"`
	Runtime  bool   `json:"runtime"`
	State    bool   `json:"state"`
	PID      int    `json:"pid,omitempty"`
	Base     string `json:"base,omitempty"`
	Message  string `json:"message"`
	Warning  string `json:"warning,omitempty"`
}

func emit(r result, code int) {
	_ = json.NewEncoder(os.Stdout).Encode(r)
	os.Exit(code)
}

func fullscreenStatus() result {
	r := result{OK: true, State: false}
	sw, err := detectFullscreen()
	if err != nil {
		r.OK = false
		r.Kind = "unsupported"
		r.Message = err.Error()
		return r
	}
	r.Kind = sw.Kind
	if pid, err := findQtCarPID(); err == nil {
		r.PID = pid
		if base, err := findLibBase(pid); err == nil {
			r.Base = fmt.Sprintf("0x%x", base)
			r.Runtime = runtimeUnlocked(pid, base, sw)
		}
	}
	if exp, err := clusterExpanded(); err == nil {
		r.Expanded = exp
	}
	// Mirror the app's saved preference, if present; the helper does not
	// overwrite it for status reads.
	if raw, err := os.ReadFile(statePath); err == nil {
		var m map[string]any
		if json.Unmarshal(raw, &m) == nil {
			if v, ok := m["fullscreen_ui"].(bool); ok {
				r.State = v
			}
		}
	}
	switch sw.Kind {
	case "opens":
		r.Message = "当前固件支持全屏 UI，可自动展开/收回"
	case "byhand":
		r.Message = "当前固件可开启全屏 UI，但需要手动拖左侧栏展开"
	default:
		r.Message = "当前车机软件未识别到全屏 UI 开关，功能不可用"
	}
	return r
}

func applyFullscreen(on bool) result {
	r := fullscreenStatus()
	if !r.OK {
		return r
	}
	sw, _ := detectFullscreen()
	if sw.Kind == "unsupported" {
		r.OK = false
		r.Message = "当前车机软件未识别到全屏 UI 开关，未修改任何内容"
		return r
	}
	pid, err := findQtCarPID()
	if err != nil {
		r.OK = false
		r.Message = err.Error()
		return r
	}
	base, err := findLibBase(pid)
	if err != nil {
		r.OK = false
		r.Message = err.Error()
		return r
	}
	r.PID = pid
	r.Base = fmt.Sprintf("0x%x", base)
	var warnings []string
	if on {
		if err := writeSwitches(pid, base, sw, true); err != nil {
			r.OK = false
			r.Message = err.Error()
			return r
		}
		if sw.Kind == "opens" {
			if err := requestClusterExpanded(true); err != nil {
				warnings = append(warnings, err.Error())
			}
		}
	} else {
		if sw.Kind == "opens" {
			if err := requestClusterExpanded(false); err != nil {
				warnings = append(warnings, err.Error())
			}
		}
		if err := writeSwitches(pid, base, sw, false); err != nil {
			r.OK = false
			r.Message = err.Error()
			return r
		}
	}
	if err := updateState(func(m map[string]any) { m["fullscreen_ui"] = on }); err != nil {
		r.OK = false
		r.Message = "已写入运行态，但同步 state.json 失败：" + err.Error()
		return r
	}
	r.State = on
	r.Runtime = runtimeUnlocked(pid, base, sw)
	if r.Runtime != on {
		r.OK = false
		r.Message = "运行态写入后回读未达到目标状态，未确认切换成功"
		return r
	}
	if exp, err := clusterExpanded(); err == nil {
		r.Expanded = exp
	}
	if on {
		r.Message = "已开启全屏 UI（运行态已解锁）"
	} else {
		r.Message = "已关闭全屏 UI（已收回并还原运行态）"
	}
	r.Warning = strings.Join(warnings, "；")
	return r
}

func main() {
	if len(os.Args) < 2 {
		emit(result{OK: false, Message: "usage: mcu2ctl version|fullscreen status|on|off|factory"}, 2)
	}
	switch os.Args[1] {
	case "version":
		emit(result{OK: true, Message: helperVersion}, 0)
	case "fullscreen":
		if len(os.Args) < 3 {
			emit(result{OK: false, Message: "usage: mcu2ctl fullscreen status|on|off"}, 2)
		}
		switch os.Args[2] {
		case "status":
			r := fullscreenStatus()
			if r.OK {
				emit(r, 0)
			}
			emit(r, 1)
		case "on":
			r := applyFullscreen(true)
			if r.OK {
				emit(r, 0)
			}
			emit(r, 1)
		case "off":
			r := applyFullscreen(false)
			if r.OK {
				emit(r, 0)
			}
			emit(r, 1)
		default:
			emit(result{OK: false, Message: "usage: mcu2ctl fullscreen status|on|off"}, 2)
		}
	case "factory":
		if err := restoreFactory(); err != nil {
			emit(result{OK: false, Message: err.Error()}, 1)
		}
		emit(result{OK: true, Message: "已恢复原厂模型"}, 0)
	default:
		emit(result{OK: false, Message: "unknown command: " + os.Args[1]}, 2)
	}
}

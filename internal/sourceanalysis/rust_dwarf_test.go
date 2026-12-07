package sourceanalysis

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// uleb encodes v as DWARF ULEB128.
func uleb(v uint64) []byte {
	var out []byte
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if v != 0 {
			b |= 0x80
		}
		out = append(out, b)
		if v == 0 {
			return out
		}
	}
}

// buildElfWithNonStringLinkageName builds a minimal ELF64 (ET_REL) object
// whose only DWARF DIE is a DW_TAG_subprogram with a DW_AT_linkage_name
// attribute encoded as DW_FORM_flag, so debug/dwarf decodes its value as a
// bool rather than a string.
func buildElfWithNonStringLinkageName() []byte {
	const (
		dwarfTagSubprogram   = 0x2E
		dwarfAttrLinkageName = 0x6E
		dwarfFormFlag        = 0x0C
	)

	// .debug_abbrev: abbrev code 1 = subprogram, no children,
	// one attribute: DW_AT_linkage_name with DW_FORM_flag
	abbrev := make([]byte, 0, 16)
	abbrev = append(abbrev, uleb(1)...)
	abbrev = append(abbrev, uleb(dwarfTagSubprogram)...)
	abbrev = append(abbrev, 0x00) // DW_CHILDREN_no
	abbrev = append(abbrev, uleb(dwarfAttrLinkageName)...)
	abbrev = append(abbrev, uleb(dwarfFormFlag)...)
	abbrev = append(abbrev, 0x00, 0x00, 0x00) // end of attributes, end of table

	// .debug_info: DWARF 4 compile unit header followed by the DIE
	// (abbrev code 1, flag value true)
	cuBody := []byte{
		0x04, 0x00, // version
		0x00, 0x00, 0x00, 0x00, // .debug_abbrev offset
		0x08,       // address size
		0x01, 0x01, // DIE
	}

	var info []byte
	info = binary.LittleEndian.AppendUint32(info, uint32(len(cuBody))) //nolint:gosec // small, test-controlled size
	info = append(info, cuBody...)

	// .shstrtab
	var shstr bytes.Buffer
	shstr.WriteByte(0)
	nameOff := map[string]uint32{}
	for _, n := range []string{".debug_abbrev", ".debug_info", ".shstrtab"} {
		nameOff[n] = uint32(shstr.Len()) //nolint:gosec // small, test-controlled size
		shstr.WriteString(n)
		shstr.WriteByte(0)
	}
	shstrtab := shstr.Bytes()

	// file layout
	const ehSize = 64
	abbrevOff := uint64(ehSize)
	infoOff := abbrevOff + uint64(len(abbrev))
	shstrOff := infoOff + uint64(len(info))
	shoff := (shstrOff + uint64(len(shstrtab)) + 7) &^ 7

	buf := &bytes.Buffer{}
	le := binary.LittleEndian

	// ELF64 header
	ident := make([]byte, 16)
	copy(ident, "\x7fELF")
	ident[4] = 2 // ELFCLASS64
	ident[5] = 1 // ELFDATA2LSB
	ident[6] = 1 // EV_CURRENT
	buf.Write(ident)
	_ = binary.Write(buf, le, uint16(1))      // e_type = ET_REL
	_ = binary.Write(buf, le, uint16(62))     // e_machine = EM_X86_64
	_ = binary.Write(buf, le, uint32(1))      // e_version
	_ = binary.Write(buf, le, uint64(0))      // e_entry
	_ = binary.Write(buf, le, uint64(0))      // e_phoff
	_ = binary.Write(buf, le, shoff)          // e_shoff
	_ = binary.Write(buf, le, uint32(0))      // e_flags
	_ = binary.Write(buf, le, uint16(ehSize)) // e_ehsize
	_ = binary.Write(buf, le, uint16(0))      // e_phentsize
	_ = binary.Write(buf, le, uint16(0))      // e_phnum
	_ = binary.Write(buf, le, uint16(64))     // e_shentsize
	_ = binary.Write(buf, le, uint16(4))      // e_shnum
	_ = binary.Write(buf, le, uint16(3))      // e_shstrndx

	// section data
	buf.Write(abbrev)
	buf.Write(info)
	buf.Write(shstrtab)
	// pad to the 8-byte aligned section header table offset (shoff)
	for buf.Len()%8 != 0 {
		buf.WriteByte(0)
	}

	writeShdr := func(name uint32, typ uint32, off uint64, size uint64) {
		_ = binary.Write(buf, le, name)
		_ = binary.Write(buf, le, typ)
		_ = binary.Write(buf, le, uint64(0)) // flags
		_ = binary.Write(buf, le, uint64(0)) // addr
		_ = binary.Write(buf, le, off)
		_ = binary.Write(buf, le, size)
		_ = binary.Write(buf, le, uint32(0)) // link
		_ = binary.Write(buf, le, uint32(0)) // info
		_ = binary.Write(buf, le, uint64(1)) // addralign
		_ = binary.Write(buf, le, uint64(0)) // entsize
	}

	const (
		shtProgbits = 1
		shtStrtab   = 3
	)
	writeShdr(0, 0, 0, 0) // null section
	writeShdr(nameOff[".debug_abbrev"], shtProgbits, abbrevOff, uint64(len(abbrev)))
	writeShdr(nameOff[".debug_info"], shtProgbits, infoOff, uint64(len(info)))
	writeShdr(nameOff[".shstrtab"], shtStrtab, shstrOff, uint64(len(shstrtab)))

	return buf.Bytes()
}

// Test_functionsFromDWARF_NonStringLinkageName ensures that a
// DW_AT_linkage_name attribute whose value is not a string (which can happen
// with malformed or crafted binaries) is skipped rather than causing a panic.
func Test_functionsFromDWARF_NonStringLinkageName(t *testing.T) {
	t.Parallel()

	functions, err := functionsFromDWARF(bytes.NewReader(buildElfWithNonStringLinkageName()))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(functions) != 0 {
		t.Errorf("expected no functions, got %v", functions)
	}
}

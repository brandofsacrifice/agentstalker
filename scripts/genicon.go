//go:build ignore

// Pure-Go procedural generator for AgentStalker's multi-resolution Windows icon
// (agentstalker.ico) and PE COFF resource file (rsrc_windows_amd64.syso).
// Run from repo root: go run ./scripts/genicon.go
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"path/filepath"
)

func main() {
	sizes := []int{256, 64, 48, 32, 16}
	pngs := make([][]byte, len(sizes))
	for i, sz := range sizes {
		img := drawRadarEye(sz)
		var buf bytes.Buffer
		if err := png.Encode(&buf, img); err != nil {
			panic(err)
		}
		pngs[i] = buf.Bytes()
	}

	outDir := filepath.Join("cmd", "agentstalker")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		panic(err)
	}

	icoBytes := buildICO(sizes, pngs)
	icoPath := filepath.Join(outDir, "agentstalker.ico")
	if err := os.WriteFile(icoPath, icoBytes, 0o644); err != nil {
		panic(err)
	}

	sysoBytes := buildIconCOFF(sizes, pngs)
	sysoPath := filepath.Join(outDir, "rsrc_windows_amd64.syso")
	if err := os.WriteFile(sysoPath, sysoBytes, 0o644); err != nil {
		panic(err)
	}
	fmt.Printf("Generated %s (%d bytes) and %s (%d bytes)\n", icoPath, len(icoBytes), sysoPath, len(sysoBytes))
}

func drawRadarEye(size int) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	// 2x supersampling for silky anti-aliased curves even at 16px and 32px
	ss := 2
	inv := 1.0 / float64(size*ss)

	blend := func(dst, src color.NRGBA) color.NRGBA {
		if src.A == 0 {
			return dst
		}
		sa := float64(src.A) / 255.0
		da := float64(dst.A) / 255.0
		oa := sa + da*(1-sa)
		if oa == 0 {
			return color.NRGBA{}
		}
		r := (float64(src.R)*sa + float64(dst.R)*da*(1-sa)) / oa
		g := (float64(src.G)*sa + float64(dst.G)*da*(1-sa)) / oa
		b := (float64(src.B)*sa + float64(dst.B)*da*(1-sa)) / oa
		return color.NRGBA{uint8(clamp(r)), uint8(clamp(g)), uint8(clamp(b)), uint8(clamp(oa * 255))}
	}

	sample := func(nx, ny float64) color.NRGBA {
		// Map to [-1, 1]
		x := nx*2 - 1
		y := ny*2 - 1
		// Rounded squircle badge SDF
		ax, ay := math.Abs(x), math.Abs(y)
		rad := 0.28
		bx := math.Max(ax-(0.94-rad), 0)
		by := math.Max(ay-(0.94-rad), 0)
		boxDist := math.Hypot(bx, by) - rad
		if boxDist > 0.015 {
			return color.NRGBA{}
		}

		// Obsidian base gradient
		rDist := math.Hypot(x, y)
		bgR := 6.0 + 10.0*math.Max(0, 1-rDist)
		bgG := 9.0 + 18.0*math.Max(0, 1-rDist)
		bgB := 15.0 + 34.0*math.Max(0, 1-rDist)
		c := color.NRGBA{uint8(bgR), uint8(bgG), uint8(bgB), 255}

		// Subtle badge border glow
		if boxDist > -0.045 {
			c = blend(c, color.NRGBA{34, 211, 238, 120})
		}

		// Soft cyan radial aura behind eye
		if rDist < 0.78 {
			g := math.Pow(1-rDist/0.78, 2.2) * 0.22
			c = blend(c, color.NRGBA{34, 211, 238, uint8(g * 255)})
		}

		// Outer cyan radar ring
		if d := math.Abs(rDist - 0.74); d < 0.032 {
			a := uint8(clamp((1 - d/0.032) * 210))
			c = blend(c, color.NRGBA{34, 211, 238, a})
		}

		// Inner violet dashed radar ring
		angle := math.Atan2(y, x)
		if d := math.Abs(rDist - 0.57); d < 0.022 {
			if math.Sin(angle*8) > -0.1 {
				a := uint8(clamp((1 - d/0.022) * 165))
				c = blend(c, color.NRGBA{167, 139, 250, a})
			}
		}

		// Radar sweep beam pointing upper-right (~-38 deg)
		sweepAng := -0.66
		diff := angle - sweepAng
		for diff < -math.Pi {
			diff += 2 * math.Pi
		}
		for diff > math.Pi {
			diff -= 2 * math.Pi
		}
		if rDist < 0.73 && diff < 0 && diff > -0.75 {
			fade := (1 - (-diff)/0.75) * 0.34
			c = blend(c, color.NRGBA{34, 211, 238, uint8(fade * 255)})
		}
		if rDist < 0.73 && math.Abs(diff) < 0.032 {
			c = blend(c, color.NRGBA{34, 211, 238, 220})
		}

		// Cyber Eye almond contour (y = +- h*(1-(x/w)^2))
		eyeW := 0.70
		eyeH := 0.39
		if ax <= eyeW {
			curveY := eyeH * (1 - (x/eyeW)*(x/eyeW))
			if ay < curveY {
				// Dark interior mask for crisp silhouette
				c = blend(c, color.NRGBA{4, 8, 16, 215})
			}
			edgeDist := math.Abs(ay - curveY)
			if edgeDist < 0.052 {
				t := (x/eyeW + 1) * 0.5 // gradient cyan -> violet
				er := 34*(1-t) + 167*t
				eg := 211*(1-t) + 139*t
				eb := 238*(1-t) + 250*t
				a := uint8(clamp((1 - edgeDist/0.052) * 255))
				c = blend(c, color.NRGBA{uint8(er), uint8(eg), uint8(eb), a})
			}
		}

		// Glowing iris
		if rDist < 0.255 {
			irisA := uint8(clamp((1 - rDist/0.255) * 195))
			c = blend(c, color.NRGBA{34, 211, 238, irisA})
		}
		if d := math.Abs(rDist - 0.23); d < 0.028 {
			c = blend(c, color.NRGBA{56, 236, 255, 245})
		}
		// Core bright pupil
		if rDist < 0.115 {
			c = blend(c, color.NRGBA{240, 253, 255, 255})
		}
		// Crisp specular highlight
		if math.Hypot(x+0.055, y+0.055) < 0.042 {
			c = blend(c, color.NRGBA{255, 255, 255, 255})
		}

		// Anti-alias outer badge corner
		if boxDist > -0.015 {
			edge := clamp((0.015 - boxDist) / 0.03 * 255)
			c.A = uint8(float64(c.A) * edge / 255.0)
		}
		return c
	}

	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			var sr, sg, sb, sa float64
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					p := sample((float64(x*ss+sx)+0.5)*inv, (float64(y*ss+sy)+0.5)*inv)
					sr += float64(p.R) * float64(p.A)
					sg += float64(p.G) * float64(p.A)
					sb += float64(p.B) * float64(p.A)
					sa += float64(p.A)
				}
			}
			if sa > 0 {
				img.SetNRGBA(x, y, color.NRGBA{
					R: uint8(clamp(sr / sa)),
					G: uint8(clamp(sg / sa)),
					B: uint8(clamp(sb / sa)),
					A: uint8(clamp(sa / float64(ss*ss))),
				})
			}
		}
	}
	return img
}

func clamp(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 255 {
		return 255
	}
	return v
}

func buildICO(sizes []int, pngs [][]byte) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0)) // reserved
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1)) // type = ICON
	_ = binary.Write(&buf, binary.LittleEndian, uint16(len(sizes)))

	offset := uint32(6 + 16*len(sizes))
	for i, sz := range sizes {
		w := uint8(sz)
		if sz >= 256 {
			w = 0
		}
		buf.WriteByte(w)
		buf.WriteByte(w)
		buf.WriteByte(0)                                        // colors
		buf.WriteByte(0)                                        // reserved
		_ = binary.Write(&buf, binary.LittleEndian, uint16(1))  // planes
		_ = binary.Write(&buf, binary.LittleEndian, uint16(32)) // bpp
		_ = binary.Write(&buf, binary.LittleEndian, uint32(len(pngs[i])))
		_ = binary.Write(&buf, binary.LittleEndian, offset)
		offset += uint32(len(pngs[i]))
	}
	for _, p := range pngs {
		buf.Write(p)
	}
	return buf.Bytes()
}

// buildIconCOFF constructs a minimal, valid Windows amd64 COFF object (.syso)
// containing a single .rsrc section with RT_ICON (3) entries and RT_GROUP_ICON (14) ID=1.
func buildIconCOFF(sizes []int, pngs [][]byte) []byte {
	// Build GRPICONDIR payload for RT_GROUP_ICON
	var grp bytes.Buffer
	_ = binary.Write(&grp, binary.LittleEndian, uint16(0)) // reserved
	_ = binary.Write(&grp, binary.LittleEndian, uint16(1)) // type = icon
	_ = binary.Write(&grp, binary.LittleEndian, uint16(len(sizes)))
	for i, sz := range sizes {
		w := uint8(sz)
		if sz >= 256 {
			w = 0
		}
		grp.WriteByte(w)
		grp.WriteByte(w)
		grp.WriteByte(0)
		grp.WriteByte(0)
		_ = binary.Write(&grp, binary.LittleEndian, uint16(1))
		_ = binary.Write(&grp, binary.LittleEndian, uint16(32))
		_ = binary.Write(&grp, binary.LittleEndian, uint32(len(pngs[i])))
		_ = binary.Write(&grp, binary.LittleEndian, uint16(i+1)) // icon resource ID
	}
	grpBytes := grp.Bytes()

	// Directory layout:
	// Root (2 types: RT_ICON=3, RT_GROUP_ICON=14) -> 16 + 2*8 = 32 bytes
	//   Type 3 (N icons) -> 16 + N*8 bytes
	//   Type 14 (1 group, ID=1) -> 16 + 1*8 = 24 bytes
	//   Lang dirs (N+1 dirs, 1 entry each, 0x0409) -> (N+1) * 24 bytes
	//   Data entries (N+1 entries) -> (N+1) * 16 bytes
	//   Raw payloads (aligned to 4 bytes)
	n := len(sizes)
	const dirHdr = 16
	const dirEnt = 8
	const dataEnt = 16
	const hiBit = uint32(0x80000000)

	offRoot := uint32(0)
	offType3 := offRoot + dirHdr + 2*dirEnt
	offType14 := offType3 + dirHdr + uint32(n)*dirEnt
	offLangs := offType14 + dirHdr + dirEnt
	offDataEnts := offLangs + uint32(n+1)*(dirHdr+dirEnt)
	offPayloads := offDataEnts + uint32(n+1)*dataEnt

	var rsrc bytes.Buffer
	writeDir := func(numID uint16) {
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0)) // characteristics
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0)) // timestamp
		_ = binary.Write(&rsrc, binary.LittleEndian, uint16(0)) // major
		_ = binary.Write(&rsrc, binary.LittleEndian, uint16(0)) // minor
		_ = binary.Write(&rsrc, binary.LittleEndian, uint16(0)) // named
		_ = binary.Write(&rsrc, binary.LittleEndian, numID)     // id entries
	}
	writeEnt := func(id, off uint32) {
		_ = binary.Write(&rsrc, binary.LittleEndian, id)
		_ = binary.Write(&rsrc, binary.LittleEndian, off)
	}

	// Root
	writeDir(2)
	writeEnt(3, hiBit|offType3)   // RT_ICON
	writeEnt(14, hiBit|offType14) // RT_GROUP_ICON

	// Type 3 (RT_ICON)
	writeDir(uint16(n))
	for i := 0; i < n; i++ {
		writeEnt(uint32(i+1), hiBit|(offLangs+uint32(i)*(dirHdr+dirEnt)))
	}

	// Type 14 (RT_GROUP_ICON)
	writeDir(1)
	writeEnt(1, hiBit|(offLangs+uint32(n)*(dirHdr+dirEnt)))

	// Lang dirs (en-US = 0x0409)
	for i := 0; i < n+1; i++ {
		writeDir(1)
		writeEnt(0x0409, offDataEnts+uint32(i)*dataEnt)
	}

	// Reserve data entries & build payloads + relocations
	payloadStart := offPayloads
	type relocItem struct{ vaddr uint32 }
	var relocs []relocItem
	var payloadBuf bytes.Buffer
	curPayloadOff := payloadStart

	allData := make([][]byte, 0, n+1)
	allData = append(allData, pngs...)
	allData = append(allData, grpBytes)

	for _, d := range allData {
		fieldOff := uint32(rsrc.Len())
		relocs = append(relocs, relocItem{vaddr: fieldOff})
		_ = binary.Write(&rsrc, binary.LittleEndian, curPayloadOff) // replaced via ADDR32NB reloc
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(len(d)))
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0)) // codepage
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0)) // reserved

		payloadBuf.Write(d)
		pad := (4 - (len(d) % 4)) % 4
		for p := 0; p < pad; p++ {
			payloadBuf.WriteByte(0)
		}
		curPayloadOff += uint32(len(d) + pad)
	}
	rsrc.Write(payloadBuf.Bytes())
	rsrcBytes := rsrc.Bytes()

	// COFF file header (20 bytes) + 1 section header (40 bytes)
	const fileHdrSize = 20
	const secHdrSize = 40
	const relocSize = 10
	const symSize = 18

	secDataOff := uint32(fileHdrSize + secHdrSize)
	relocOff := secDataOff + uint32(len(rsrcBytes))
	symOff := relocOff + uint32(len(relocs))*relocSize

	var coff bytes.Buffer
	// IMAGE_FILE_HEADER
	_ = binary.Write(&coff, binary.LittleEndian, uint16(0x8664)) // AMD64
	_ = binary.Write(&coff, binary.LittleEndian, uint16(1))      // 1 section
	_ = binary.Write(&coff, binary.LittleEndian, uint32(0))      // timestamp
	_ = binary.Write(&coff, binary.LittleEndian, symOff)         // PointerToSymbolTable
	_ = binary.Write(&coff, binary.LittleEndian, uint32(1))      // NumberOfSymbols
	_ = binary.Write(&coff, binary.LittleEndian, uint16(0))      // SizeOfOptionalHeader
	_ = binary.Write(&coff, binary.LittleEndian, uint16(0))      // Characteristics

	// IMAGE_SECTION_HEADER (.rsrc)
	var name [8]byte
	copy(name[:], ".rsrc")
	coff.Write(name[:])
	_ = binary.Write(&coff, binary.LittleEndian, uint32(0))              // VirtualSize
	_ = binary.Write(&coff, binary.LittleEndian, uint32(0))              // VirtualAddress
	_ = binary.Write(&coff, binary.LittleEndian, uint32(len(rsrcBytes))) // SizeOfRawData
	_ = binary.Write(&coff, binary.LittleEndian, secDataOff)             // PointerToRawData
	_ = binary.Write(&coff, binary.LittleEndian, relocOff)               // PointerToRelocations
	_ = binary.Write(&coff, binary.LittleEndian, uint32(0))              // PointerToLinenumbers
	_ = binary.Write(&coff, binary.LittleEndian, uint16(len(relocs)))    // NumberOfRelocations
	_ = binary.Write(&coff, binary.LittleEndian, uint16(0))              // NumberOfLinenumbers
	_ = binary.Write(&coff, binary.LittleEndian, uint32(0x40000040))     // CNT_INITIALIZED_DATA | MEM_READ

	// Section data
	coff.Write(rsrcBytes)

	// Relocations (IMAGE_REL_AMD64_ADDR32NB = 3) referencing symbol 0 (.rsrc)
	for _, rl := range relocs {
		_ = binary.Write(&coff, binary.LittleEndian, rl.vaddr)
		_ = binary.Write(&coff, binary.LittleEndian, uint32(0)) // symbol table index 0
		_ = binary.Write(&coff, binary.LittleEndian, uint16(3)) // IMAGE_REL_AMD64_ADDR32NB
	}

	// Symbol table: 1 symbol for .rsrc section (index 0)
	coff.Write(name[:])
	_ = binary.Write(&coff, binary.LittleEndian, uint32(0)) // Value
	_ = binary.Write(&coff, binary.LittleEndian, int16(1))  // SectionNumber = 1
	_ = binary.Write(&coff, binary.LittleEndian, uint16(0)) // Type
	coff.WriteByte(3)                                       // StorageClass = IMAGE_SYM_CLASS_STATIC
	coff.WriteByte(0)                                       // NumberOfAuxSymbols

	// String table (empty: just 4-byte length = 4)
	_ = binary.Write(&coff, binary.LittleEndian, uint32(4))

	return coff.Bytes()
}

// Package pdffont embeds DejaVu Sans (Bitstream Vera license, LICENSE in
// this directory) for the generated PDFs: it covers Latin, Turkish and
// Cyrillic, so PDFs need no system fonts (air-gapped installs).
package pdffont

import (
	_ "embed"

	"github.com/go-pdf/fpdf"
)

// Family is the font family name registered by Register.
const Family = "dejavu"

var (
	//go:embed DejaVuSans.ttf
	regular []byte
	//go:embed DejaVuSans-Bold.ttf
	bold []byte
)

// Register adds the regular and bold faces to a document.
func Register(f *fpdf.Fpdf) {
	f.AddUTF8FontFromBytes(Family, "", regular)
	f.AddUTF8FontFromBytes(Family, "B", bold)
}

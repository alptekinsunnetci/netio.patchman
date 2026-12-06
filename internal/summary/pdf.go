package summary

import (
	"bytes"

	"github.com/go-pdf/fpdf"

	"netio.patchman/internal/brand"
	"netio.patchman/internal/pdffont"
	"netio.patchman/internal/version"
)

const (
	margin = 15.0
	width  = 210.0 - 2*margin
	bottom = 297.0 - 18
)

// PDF renders the report as an A4 document.
func (t Text) PDF(r Report) ([]byte, error) {
	l := t.L
	f := fpdf.New("P", "mm", "A4", "")
	pdffont.Register(f)
	ff := pdffont.Family
	f.SetMargins(margin, margin, margin)
	f.SetAutoPageBreak(true, 18)
	f.SetTitle(t.Title(r.Kind), true)
	f.SetCreator(brand.Name+" "+version.Version, true)
	f.AliasNbPages("{nb}")
	f.SetFooterFunc(func() {
		f.SetY(-13)
		f.SetFont(ff, "", 7)
		f.SetTextColor(110, 116, 125)
		f.CellFormat(width/2, 4, brand.Name+" · "+t.Title(r.Kind)+" · "+t.PeriodText(r), "", 0, "L", false, 0, "")
		f.CellFormat(width/2, 4, l.T("compliance.pdf.page", "n", f.PageNo(), "total", "{nb}"), "", 0, "R", false, 0, "")
	})
	f.AddPage()

	f.SetFont(ff, "", 9)
	f.SetTextColor(95, 102, 112)
	f.CellFormat(width, 5, brand.Name, "", 1, "L", false, 0, "")
	f.SetTextColor(20, 24, 31)
	f.SetFont(ff, "B", 18)
	f.MultiCell(width, 8, t.Title(r.Kind), "", "L", false)
	f.Ln(1)
	f.SetFont(ff, "", 9.5)
	f.SetTextColor(75, 85, 99)
	f.MultiCell(width, 5, l.T("summary.period", "period", t.PeriodText(r))+" · "+l.T("summary.generated", "time", t.F.DateTime(r.GeneratedAt)), "", "L", false)
	f.SetTextColor(20, 24, 31)
	f.Ln(3)

	heading := func(text string) {
		if f.GetY() > bottom-30 {
			f.AddPage()
		}
		f.Ln(2)
		f.SetFont(ff, "B", 12)
		f.MultiCell(width, 6.5, text, "", "L", false)
		f.SetDrawColor(180, 186, 194)
		f.Line(margin, f.GetY(), margin+width, f.GetY())
		f.Ln(2)
	}
	row := func(cells []string, widths []float64, head bool) {
		h := 6.0
		if f.GetY()+h > bottom {
			f.AddPage()
		}
		style := ""
		if head {
			style = "B"
			f.SetFillColor(236, 239, 243)
		}
		f.SetFont(ff, style, 8.5)
		f.SetDrawColor(210, 214, 220)
		for i, c := range cells {
			align := "R"
			if i == 0 {
				align = "L"
			}
			f.CellFormat(widths[i]*width, h, c, "1", 0, align, head, 0, "")
		}
		f.Ln(h)
	}

	cols := []float64{0.52, 0.16, 0.16, 0.16}
	for _, sec := range t.Sections(r) {
		heading(sec.Title)
		if !sec.Compare {
			row([]string{"", l.T("summary.col.period")}, []float64{0.52, 0.48}, true)
			for _, ln := range sec.Lines {
				row([]string{ln.Label, ln.Now}, []float64{0.52, 0.48}, false)
			}
			continue
		}
		row([]string{"", l.T("summary.col.now"), l.T("summary.col.start"), l.T("summary.col.change")}, cols, true)
		for _, ln := range sec.Lines {
			row([]string{ln.Label, ln.Now, dash(ln.Start), dash(ln.Change)}, cols, false)
		}
	}
	if !r.HasStart {
		f.Ln(1.5)
		f.SetFont(ff, "", 8)
		f.SetTextColor(95, 102, 112)
		f.MultiCell(width, 4, l.T("summary.no_start"), "", "L", false)
		f.SetTextColor(20, 24, 31)
	}

	heading(l.T("summary.section.hosts"))
	if len(r.TopHosts) == 0 {
		f.SetFont(ff, "", 9)
		f.MultiCell(width, 5, l.T("summary.no_hosts"), "", "L", false)
	} else {
		hc := []float64{0.44, 0.14, 0.14, 0.14, 0.14}
		row(t.HostHead(), hc, true)
		for _, h := range r.TopHosts {
			row(t.HostLine(h), hc, false)
		}
	}
	f.Ln(4)
	f.SetFont(ff, "", 7.5)
	f.SetTextColor(95, 102, 112)
	f.MultiCell(width, 3.8, l.T("summary.note"), "", "L", false)

	var buf bytes.Buffer
	if err := f.Output(&buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func dash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

package summary

import (
	"testing"
	"time"
)

func TestPeriod(t *testing.T) {
	ist, err := time.LoadLocation("Europe/Istanbul")
	if err != nil {
		t.Skip("no time zone data")
	}
	at := func(s string) time.Time {
		v, err := time.ParseInLocation("2006-01-02 15:04", s, ist)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, c := range []struct {
		kind, now, from, to string
	}{
		// 2026-12-07 is a Monday.
		{Weekly, "2026-12-07 08:00", "2026-11-30 08:00", "2026-12-07 08:00"},
		{Weekly, "2026-12-07 07:59", "2026-11-23 08:00", "2026-11-30 08:00"},
		{Weekly, "2026-12-10 12:00", "2026-11-30 08:00", "2026-12-07 08:00"},
		{Weekly, "2026-12-13 23:59", "2026-11-30 08:00", "2026-12-07 08:00"},
		{Monthly, "2026-12-01 08:00", "2026-11-01 08:00", "2026-12-01 08:00"},
		{Monthly, "2026-12-01 07:00", "2026-10-01 08:00", "2026-11-01 08:00"},
		{Monthly, "2027-01-15 10:00", "2026-12-01 08:00", "2027-01-01 08:00"},
	} {
		from, to := Period(c.kind, at(c.now).UTC(), ist)
		if !from.Equal(at(c.from)) || !to.Equal(at(c.to)) {
			t.Errorf("%s at %s: %s – %s, want %s – %s", c.kind, c.now, from.In(ist), to.In(ist), c.from, c.to)
		}
	}
}

func TestChange(t *testing.T) {
	if change(5, 3) != "+2" || change(3, 5) != "−2" || change(4, 4) != "0" {
		t.Error(change(5, 3), change(3, 5), change(4, 4))
	}
}

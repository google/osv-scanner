package severity_test

import (
	"math"
	"testing"

	"github.com/google/osv-scanner/v2/internal/utility/severity"
	"github.com/ossf/osv-schema/bindings/go/osvschema"
)

func TestSeverity_CalculateScore(t *testing.T) {
	t.Parallel()

	type result struct {
		score  float64
		rating string
	}
	tests := []struct {
		name string
		sev  *osvschema.Severity
		want result
	}{
		{
			name: "Empty_Severity_Type",
			sev:  &osvschema.Severity{},
			want: result{
				score:  -1,
				rating: "UNKNOWN",
			},
		},
		{
			name: "CVSS_v2.0",
			sev: &osvschema.Severity{
				Type:  osvschema.Severity_CVSS_V2,
				Score: "AV:L/AC:M/Au:N/C:N/I:P/A:C/E:H/RL:U/RC:C/CDP:LM/TD:M/CR:L/IR:M/AR:H",
			},
			want: result{
				score:  5.4,
				rating: "MEDIUM",
			},
		},
		{
			name: "CVSS_v3.0",
			sev: &osvschema.Severity{
				Type:  osvschema.Severity_CVSS_V3,
				Score: "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/E:U/RL:T/RC:U/CR:L/IR:L/AR:H/MAV:P/MAC:H/MPR:H/MUI:R/MS:C/MC:H/MI:H/MA:H",
			},
			want: result{
				score:  10.0,
				rating: "CRITICAL",
			},
		},
		{
			name: "CVSS_v3.1",
			sev: &osvschema.Severity{
				Type:  osvschema.Severity_CVSS_V3,
				Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/E:U/RL:T/RC:U/CR:L/IR:L/AR:H/MAV:P/MAC:H/MPR:H/MUI:R/MS:C/MC:H/MI:H/MA:H",
			},
			want: result{
				score:  10.0,
				rating: "CRITICAL",
			},
		},
		{
			name: "CVSS_v4.0",
			sev: &osvschema.Severity{
				Type:  osvschema.Severity_CVSS_V4,
				Score: "CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N/E:U/CR:L/IR:L/AR:L/MAV:P/MAC:H/MAT:P/MPR:H/MUI:A/MVC:N/MVI:N/MVA:N/MSC:N/MSI:N/MSA:N/S:N/AU:N/R:A/V:D/RE:L/U:Clear",
			},
			want: result{
				score:  0.0,
				rating: "NONE",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			gotScore, gotRating, err := severity.CalculateScore(tt.sev)
			if err != nil {
				t.Errorf("CalculateScore() error: %v", err)
			}
			// CVSS scores are only supposed to be to 1 decimal place.
			// Multiply and round to get around potential precision issues.
			if math.Round(10*gotScore) != math.Round(10*tt.want.score) || gotRating != tt.want.rating {
				t.Errorf("CalculateScore() = (%.1f, %s), want (%.1f, %s)", gotScore, gotRating, tt.want.score, tt.want.rating)
			}
		})
	}
}

func TestSeverity_FindUbuntuSeverity(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		severities []*osvschema.Severity
		want       string
	}{
		{
			name:       "no_severities",
			severities: nil,
			want:       "",
		},
		{
			name: "no_ubuntu_severity",
			severities: []*osvschema.Severity{
				{Type: osvschema.Severity_CVSS_V3, Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"},
			},
			want: "",
		},
		{
			name: "one_ubuntu_severity",
			severities: []*osvschema.Severity{
				{Type: osvschema.Severity_CVSS_V3, Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"},
				{Type: osvschema.Severity_Ubuntu, Score: "medium"},
			},
			want: "medium",
		},
		{
			// a record should only have one ubuntu priority, but if there are
			// multiple then the first one is used rather than the highest
			name: "multiple_ubuntu_severities",
			severities: []*osvschema.Severity{
				{Type: osvschema.Severity_Ubuntu, Score: "low"},
				{Type: osvschema.Severity_Ubuntu, Score: "critical"},
			},
			want: "low",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := severity.FindUbuntuSeverity(tt.severities); got != tt.want {
				t.Errorf("FindUbuntuSeverity() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestSeverity_CalculateScore_UnsupportedCVSSv3(t *testing.T) {
	t.Parallel()

	score, rating, err := severity.CalculateScore(&osvschema.Severity{
		Type:  osvschema.Severity_CVSS_V3,
		Score: "not-a-cvss-v3-vector",
	})
	if err == nil {
		t.Fatal("expected error for unsupported CVSS v3 vector, got nil")
	}
	if score != -1 || rating != string(severity.UnknownRating) {
		t.Fatalf("got (%.1f, %s), want (-1.0, %s)", score, rating, severity.UnknownRating)
	}
}

func TestSeverity_CalculateOverallScore(t *testing.T) {
	t.Parallel()

	t.Run("preserves_valid_max_when_another_entry_fails", func(t *testing.T) {
		t.Parallel()

		severities := []*osvschema.Severity{
			{Type: osvschema.Severity_CVSS_V3, Score: "invalid"},
			{Type: osvschema.Severity_CVSS_V3, Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
		}
		score, rating, err := severity.CalculateOverallScore(severities)
		if err == nil {
			t.Fatal("expected joined error for malformed entry, got nil")
		}
		if math.Round(10*score) != 75 || rating != string(severity.HighRating) {
			t.Fatalf("got (%.1f, %s), want (7.5, %s)", score, rating, severity.HighRating)
		}
	})

	t.Run("returns_unknown_when_all_entries_fail", func(t *testing.T) {
		t.Parallel()

		severities := []*osvschema.Severity{
			{Type: osvschema.Severity_CVSS_V3, Score: "invalid"},
			{Type: osvschema.Severity_CVSS_V4, Score: "invalid"},
		}
		score, rating, err := severity.CalculateOverallScore(severities)
		if err == nil {
			t.Fatal("expected error when all entries fail, got nil")
		}
		if score != -1 || rating != string(severity.UnknownRating) {
			t.Fatalf("got (%.1f, %s), want (-1.0, %s)", score, rating, severity.UnknownRating)
		}
	})
}

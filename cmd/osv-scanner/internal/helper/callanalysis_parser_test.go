package helper

import (
	"reflect"
	"testing"
)

func TestCreateCallAnalysisStates(t *testing.T) {
	t.Parallel()
	testCases := []struct {
		name                       string
		enabledCallAnalysis        []string
		disabledCallAnalysis       []string
		expectedCallAnalysisStates map[string]bool
	}{
		{
			name:                 "go_rust",
			enabledCallAnalysis:  []string{"go", "rust"},
			disabledCallAnalysis: []string{},
			expectedCallAnalysisStates: map[string]bool{
				"go":   true,
				"rust": true,
				"jar":  false,
			},
		},
		{
			name:                 "all_minus_rust",
			enabledCallAnalysis:  []string{"all"},
			disabledCallAnalysis: []string{"rust"},
			expectedCallAnalysisStates: map[string]bool{
				"go":   true,
				"rust": false,
				"jar":  true,
			},
		},
		{
			name:                 "disable_all",
			enabledCallAnalysis:  []string{},
			disabledCallAnalysis: []string{"all"},
			expectedCallAnalysisStates: map[string]bool{
				"go":   false,
				"rust": false,
				"jar":  false,
			},
		},
		{
			name:                 "disable_rust",
			enabledCallAnalysis:  []string{},
			disabledCallAnalysis: []string{"rust"},
			expectedCallAnalysisStates: map[string]bool{
				"go":   true,
				"rust": false,
				"jar":  false,
			},
		},
		{
			name:                 "all_rust_minus_go",
			enabledCallAnalysis:  []string{"all", "rust"},
			disabledCallAnalysis: []string{"go"},
			expectedCallAnalysisStates: map[string]bool{
				"go":   false,
				"rust": true,
				"jar":  true,
			},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			actualCallAnalysisStates, err := CreateCallAnalysisStates(testCase.enabledCallAnalysis, testCase.disabledCallAnalysis)
			if err != nil {
				t.Fatalf("CreateCallAnalysisStates() unexpected error: %v", err)
			}

			if !reflect.DeepEqual(actualCallAnalysisStates, testCase.expectedCallAnalysisStates) {
				t.Errorf("expected call analysis states to be %v, but got %v", testCase.expectedCallAnalysisStates, actualCallAnalysisStates)
			}
		})
	}
}

func TestCreateCallAnalysisStates_UnrecognizedLanguage(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name                 string
		enabledCallAnalysis  []string
		disabledCallAnalysis []string
	}{
		{name: "disabled_Go", disabledCallAnalysis: []string{"Go"}},
		{name: "disabled_golang", disabledCallAnalysis: []string{"golang"}},
		{name: "enabled_goo", enabledCallAnalysis: []string{"goo"}},
		{name: "enabled_all_and_bogus", enabledCallAnalysis: []string{"all", "goo"}},
		{name: "uppercase_all", disabledCallAnalysis: []string{"ALL"}},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			states, err := CreateCallAnalysisStates(testCase.enabledCallAnalysis, testCase.disabledCallAnalysis)
			if err == nil {
				t.Fatalf("CreateCallAnalysisStates() expected error, got states %v", states)
			}
			if states != nil {
				t.Errorf("CreateCallAnalysisStates() expected nil states on error, got %v", states)
			}
		})
	}
}

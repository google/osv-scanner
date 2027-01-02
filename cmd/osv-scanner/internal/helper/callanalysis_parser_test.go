package helper

import (
	"reflect"
	"testing"
)

func TestCreateCallAnalysisStates(t *testing.T) {
	t.Parallel()
	testCases := []struct {
		enabledCallAnalysis        []string
		disabledCallAnalysis       []string
		expectedCallAnalysisStates map[string]bool
	}{
		{
			enabledCallAnalysis:  []string{"go", "rust"},
			disabledCallAnalysis: []string{},
			expectedCallAnalysisStates: map[string]bool{
				"go":   true,
				"rust": true,
				"jar":  false,
			},
		},
		{
			enabledCallAnalysis:  []string{"all"},
			disabledCallAnalysis: []string{"rust"},
			expectedCallAnalysisStates: map[string]bool{
				"go":   true,
				"rust": false,
				"jar":  true,
			},
		},
		{
			enabledCallAnalysis:  []string{},
			disabledCallAnalysis: []string{"all"},
			expectedCallAnalysisStates: map[string]bool{
				"go":   false,
				"rust": false,
				"jar":  false,
			},
		},
		{
			enabledCallAnalysis:  []string{},
			disabledCallAnalysis: []string{"rust"},
			expectedCallAnalysisStates: map[string]bool{
				"go":   true,
				"rust": false,
				"jar":  false,
			},
		},
		{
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
		actualCallAnalysisStates, err := CreateCallAnalysisStates(testCase.enabledCallAnalysis, testCase.disabledCallAnalysis)
		if err != nil {
			t.Fatalf("CreateCallAnalysisStates() error = %v", err)
		}

		if !reflect.DeepEqual(actualCallAnalysisStates, testCase.expectedCallAnalysisStates) {
			t.Errorf("expected call analysis states to be %v, but got %v", testCase.expectedCallAnalysisStates, actualCallAnalysisStates)
		}
	}
}

func TestCreateCallAnalysisStates_RejectsUnknownLanguage(t *testing.T) {
	t.Parallel()

	if _, err := CreateCallAnalysisStates([]string{"goo"}, nil); err == nil {
		t.Fatal("expected an error for an unrecognized --call-analysis language")
	}
	if _, err := CreateCallAnalysisStates(nil, []string{"Go"}); err == nil {
		t.Fatal("expected an error for an unrecognized --no-call-analysis language")
	}
}

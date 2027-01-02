package helper

import "fmt"

var stableCallAnalysisStates = map[string]bool{
	"go":   true,
	"rust": false,
	"jar":  false,
}

func isKnownCallAnalysisLanguage(language string) bool {
	if language == "all" {
		return true
	}
	_, ok := stableCallAnalysisStates[language]
	return ok
}

// CreateCallAnalysisStates creates a map to record if languages are enabled or disabled for call analysis
func CreateCallAnalysisStates(enabledCallAnalysis []string, disabledCallAnalysis []string) (map[string]bool, error) {
	callAnalysisStates := make(map[string]bool)

	for _, language := range enabledCallAnalysis {
		if !isKnownCallAnalysisLanguage(language) {
			return nil, fmt.Errorf("unsupported call-analysis language %q - must be one of: all, go, jar, rust", language)
		}
		callAnalysisStates[language] = true
	}

	for _, language := range disabledCallAnalysis {
		if !isKnownCallAnalysisLanguage(language) {
			return nil, fmt.Errorf("unsupported call-analysis language %q - must be one of: all, go, jar, rust", language)
		}
		callAnalysisStates[language] = false
	}

	enableAll, containsAll := callAnalysisStates["all"]
	for language, isStable := range stableCallAnalysisStates {
		if _, exists := callAnalysisStates[language]; !exists {
			callAnalysisStates[language] = isStable || enableAll
		}
		if containsAll && !enableAll {
			callAnalysisStates[language] = false
		}
	}
	delete(callAnalysisStates, "all")

	return callAnalysisStates, nil
}

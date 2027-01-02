package helper

import (
	"fmt"
	"sort"
	"strings"
)

var stableCallAnalysisStates = map[string]bool{
	"go":   true,
	"rust": false,
	"jar":  false,
}

// CreateCallAnalysisStates creates a map to record if languages are enabled or disabled for call analysis
func CreateCallAnalysisStates(enabledCallAnalysis []string, disabledCallAnalysis []string) (map[string]bool, error) {
	callAnalysisStates := make(map[string]bool)
	var unrecognized []string

	for _, language := range enabledCallAnalysis {
		if language != "all" {
			if _, ok := stableCallAnalysisStates[language]; !ok {
				unrecognized = append(unrecognized, language)
				continue
			}
		}
		callAnalysisStates[language] = true
	}

	for _, language := range disabledCallAnalysis {
		if language != "all" {
			if _, ok := stableCallAnalysisStates[language]; !ok {
				unrecognized = append(unrecognized, language)
				continue
			}
		}
		callAnalysisStates[language] = false
	}

	if len(unrecognized) > 0 {
		return nil, fmt.Errorf("unrecognized call-analysis language(s): %s - must be one of: all, %s", strings.Join(unrecognized, ", "), supportedCallAnalysisLanguages())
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

func supportedCallAnalysisLanguages() string {
	languages := make([]string, 0, len(stableCallAnalysisStates))
	for language := range stableCallAnalysisStates {
		languages = append(languages, language)
	}
	sort.Strings(languages)
	return strings.Join(languages, ", ")
}

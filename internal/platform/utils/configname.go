package utils

import "strings"

// ExtractConfigName extracts the ConfigurationName from a segment of the form (ConfigurationName='...')
func ExtractConfigName(raw string) string {
	const prefix = "Configurations(ConfigurationName='"
	const suffix = "')"

	if strings.HasPrefix(raw, prefix) && strings.HasSuffix(raw, suffix) {
		s := strings.TrimPrefix(raw, prefix)
		s = strings.TrimSuffix(s, suffix)
		return s
	}

	return raw
}

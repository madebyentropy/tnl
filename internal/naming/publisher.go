package naming

import "regexp"

var publisherDisplayID = regexp.MustCompile(`^p-[a-z2-7]{12}$`)

// a display ID identifies one disposable process, never its installation.
func ValidPublisherDisplayID(id string) bool {
	return publisherDisplayID.MatchString(id)
}

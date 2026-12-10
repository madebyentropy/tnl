package project

import (
	"os"

	"github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/policy/pathselection"
)

// ResolvePathSelection captures the native owner's preference once, before it
// starts shared connections. portable callers supply their option directly.
func ResolvePathSelection(option pathselection.Mode, configuration config.TNL) (pathselection.Mode, error) {
	var project pathselection.Mode
	if configuration.PathSelection != nil {
		project = *configuration.PathSelection
	}
	return pathselection.Resolve(option, pathselection.Mode(os.Getenv("TNL_PATH_SELECTION")), project)
}

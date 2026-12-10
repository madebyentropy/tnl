// package pathselection owns the outgoing delivery preference shared by client
// configuration, runtime owners, and peer packet delivery.
package pathselection

import "fmt"

type Mode string

const (
	Auto         Mode = "auto"
	PreferDirect Mode = "prefer-direct"
)

func (m Mode) Valid() bool { return m == Auto || m == PreferDirect }

// Resolve keeps an omitted owner option distinct from an explicit auto option.
// environment lookup belongs to the native caller, not to portable transports.
func Resolve(option, environment, project Mode) (Mode, error) {
	for _, value := range []Mode{option, environment, project, Auto} {
		if value == "" {
			continue
		}
		if !value.Valid() {
			return "", fmt.Errorf("path selection must be auto or prefer-direct, got %q", value)
		}
		return value, nil
	}
	panic("unreachable")
}

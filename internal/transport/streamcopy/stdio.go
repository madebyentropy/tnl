//go:build unix

package streamcopy

import (
	"os"

	"golang.org/x/sys/unix"
)

// PollableStdio duplicates an inherited pipe in nonblocking mode so Close
// can interrupt a blocked read or write while the parent still has its end open.
func PollableStdio(file *os.File) (*os.File, error) {
	fd, err := unix.Dup(int(file.Fd()))
	if err != nil {
		return nil, err
	}
	unix.CloseOnExec(fd)
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), file.Name()), nil
}

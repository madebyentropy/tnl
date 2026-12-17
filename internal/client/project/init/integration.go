package init

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	awsstack "github.com/madebyentropy/tnl/deploy/aws"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
)

// GenerateAWSIntegration writes editable infrastructure in the caller's
// directory. the deployment supplies the account, region, network and pins.
func GenerateAWSIntegration(dir, kind, name, team, server string) ([]string, error) {
	if !naming.ValidServiceName(name) || team != "" && !naming.ValidAuthorityLabel(team) && !opaqueid.Valid(team, opaqueid.TeamPrefix) {
		return nil, errors.New("invalid integration or team name")
	}
	if server == "" {
		server = naming.DefaultControlURL
	}
	origin, err := naming.CanonicalControlURL(server)
	if err != nil || !strings.HasPrefix(origin, "https://") {
		return nil, errors.New("use an HTTPS control URL for AWS")
	}
	files, err := (awsstack.Setup{Name: name, Team: team, ControlURL: origin}).Files(kind)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("expected a directory at %s", dir)
	}
	// check every destination before writing the first one. allow a repeat
	// with identical inputs, but never replace an edited file or a symlink.
	var paths []string
	var missing []awsstack.File
	for _, file := range files {
		path := filepath.Join(dir, file.Name)
		paths = append(paths, path)
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			missing = append(missing, file)
			continue
		}
		if err != nil {
			return nil, err
		}
		if info.Mode().IsRegular() {
			current, err := readInitFile(path)
			if err != nil {
				return nil, err
			}
			if bytes.Equal(current, file.Data) {
				continue
			}
		}
		return nil, fmt.Errorf("%s already exists; choose another --output-dir", path)
	}
	for _, file := range missing {
		if err := createInitFile(filepath.Join(dir, file.Name), file.Data); err != nil {
			return nil, err
		}
	}
	return paths, nil
}

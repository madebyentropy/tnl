package init

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	clientproject "github.com/madebyentropy/tnl/internal/client/project"
	"github.com/madebyentropy/tnl/internal/config"
	"go.yaml.in/yaml/v3"
)

// ServiceEditor snapshots the selected source before prompting. the final
// compare-and-replace refuses to overwrite edits made during discovery.
type ServiceEditor struct {
	edit    fileEdit
	project config.Project
}

func NewServiceEditor(project clientproject.Project) (*ServiceEditor, error) {
	if project.Selection.Path == "" {
		return &ServiceEditor{edit: fileEdit{path: filepath.Join(project.Root, "tnl.yml")}}, nil
	}
	if project.Declared == nil {
		return nil, errors.New("read project declarations before adding a service")
	}
	source, err := readInitFile(project.Selection.Path)
	if err != nil {
		return nil, err
	}
	return &ServiceEditor{fileEdit{path: project.Selection.Path, before: source}, *project.Declared}, nil
}

type ServiceAddition struct {
	Environment, Via, Name string
	Binding                config.Binding
	// only a new project file needs a default team and server.
	Team, Server string
}

// Add returns a copyable fragment instead of modifying a dynamic declaration.
func (e *ServiceEditor) Add(a ServiceAddition) (fragment string, err error) {
	project := e.project
	project.Environments = maps.Clone(project.Environments)
	if project.Environments == nil {
		project.Environments = map[string]config.Environment{}
	}
	env, exists := project.Environments[a.Environment]
	if exists && (env.Via == nil && a.Via != "" || env.Via != nil && *env.Via != a.Via) {
		return "", errors.New("cannot change an environment's integration while adding a service")
	}
	if _, found := env.Services[a.Name]; found {
		return "", errors.New("the service is already configured in this environment")
	}
	if a.Via != "" {
		env.Via = &a.Via
	}
	env.Services = maps.Clone(env.Services)
	if env.Services == nil {
		env.Services = map[string]config.Binding{}
	}
	env.Services[a.Name] = a.Binding
	project.Environments[a.Environment] = env
	edit := e.edit
	if edit.before == nil {
		if a.Team != "" {
			project.Team = &a.Team
		}
		if a.Server != "" {
			project.Server = &a.Server
		}
	}
	if err := config.ValidateProject(project); err != nil {
		return "", err
	}
	raw, err := json.Marshal(a.Binding)
	if err != nil {
		return "", err
	}
	var binding map[string]any
	if err := json.Unmarshal(raw, &binding); err != nil {
		return "", err
	}
	// keep the common address form short without discarding TLS settings.
	for protocol, value := range binding {
		if target, ok := value.(map[string]any); ok && len(target) == 1 && target["address"] != nil {
			binding[protocol] = target["address"]
		}
	}
	path := []string{"environments", a.Environment, "services", a.Name}
	var value any = binding
	if !exists {
		path = path[:2]
		entry := map[string]any{"services": map[string]any{a.Name: binding}}
		if a.Via != "" {
			entry["via"] = a.Via
		}
		value = entry
	}
	if strings.EqualFold(filepath.Ext(edit.path), ".ts") {
		edit.replacement, fragment = insertTypeScript(edit, path, value)
	} else {
		edit.replacement, fragment, err = insertStatic(edit, path, value, project)
	}
	if err != nil || fragment != "" {
		return fragment, err
	}
	return "", edit.apply()
}

func nestAddition(path []string, value any) any {
	for i := len(path) - 1; i >= 0; i-- {
		value = map[string]any{path[i]: value}
	}
	return value
}

func insertTypeScript(edit fileEdit, path []string, value any) ([]byte, string) {
	keys := clientproject.TypeScriptKeyMappings()
	var literal func(any) string
	literal = func(value any) string {
		if object, ok := value.(map[string]any); ok {
			var fields []string
			for _, name := range slices.Sorted(maps.Keys(object)) {
				key := name
				if mapped := keys[name]; mapped != "" {
					key = mapped
				} else if strings.Contains(name, "-") {
					key = `"` + name + `"`
				}
				fields = append(fields, key+": "+literal(object[name]))
			}
			return "{ " + strings.Join(fields, ", ") + " }"
		}
		raw, _ := json.Marshal(value)
		return string(raw)
	}
	property := func(parts []string) string {
		object := literal(nestAddition(parts, value))
		return object[2 : len(object)-2]
	}
	fallback := property(path[len(path)-1:]) + ","
	s, ok := parseConfigSyntax(edit.before, edit.path)
	if !ok {
		return nil, fallback
	}
	open, ok := s.projectObject()
	for ok && len(path) != 0 {
		members, safe := s.members(open)
		if !safe {
			break
		}
		member, found := members[path[0]]
		if !found {
			updated := applyInsertions(edit.before, s.appendItem(open, property(path)))
			if _, valid := parseConfigSyntax(updated, edit.path); valid && len(updated) <= config.MaxDocumentBytes {
				return updated, ""
			}
			break
		}
		member = s.unwrap(member)
		open, path = member.start, path[1:]
		ok = s.text(open) == "{" && s.tokens[open].close == member.end-1
	}
	return nil, fallback
}

func yamlFragment(value any) ([]byte, error) {
	var b bytes.Buffer
	encoder := yaml.NewEncoder(&b)
	encoder.SetIndent(2)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return b.Bytes(), encoder.Close()
}

// YAML nodes retain source positions for both block and flow maps (including
// JSON). splice one new property, then load the entire result with the normal
// strict parser and compare it with the intended project.
func insertStatic(edit fileEdit, path []string, value any, project config.Project) ([]byte, string, error) {
	path = append([]string{"tnl"}, path...)
	var updated []byte
	if edit.before == nil {
		root := nestAddition(path[1:], value).(map[string]any)
		if project.Team != nil {
			root["team"] = *project.Team
		}
		if project.Server != nil {
			root["server"] = *project.Server
		}
		data, err := yamlFragment(root)
		if err != nil {
			return nil, "", err
		}
		updated = []byte("version: 1\ntnl:\n  " + strings.ReplaceAll(strings.TrimSuffix(string(data), "\n"), "\n", "\n  ") + "\n")
	} else {
		var root yaml.Node
		if err := yaml.Unmarshal(edit.before, &root); err != nil {
			return nil, "", err
		}
		if len(root.Content) > 0 {
			updated = insertMapping(edit.before, root.Content[0], path, value)
		}
	}
	if doc, err := config.ParseDocument(edit.path, updated); err == nil && reflect.DeepEqual(doc.TNL, &project) {
		return updated, "", nil
	}
	fallback := nestAddition(path[len(path)-1:], value)
	if strings.EqualFold(filepath.Ext(edit.path), ".json") {
		data, err := json.MarshalIndent(fallback, "", "  ")
		if err != nil {
			return nil, "", err
		}
		return nil, strings.TrimSpace(string(data[1 : len(data)-1])), nil
	}
	data, err := yamlFragment(fallback)
	return nil, strings.TrimSpace(string(data)), err
}

func insertMapping(source []byte, node *yaml.Node, path []string, value any) []byte {
	if node.Kind != yaml.MappingNode || node.Anchor != "" || len(path) == 0 {
		return nil
	}
	for i := 0; i < len(node.Content); i += 2 {
		if node.Content[i].Value == path[0] {
			return insertMapping(source, node.Content[i+1], path[1:], value)
		}
	}
	offset := 0
	for i := 1; i < node.Line; i++ {
		next := bytes.IndexByte(source[offset:], '\n')
		if next < 0 {
			return nil
		}
		offset += next + 1
	}
	fragment := nestAddition(path, value)
	if node.Style&yaml.FlowStyle != 0 {
		offset += node.Column
		if offset > len(source) || source[offset-1] != '{' {
			return nil
		}
		raw, err := json.Marshal(fragment)
		if err != nil {
			return nil
		}
		item := string(raw[1 : len(raw)-1])
		if len(node.Content) > 0 {
			item += ", "
		}
		return applyInsertions(source, []sourceInsertion{{offset, item}})
	}
	data, err := yamlFragment(fragment)
	if err != nil {
		return nil
	}
	newline := "\n"
	if bytes.Contains(source, []byte("\r\n")) {
		newline = "\r\n"
	}
	indent := strings.Repeat(" ", node.Column-1)
	text := indent + strings.ReplaceAll(strings.TrimSuffix(string(data), "\n"), "\n", newline+indent) + newline
	return applyInsertions(source, []sourceInsertion{{offset, text}})
}

package init

import (
	"bytes"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/evanw/esbuild/pkg/api"
	"github.com/tdewolff/parse/v2"
	"github.com/tdewolff/parse/v2/js"
)

// configSyntax retains source offsets rather than printing a transformed file.
// esbuild validates JavaScript and TypeScript; the lexer identifies only the
// config shapes we can edit without evaluating project code.
type configSyntax struct {
	source []byte
	tokens []configToken
}

type configToken struct {
	text       string
	start, end int
	close      int
	kind       js.TokenType
}

type configRange struct{ start, end int }

type sourceInsertion struct {
	offset int
	text   string
}

func parseConfigSyntax(source []byte, path string) (*configSyntax, bool) {
	if !utf8.Valid(source) || bytes.HasPrefix(source, []byte("#!")) {
		return nil, false
	}
	loader := api.LoaderTS
	if strings.HasSuffix(path, ".tsx") || strings.HasSuffix(path, ".jsx") {
		loader = api.LoaderTSX
	}
	input := parse.NewInputBytes(bytes.Clone(source))
	defer input.Restore()
	lexer := js.NewLexer(input)
	syntax := &configSyntax{source: source}
	var stack []int
	for {
		start := input.Offset()
		kind, text := lexer.Next()
		if kind == js.ErrorToken {
			if lexer.Err() != io.EOF || len(stack) != 0 {
				return nil, false
			}
			result := api.Transform(string(source), api.TransformOptions{Loader: loader, LogLevel: api.LogLevelSilent})
			return syntax, len(result.Errors) == 0
		}
		switch kind {
		case js.WhitespaceToken, js.LineTerminatorToken, js.CommentToken, js.CommentLineTerminatorToken:
			continue
		case js.DivToken, js.DivEqToken:
			// slash is context-sensitive. refuse ambiguous division instead of
			// guessing where a regex, and therefore an object or array, ends.
			if len(syntax.tokens) == 0 || !slices.Contains([]string{"=", ":", "(", "[", ",", "return", "=>"}, syntax.tokens[len(syntax.tokens)-1].text) {
				return nil, false
			}
			kind, text = lexer.RegExp()
			if kind == js.ErrorToken {
				return nil, false
			}
		case js.TemplateStartToken:
			// interpolated templates need expression parsing, not delimiter counting.
			return nil, false
		}
		index := len(syntax.tokens)
		syntax.tokens = append(syntax.tokens, configToken{text: string(text), start: start, end: input.Offset(), close: -1, kind: kind})
		switch string(text) {
		case "(", "[", "{":
			if len(stack) >= 128 {
				return nil, false
			}
			stack = append(stack, index)
		case ")", "]", "}":
			if len(stack) == 0 {
				return nil, false
			}
			open := stack[len(stack)-1]
			if !strings.Contains("() [] {}", syntax.tokens[open].text+string(text)) {
				return nil, false
			}
			syntax.tokens[open].close = index
			stack = stack[:len(stack)-1]
		}
	}
}

func (s *configSyntax) text(index int) string {
	if index < 0 || index >= len(s.tokens) {
		return ""
	}
	return s.tokens[index].text
}

func (s *configSyntax) next(index int) int {
	if s.tokens[index].close >= 0 {
		return s.tokens[index].close + 1
	}
	return index + 1
}

func (s *configSyntax) defaultExport() (configRange, bool) {
	for i := 0; i < len(s.tokens); i = s.next(i) {
		if s.text(i) != "export" || s.text(i+1) != "default" {
			continue
		}
		end := i + 2
		for end < len(s.tokens) && s.text(end) != ";" {
			// an export without a semicolon must be the final statement.
			if end > i+2 && slices.Contains([]string{"export", "const", "let", "var"}, s.text(end)) && !(s.text(end) == "const" && s.text(end-1) == "as") {
				return configRange{}, false
			}
			end = s.next(end)
		}
		return configRange{i + 2, end}, end > i+2
	}
	return configRange{}, false
}

func (s *configSyntax) imported(module, exported string) (string, int) {
	lastImport := -1
	for i := 0; i < len(s.tokens); i = s.next(i) {
		if s.text(i) != "import" || s.text(i+1) == "(" || s.text(i+1) == "." {
			continue
		}
		end := i + 1
		for end < len(s.tokens) && s.tokens[end].kind != js.StringToken {
			end = s.next(end)
		}
		if end == len(s.tokens) {
			continue
		}
		lastImport = s.tokens[end].end
		if s.text(end+1) == ";" {
			lastImport = s.tokens[end+1].end
		}
		if configString(s.text(end)) != module || s.text(i+1) == "type" {
			continue
		}
		if exported == "default" && js.IsIdentifier(s.tokens[i+1].kind) && s.text(i+2) != "=" {
			return s.text(i + 1), lastImport
		}
		for j := i + 1; j < end; j++ {
			if s.text(j) == exported && (s.text(j-1) == "{" || s.text(j-1) == ",") {
				if s.text(j+1) == "as" {
					return s.text(j + 2), lastImport
				}
				return exported, lastImport
			}
		}
	}
	return "", lastImport
}

func (s *configSyntax) referencesModule(module string) bool {
	for i := 0; i < len(s.tokens); i++ {
		if s.text(i) == "import" && s.text(i+1) == "type" {
			for i < len(s.tokens) && s.tokens[i].kind != js.StringToken {
				i++
			}
			continue
		}
		if s.tokens[i].kind == js.StringToken && configString(s.text(i)) == module {
			return true
		}
	}
	return false
}

func configString(text string) string {
	if len(text) < 2 || text[0] != '\'' && text[0] != '"' || text[len(text)-1] != text[0] {
		return ""
	}
	if !strings.ContainsAny(text[1:len(text)-1], "\\\r\n") {
		return text[1 : len(text)-1]
	}
	return ""
}

func (s *configSyntax) unwrap(r configRange) configRange {
	for r.start < r.end {
		if s.text(r.start) == "(" && s.tokens[r.start].close == r.end-1 {
			r.start++
			r.end--
			continue
		}
		changed := false
		for i := r.start; i < r.end; i = s.next(i) {
			if s.text(i) == "satisfies" || s.text(i) == "as" {
				r.end = i
				changed = true
				break
			}
		}
		if !changed {
			break
		}
	}
	return r
}

func (s *configSyntax) initializer(name string) (configRange, bool) {
	for i := 0; i < len(s.tokens); i = s.next(i) {
		if s.text(i) != "const" || s.text(i+1) != name {
			continue
		}
		equal := i + 2
		for equal < len(s.tokens) && s.text(equal) != "=" && s.text(equal) != ";" {
			equal = s.next(equal)
		}
		if s.text(equal) != "=" {
			return configRange{}, false
		}
		end := equal + 1
		for end < len(s.tokens) && s.text(end) != ";" {
			if end > equal+1 && slices.Contains([]string{"export", "const", "let", "var"}, s.text(end)) {
				break
			}
			end = s.next(end)
		}
		return configRange{equal + 1, end}, true
	}
	return configRange{}, false
}

func (s *configSyntax) object(r configRange, define string, seen map[string]bool) (int, bool) {
	r = s.unwrap(r)
	if r.start >= r.end || len(seen) > 16 {
		return 0, false
	}
	if s.text(r.start) == "{" && s.tokens[r.start].close == r.end-1 {
		return r.start, true
	}
	if r.end == r.start+1 && !seen[s.text(r.start)] {
		name := s.text(r.start)
		seen[name] = true
		// only edit a binding used by its declaration and this export.
		// additional uses could share, mutate, or replace the object.
		if s.count(name) != 2 {
			return 0, false
		}
		if value, ok := s.initializer(name); ok {
			return s.object(value, define, seen)
		}
	}
	if define != "" && s.text(r.start) == define && s.text(r.start+1) == "(" && s.tokens[r.start+1].close == r.end-1 {
		return s.object(configRange{r.start + 2, r.end - 1}, define, seen)
	}
	function := r.start
	if s.text(function) == "async" {
		function++
	}
	if s.text(function) == "function" {
		parameters := function + 1
		if s.text(parameters) != "(" {
			parameters++
		}
		if s.text(parameters) == "(" && s.tokens[parameters].close >= 0 {
			body := s.tokens[parameters].close + 1
			if s.text(body) == "{" {
				return s.factoryObject(configRange{body, r.end}, define, seen)
			}
		}
	}
	for i := r.start; i < r.end; i = s.next(i) {
		if s.text(i) != "=>" {
			continue
		}
		body := s.unwrap(configRange{i + 1, r.end})
		if body.start >= body.end {
			break
		}
		if s.text(i+1) != "{" {
			return s.object(body, define, seen)
		}
		return s.factoryObject(body, define, seen)
	}
	return 0, false
}

func (s *configSyntax) factoryObject(body configRange, define string, seen map[string]bool) (int, bool) {
	// only a single terminal return is unambiguous; nested/conditional
	// returns and arbitrary factory control flow remain manual.
	if s.tokens[body.start].close != body.end-1 {
		return 0, false
	}
	returns, selected := 0, -1
	for j := body.start + 1; j < body.end-1; j++ {
		if s.text(j) == "return" {
			returns++
		}
	}
	for j := body.start + 1; j < body.end-1; j = s.next(j) {
		if slices.Contains([]string{"if", "for", "while", "switch", "try", "throw"}, s.text(j)) {
			return 0, false
		}
		if s.text(j) == "return" {
			selected = j + 1
		}
	}
	end := body.end - 1
	if s.text(end-1) == ";" {
		end--
	}
	if returns == 1 && selected >= 0 && selected < end && !bytes.ContainsAny(s.source[s.tokens[selected-1].end:s.tokens[selected].start], "\r\n") {
		return s.object(configRange{selected, end}, define, seen)
	}
	return 0, false
}

func (s *configSyntax) count(text string) int {
	return s.countOutside(text, configRange{})
}

func (s *configSyntax) countOutside(text string, excluded configRange) int {
	count := 0
	for i, token := range s.tokens {
		if token.text == text && (i < excluded.start || i >= excluded.end) {
			count++
		}
	}
	return count
}

// members accepts literal properties only. spreads, accessors, computed keys,
// and duplicate names can change the effective value and must not be guessed.
func (s *configSyntax) members(open int) (map[string]configRange, bool) {
	members := map[string]configRange{}
	for i, end := open+1, s.tokens[open].close; i < end; {
		name := s.text(i)
		if s.tokens[i].kind == js.StringToken {
			name = configString(name)
		} else if !js.IsIdentifier(s.tokens[i].kind) && s.tokens[i].kind < js.ReservedToken {
			return nil, false
		}
		if name == "" || s.text(i+1) != ":" {
			return nil, false
		}
		if _, found := members[name]; found {
			return nil, false
		}
		start := i + 2
		i = start
		for i < end && s.text(i) != "," {
			i = s.next(i)
		}
		members[name] = configRange{start, i}
		if i < end {
			i++
		}
	}
	return members, true
}

func (s *configSyntax) containsCall(r configRange, helper string) bool {
	for i := r.start; i+1 < r.end; i++ {
		if helper != "" && s.text(i) == helper && s.text(i+1) == "(" {
			return true
		}
	}
	return false
}

func (s *configSyntax) wrapperCall(r configRange, helper string, seen map[string]bool) (int, bool) {
	r = s.unwrap(r)
	if r.start >= r.end || len(seen) > 16 {
		return 0, false
	}
	if r.end == r.start+1 && !seen[s.text(r.start)] {
		name := s.text(r.start)
		seen[name] = true
		value, found := s.initializer(name)
		if found {
			return s.wrapperCall(value, helper, seen)
		}
		return 0, false
	}
	// wrapper composition passes the configuration as its first argument.
	// a call merely appearing in another property or argument is not proof.
	if r.start+2 >= r.end || s.text(r.start+1) != "(" || s.tokens[r.start+1].close != r.end-1 {
		return 0, false
	}
	if s.text(r.start) == helper {
		return r.start + 1, true
	}
	end := r.start + 2
	for end < r.end-1 && s.text(end) != "," {
		end = s.next(end)
	}
	return s.wrapperCall(configRange{r.start + 2, end}, helper, seen)
}

func (s *configSyntax) callArguments(open int) []configRange {
	var args []configRange
	for i, end := open+1, s.tokens[open].close; i < end; {
		start := i
		for i < end && s.text(i) != "," {
			i = s.next(i)
		}
		args = append(args, configRange{start, i})
		i++
	}
	return args
}

func (s *configSyntax) selectedService(framework string) string {
	module, exported := "@madebyentropy/tnl/vite", "default"
	if framework == "next" {
		module, exported = "@madebyentropy/tnl/next", "withTnl"
	}
	helper, _ := s.imported(module, exported)
	if helper == "" {
		helper, _ = s.imported(strings.Replace(module, "@madebyentropy/", "@tnldotdev/", 1), exported)
	}
	selected := ""
	for i := 0; i+1 < len(s.tokens); i++ {
		if helper == "" || s.text(i) != helper || s.text(i+1) != "(" {
			continue
		}
		args := s.callArguments(i + 1)
		index := 0
		if framework == "next" {
			index = 1
		}
		if len(args) <= index {
			return ""
		}
		options := s.unwrap(args[index])
		if s.text(options.start) != "{" || s.tokens[options.start].close != options.end-1 {
			return ""
		}
		members, ok := s.members(options.start)
		value, found := members["service"]
		if !ok || !found || value.end != value.start+1 {
			return ""
		}
		name := configString(s.text(value.start))
		if name == "" || selected != "" && name != selected {
			return ""
		}
		selected = name
	}
	return selected
}

func (s *configSyntax) selectService(open int, framework, service string) ([]sourceInsertion, string) {
	args := s.callArguments(open)
	selected := 0
	if framework == "next" {
		selected = 1
	}
	property := "service: " + strconv.Quote(service)
	if len(args) <= selected {
		prefix := ""
		if len(args) != 0 {
			prefix = ", "
			if s.text(s.tokens[open].close-1) == "," {
				prefix = " "
			}
		} else if framework == "next" {
			prefix = "{}, "
		}
		return []sourceInsertion{{s.tokens[s.tokens[open].close].start, prefix + "{ " + property + " }"}}, ""
	}
	options := s.unwrap(args[selected])
	if s.text(options.start) != "{" || s.tokens[options.start].close != options.end-1 {
		return nil, "The existing integration uses dynamic options. Set its service option manually; init left it unchanged."
	}
	members, ok := s.members(options.start)
	if !ok {
		return nil, "The existing integration has ambiguous options. Set its service option manually; init left it unchanged."
	}
	if value, found := members["service"]; found {
		if value.end == value.start+1 && configString(s.text(value.start)) == service {
			return nil, ""
		}
		return nil, fmt.Sprintf("The existing integration already selects a different or dynamic service. Keep its options and set service to %q manually.", service)
	}
	return s.appendItem(options.start, property), ""
}

func (s *configSyntax) uniqueName(preferred string) string {
	for suffix := 0; ; suffix++ {
		name := preferred
		if suffix != 0 {
			name += strconv.Itoa(suffix)
		}
		if !slices.ContainsFunc(s.tokens, func(t configToken) bool { return t.text == name }) {
			return name
		}
	}
}

func (s *configSyntax) appendItem(open int, fragment string) []sourceInsertion {
	close := s.tokens[open].close
	last := close - 1
	empty := last == open
	trailing := !empty && s.text(last) == ","
	offset := s.tokens[close].start
	if !bytes.Contains(s.source[s.tokens[open].end:offset], []byte("\n")) && !empty &&
		len(bytes.TrimSpace(s.source[s.tokens[last].end:offset])) == 0 {
		insertion := ", " + fragment
		if trailing {
			insertion = " " + fragment + ","
		}
		return []sourceInsertion{{s.tokens[last].end, insertion}}
	}
	var edits []sourceInsertion
	if !empty && !trailing {
		edits = append(edits, sourceInsertion{s.tokens[last].end, ","})
	}
	insertion := " " + fragment
	if empty {
		insertion = fragment
	}
	if trailing {
		insertion += ","
	}
	if bytes.Contains(s.source[s.tokens[open].end:offset], []byte("\n")) {
		newline := "\n"
		if bytes.Contains(s.source, []byte("\r\n")) {
			newline = "\r\n"
		}
		closing := jsoncIndent(s.source, offset)
		indent := closing + "  "
		if !empty {
			if first := jsoncIndent(s.source, s.tokens[open+1].start); len(first) > len(closing) {
				indent = first
			}
		}
		// the closing line's indentation is already present before offset.
		insertion = strings.TrimPrefix(indent, closing) + fragment + "," + newline + closing
	}
	return append(edits, sourceInsertion{offset, insertion})
}

func (s *configSyntax) addImport(module, exported, local string) sourceInsertion {
	_, offset := s.imported("", "")
	quote, semicolon, newline := `"`, ";", "\n"
	for _, token := range s.tokens {
		if token.kind == js.StringToken {
			quote = token.text[:1]
			break
		}
	}
	if bytes.Contains(s.source, []byte("\r\n")) {
		newline = "\r\n"
	}
	if offset >= 0 && (offset == 0 || s.source[offset-1] != ';') {
		semicolon = ""
	}
	binding := local
	if exported != "default" {
		binding = "{ " + exported
		if local != exported {
			binding += " as " + local
		}
		binding += " }"
	}
	text := "import " + binding + " from " + quote + module + quote + semicolon
	if offset < 0 {
		offset = 0
		if bytes.HasPrefix(s.source, []byte("\xef\xbb\xbf")) {
			offset = 3
		}
		text += newline
	} else {
		text = newline + text
	}
	return sourceInsertion{offset, text}
}

func applyInsertions(source []byte, edits []sourceInsertion) []byte {
	slices.SortStableFunc(edits, func(a, b sourceInsertion) int { return a.offset - b.offset })
	result := make([]byte, 0, len(source)+128)
	offset := 0
	for _, edit := range edits {
		result = append(result, source[offset:edit.offset]...)
		result = append(result, edit.text...)
		offset = edit.offset
	}
	return append(result, source[offset:]...)
}

func editFrameworkConfig(source []byte, path, framework, service string, explicit ...bool) ([]byte, string) {
	syntax, ok := parseConfigSyntax(source, path)
	if !ok {
		return nil, "The config uses syntax init cannot safely edit."
	}
	export, ok := syntax.defaultExport()
	if !ok {
		return nil, "Init needs an unambiguous ESM default export; CommonJS and re-exported configs need manual setup."
	}
	module, exported, preferred := "@madebyentropy/tnl/vite", "default", "tnl"
	if framework == "next" {
		module, exported, preferred = "@madebyentropy/tnl/next", "withTnl", "withTnl"
	}
	helper, _ := syntax.imported(module, exported)
	legacyModule := strings.Replace(module, "@madebyentropy/", "@tnldotdev/", 1)
	legacyHelper, _ := syntax.imported(legacyModule, exported)
	if helper != "" && legacyHelper != "" {
		return nil, "More than one tnl framework import was found. Keep the intended integration and configure it manually."
	}
	if helper == "" {
		helper = legacyHelper
	}
	existingHelper := helper != ""
	if !existingHelper && (syntax.referencesModule(module) || syntax.referencesModule(legacyModule)) {
		return nil, "An existing tnl module reference uses a form init cannot safely match; the file was left unchanged."
	}
	if helper == "" {
		helper = syntax.uniqueName(preferred)
	}
	options := ""
	if service != "" {
		options = "{ service: " + strconv.Quote(service) + " }"
	}
	var edits []sourceInsertion
	if framework == "next" {
		if open, found := syntax.wrapperCall(export, helper, map[string]bool{}); existingHelper && found {
			if len(explicit) == 0 || !explicit[0] {
				return nil, ""
			}
			selection, action := syntax.selectService(open, framework, service)
			if len(selection) == 0 {
				return nil, action
			}
			result := applyInsertions(source, selection)
			if _, valid := parseConfigSyntax(result, path); !valid {
				return nil, "Init could not validate the service selection; the file was left unchanged."
			}
			return result, ""
		}
		if existingHelper && syntax.containsCall(configRange{0, len(syntax.tokens)}, helper) {
			return nil, "An existing withTnl call is not an unambiguous config wrapper; init left it unchanged."
		}
		function := export.start
		if syntax.text(function) == "async" {
			function++
		}
		if syntax.text(function) == "function" {
			name := function + 1
			if syntax.text(name) == "*" {
				name++
			}
			if syntax.text(name) != "(" && syntax.count(syntax.text(name)) > 1 {
				return nil, "The named config function has additional references. Keep its declaration and wrap a separate default export with withTnl manually."
			}
		}
		suffix := ")"
		if options != "" {
			suffix = ", " + options + suffix
		}
		edits = append(edits, sourceInsertion{syntax.tokens[export.start].start, helper + "("}, sourceInsertion{syntax.tokens[export.end-1].end, suffix})
	} else {
		define, _ := syntax.imported("vite", "defineConfig")
		object, found := syntax.object(export, define, map[string]bool{})
		if !found {
			return nil, "Init cannot find one statically declared Vite config object."
		}
		members, found := syntax.members(object)
		if !found {
			return nil, "The Vite config has spreads, computed properties, or another ambiguous property."
		}
		call := helper + "(" + options + ")"
		if plugins, found := members["plugins"]; found {
			plugins = syntax.unwrap(plugins)
			if syntax.text(plugins.start) != "[" || syntax.tokens[plugins.start].close != plugins.end-1 {
				return nil, "The Vite plugins value is not a literal array."
			}
			for i := plugins.start + 1; i < plugins.end-1; {
				end := i
				for end < plugins.end-1 && syntax.text(end) != "," {
					end = syntax.next(end)
				}
				if slices.ContainsFunc(syntax.tokens[i:end], func(token configToken) bool { return token.text == helper }) {
					if syntax.text(i) == helper && syntax.text(i+1) == "(" && syntax.tokens[i+1].close == end-1 {
						// outside this call, only the import binding is
						// unambiguous. other uses may shadow or alias it.
						if syntax.countOutside(helper, configRange{i, end}) != 1 {
							return nil, "The tnl import has other uses or may be shadowed; configure the plug-in manually."
						}
						if len(explicit) != 0 && explicit[0] {
							selection, action := syntax.selectService(i+1, framework, service)
							if len(selection) != 0 {
								result := applyInsertions(source, selection)
								if _, valid := parseConfigSyntax(result, path); !valid {
									return nil, "Init could not validate the service selection; the file was left unchanged."
								}
								return result, ""
							}
							return nil, action
						}
						return nil, ""
					}
					return nil, "An existing tnl plug-in is conditional or wrapped; init left it unchanged."
				}
				if syntax.text(i) == "..." {
					return nil, "The Vite plugins array includes a spread; init cannot check it for an existing tnl plug-in."
				}
				i = end + 1
			}
			edits = syntax.appendItem(plugins.start, call)
		} else {
			edits = syntax.appendItem(object, "plugins: ["+call+"]")
		}
		if existingHelper && syntax.count(helper) != 1 {
			return nil, "The tnl import is used outside a directly matched plug-in; init left it unchanged."
		}
	}
	if !existingHelper {
		edits = append(edits, syntax.addImport(module, exported, helper))
	}
	result := applyInsertions(source, edits)
	if _, valid := parseConfigSyntax(result, filepath.Base(path)); !valid {
		return nil, fmt.Sprintf("Init could not validate the proposed %s edit; the file was left unchanged.", framework)
	}
	return result, ""
}

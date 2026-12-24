// Package falsedooryaml loads falsedoor.yaml (the language-neutral Falsedoor config, schema in
// sdk/falsedoor/schema/falsedoor.schema.json) into an falsedoor.Config. It is a separate package so that the core
// falsedoor package stays standard-library only; this one adds a YAML parser.
package falsedooryaml

import (
	"os"
	"path/filepath"

	falsedoor "github.com/samanx10/falsedoor/sdk/go"
	"go.yaml.in/yaml/v3"
)

// Parse parses falsedoor.yaml text. name is used in error messages. Errors are *falsedoor.ConfigError with
// code E_CONFIG_INVALID (bad YAML or shape) or the codes falsedoor.New uses.
func Parse(data []byte, name string) (falsedoor.Config, error) {
	var doc any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return falsedoor.Config{}, &falsedoor.ConfigError{Code: "E_CONFIG_INVALID", Message: name + " is not valid YAML: " + err.Error()}
	}
	var m map[string]any
	switch d := doc.(type) {
	case nil:
	case map[string]any:
		m = d
	default:
		return falsedoor.Config{}, &falsedoor.ConfigError{Code: "E_CONFIG_INVALID", Message: name + ": (root): Invalid input: expected object."}
	}
	return falsedoor.ConfigFromMap(m, name)
}

// LoadYAML reads an falsedoor.yaml file into an falsedoor.Config.
func LoadYAML(path string) (falsedoor.Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return falsedoor.Config{}, err
	}
	return Parse(data, filepath.Base(path))
}

// New reads an falsedoor.yaml file and builds the middleware:
//
//	m, err := falsedooryaml.New("falsedoor.yaml")
//	http.ListenAndServe(":8080", m.Handler(app))
func New(path string) (*falsedoor.Middleware, error) {
	cfg, err := LoadYAML(path)
	if err != nil {
		return nil, err
	}
	return falsedoor.New(cfg)
}

package models

import (
	"encoding/json"
	"time"
)

// Template is a reusable host or route configuration with {{variables}}.
type Template struct {
	ID          int64           `json:"id"`   // negative = built in
	Kind        string          `json:"kind"` // host | route
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Variables   []TemplateVar   `json:"variables"`
	Body        json.RawMessage `json:"body"` // host or route JSON; a host may carry "routes"
	BuiltIn     bool            `json:"built_in"`
	Category    string          `json:"category,omitempty"` // built-in templates: Media, Network...
	CreatedAt   time.Time       `json:"created_at"`
	UpdatedAt   time.Time       `json:"updated_at"`
}

// TemplateVar is a value asked for when a template is used.
type TemplateVar struct {
	Name     string `json:"name"` // used as {{name}} in the body
	Label    string `json:"label"`
	Default  string `json:"default"`
	Required bool   `json:"required"`
	Help     string `json:"help,omitempty"`
}

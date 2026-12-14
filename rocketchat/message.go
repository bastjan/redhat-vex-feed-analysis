package rocketchat

import (
	_ "embed"
	"strings"
	"text/template"

	"github.com/Masterminds/sprig/v3"
)

//go:embed message.md.tmpl
var msgTmpl string

type MessageData struct {
	ID                 string
	Title              string
	CVSS3BaseScore     float64
	AggregateSeverity  string
	InitialReleaseDate string
}

func Message(d MessageData) (string, error) {
	tmpl, err := template.New("message").Funcs(sprig.TxtFuncMap()).Parse(msgTmpl)
	if err != nil {
		return "", err
	}
	var resultBuilder strings.Builder
	err = tmpl.Execute(&resultBuilder, d)
	if err != nil {
		return "", err
	}
	return resultBuilder.String(), nil
}

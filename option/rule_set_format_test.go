package option

import (
	"strings"
	"testing"

	"github.com/sagernet/sing/common/json"
)

func TestRuleSetLocalFormatUsesFilesystemPath(t *testing.T) {
	for _, testCase := range []struct{ raw, format string }{
		{`{"type":"local","tag":"test","path":"C:\\Users\\runner\\rules.json"}`, "source"},
		{`{"type":"local","tag":"test","path":"C:\\Users\\runner\\rules.srs"}`, "binary"},
		{`{"type":"local","tag":"test","path":"/tmp/rules#1.json"}`, "source"},
		{`{"type":"remote","tag":"test","url":"https://example.com/rules.srs?download=1"}`, "binary"},
	} {
		var parsed RuleSet
		if err := json.Unmarshal([]byte(testCase.raw), &parsed); err != nil {
			t.Fatalf("%s: %v", testCase.raw, err)
		}
		if parsed.Format != testCase.format {
			t.Fatalf("%s: format %q, want %q", testCase.raw, parsed.Format, testCase.format)
		}
		data, err := json.Marshal(parsed)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), `"format"`) {
			t.Fatalf("%s: inferred format was serialized: %s", testCase.raw, data)
		}
	}
}

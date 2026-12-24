package demibase

import (
	"os"
	"regexp"
	"testing"
)

// A release names its own version in several files, which are bumped by hand.
func TestVersionReferencesAgree(t *testing.T) {
	re := regexp.MustCompile(`(?:sizecheck@|macapp@|go-check\.yml@|default: )(v\d+\.\d+\.\d+)`)
	var want string
	for _, path := range []string{"README.md", "mk/ci.mk", "mk/release.mk", ".github/workflows/go-check.yml"} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		found := re.FindAllStringSubmatch(string(data), -1)
		if len(found) == 0 {
			t.Errorf("%s: no version reference", path)
		}
		for _, m := range found {
			if want == "" {
				want = m[1]
			}
			if m[1] != want {
				t.Errorf("%s: %q, but other references say %s", path, m[0], want)
			}
		}
	}
}

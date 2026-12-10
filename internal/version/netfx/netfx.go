// Package netfx compares .NET Framework file versions such as "4.8.4813.0"
// or "2.0.50727.9192". MSRC states each .NET Framework fix as the file
// version its update ships, and the collector reports the highest file
// version of the installed framework, so "installed < fixed" is a plain
// numeric comparison of the four parts.
//
// The 4.x line and the 3.5 line (2.0.50727.x files) are separate products:
// versions of different lines are not comparable and Compare returns
// ErrLineMismatch instead of guessing.
package netfx

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/s4e-io/openness-resolver/internal/version"
)

// Ecosystem is the comparator id used in rules and findings.
const Ecosystem = "netfx"

// ErrLineMismatch is returned for versions of different framework lines.
var ErrLineMismatch = errors.New("netfx: versions of different .NET Framework lines are not comparable")

// Parse splits "a.b.c.d" into four non-negative integers.
func Parse(s string) ([4]int, error) {
	var out [4]int
	parts := strings.Split(strings.TrimSpace(s), ".")
	if len(parts) != 4 {
		return out, fmt.Errorf("netfx: %q is not a four-part version", s)
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, fmt.Errorf("netfx: bad part %q in %q", p, s)
		}
		out[i] = n
	}
	return out, nil
}

// Line names the framework line of a version: "3.5" for 2.0.50727.x files,
// "4" for 4.x files, "" otherwise.
func Line(v [4]int) string {
	switch {
	case v[0] == 2 && v[1] == 0 && v[2] == 50727:
		return "3.5"
	case v[0] == 4:
		return "4"
	}
	return ""
}

// Comparator implements version.VersionComparator.
type Comparator struct{}

func (Comparator) Ecosystem() string { return Ecosystem }

func (Comparator) Compare(installed, fixed string) (int, error) {
	a, err := Parse(installed)
	if err != nil {
		return 0, err
	}
	b, err := Parse(fixed)
	if err != nil {
		return 0, err
	}
	if la, lb := Line(a), Line(b); la == "" || la != lb {
		return 0, fmt.Errorf("%w: installed %s, fixed %s", ErrLineMismatch, installed, fixed)
	}
	for i := range a {
		switch {
		case a[i] < b[i]:
			return -1, nil
		case a[i] > b[i]:
			return 1, nil
		}
	}
	return 0, nil
}

// ReleaseFamily maps the NDP\v4\Full Release value to the 4.x product MSRC
// names ("4.8.1", "4.8", "4.7.2", ...). Values are the documented minimums
// (learn.microsoft.com/dotnet/framework/install/how-to-determine-which-versions-are-installed).
// It returns "" for releases older than 4.6.2, which receive no fixes.
func ReleaseFamily(release int) string {
	switch {
	case release >= 533320:
		return "4.8.1"
	case release >= 528040:
		return "4.8"
	case release >= 461808:
		return "4.7.2"
	case release >= 461308:
		return "4.7.1"
	case release >= 460798:
		return "4.7"
	case release >= 394802:
		return "4.6.2"
	}
	return ""
}

func init() { version.Register(Comparator{}) }

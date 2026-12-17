package ci

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// NoticesFile is the name of the generated third-party notices file. It is
// generated (make notices, the image build, the release archives) and never
// committed.
const NoticesFile = "THIRD_PARTY_NOTICES"

// CollectorNotices is the repository path of the browser collector's own
// notices: the licence texts of the code it vendors (its MD5), which the
// binary carries in the collector build it embeds.
const CollectorNotices = "collector/browser/THIRD_PARTY_NOTICES"

// noticesWidth is the width of the generated file's rules and wrapped text.
const noticesWidth = 78

// noticeMarker matches the line that opens or closes one verbatim file in
// the generated notices: "----- begin LICENSE -----", "----- end LICENSE
// -----", padded with dashes.
var noticeMarker = regexp.MustCompile(`^-{3,} (begin|end) (\S(?:.*\S)?) -{3,}$`)

// WriteNotices writes the third-party notices of the binary to w: every
// module of checked (CheckLicenses over LinkedModules for targets, the
// standard library last), each with the licences its files hold and the
// full text of every licence and notice file that covers its linked
// packages, then the browser collector's notices (collector, the text of
// CollectorNotices). Each file's text stands between a begin and an end
// marker line that name it, exactly as the module ships it (a missing final
// newline added). The output depends only on its inputs and on the files'
// contents: no time, no absolute path and no Go version, so two runs over
// one dependency set give the same bytes. A module that fails the licence
// check, a list without the standard library, an empty collector text or a
// text holding a marker line is refused, and nothing is written.
func WriteNotices(w io.Writer, checked []ModuleLicenses, targets []Target, collector []byte) error {
	if len(checked) == 0 || checked[len(checked)-1].Module.Path != StdModule {
		return errors.New("notices: the module list must end with the standard library (LinkedModules)")
	}
	if len(targets) == 0 {
		return errors.New("notices: no release target")
	}
	var failed []string
	for _, ml := range checked {
		if len(ml.Problems) > 0 {
			failed = append(failed, ml.Module.Path)
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("notices: %d modules fail the licence check (%s): make licenses names why", len(failed), strings.Join(failed, ", "))
	}
	if len(bytes.TrimSpace(collector)) == 0 {
		return fmt.Errorf("notices: the collector's notices (%s) are empty", CollectorNotices)
	}
	if err := checkNoMarker(CollectorNotices, collector); err != nil {
		return err
	}

	var b bytes.Buffer
	writeNoticesHeader(&b, checked, targets)
	for i, ml := range checked {
		m := ml.Module
		heading := fmt.Sprintf("%d. %s %s", i+1, m.Path, m.Version)
		if m.Path == StdModule {
			heading = fmt.Sprintf("%d. The Go standard library", i+1)
		}
		writeSectionHeading(&b, heading)
		fmt.Fprintf(&b, "Licences: %s\n", strings.Join(ml.IDs(), ", "))
		if m.Path == StdModule {
			b.WriteString("\n")
			writeWrapped(&b, "The Go standard library and runtime of the Go release that built the binary: the Go project's licence and those of the golang.org/x packages it vendors.")
		}
		for _, f := range slices.Sorted(maps.Keys(m.Excluded)) {
			b.WriteString("\n")
			writeWrapped(&b, "Not included: "+f+": "+m.Excluded[f]+".")
		}
		b.WriteString("\n")
		for _, f := range append(append([]string{}, m.LicenseFiles...), m.NoticeFiles...) {
			data, err := os.ReadFile(filepath.Join(m.Dir, filepath.FromSlash(f)))
			if err != nil {
				return fmt.Errorf("notices: %s: %w", m.Path, err)
			}
			if err := checkNoMarker(m.Path+" "+f, data); err != nil {
				return err
			}
			writeBlock(&b, f, data)
		}
	}
	writeSectionHeading(&b, fmt.Sprintf("%d. The browser collector's vendored code", len(checked)+1))
	writeWrapped(&b, "The binary embeds the browser collector build (collector/browser, npm @signalgate/oss-browser), which has no runtime dependency and vendors the code below. These are the collector's own notices, as its package ships them.")
	b.WriteString("\n")
	writeBlock(&b, CollectorNotices, collector)
	_, err := w.Write(b.Bytes())
	return err
}

func writeNoticesHeader(b *bytes.Buffer, checked []ModuleLicenses, targets []Target) {
	title := "SignalGate Open Source: third-party notices"
	fmt.Fprintf(b, "%s\n%s\n\n", title, strings.Repeat("=", len(title)))
	names := make([]string, len(targets))
	for i, t := range targets {
		names[i] = t.String()
	}
	for _, p := range []string{
		"SignalGate Open Source is licensed under the Apache License, Version 2.0 (the files LICENSE and NOTICE, which ship with this file). The signalgate binary, and the container image that carries it, also include the third-party software below: the Go modules the binary links, the Go standard library, and the code that the browser collector embedded in the binary vendors.",
		"Each section names a module, its version and the licences of its files, then gives the full text of every licence and notice file that covers the packages the binary links, exactly as the module ships it, between a begin and an end line that name the file. The list covers the release builds: " + joinAnd(names) + ", with CGO_ENABLED=0.",
		"This file is generated from go list and the Go module cache by `make notices`, which also checks every licence against the project's allowlist; do not edit it by hand.",
	} {
		writeWrapped(b, p)
		b.WriteString("\n")
	}
	b.WriteString("Contents\n\n")
	width := len(fmt.Sprint(len(checked) + 1))
	for i, ml := range checked {
		name := ml.Module.Path + " " + ml.Module.Version
		if ml.Module.Path == StdModule {
			name = "The Go standard library"
		}
		fmt.Fprintf(b, "  %*d. %s (%s)\n", width, i+1, name, strings.Join(ml.IDs(), ", "))
	}
	fmt.Fprintf(b, "  %*d. The browser collector's vendored code\n", width, len(checked)+1)
}

func writeSectionHeading(b *bytes.Buffer, heading string) {
	rule := strings.Repeat("=", noticesWidth)
	fmt.Fprintf(b, "\n\n%s\n%s\n%s\n\n", rule, heading, rule)
}

// writeBlock writes one file's text between its begin and end markers.
func writeBlock(b *bytes.Buffer, name string, data []byte) {
	b.WriteString(markerLine("begin", name))
	b.Write(data)
	if len(data) > 0 && data[len(data)-1] != '\n' {
		b.WriteString("\n")
	}
	b.WriteString(markerLine("end", name))
	b.WriteString("\n")
}

// markerLine is "----- begin NAME -----", padded with dashes to the file's
// width (at least three on each side).
func markerLine(kind, name string) string {
	label := " " + kind + " " + name + " "
	pad := noticesWidth - len(label)
	left := max(pad/2, 3)
	right := max(pad-pad/2, 3)
	return strings.Repeat("-", left) + label + strings.Repeat("-", right) + "\n"
}

// checkNoMarker refuses a text that holds a line the notices use as a
// marker, so every block of the generated file ends where its end line says.
func checkNoMarker(what string, data []byte) error {
	for i, line := range strings.Split(string(data), "\n") {
		if noticeMarker.MatchString(strings.TrimRight(line, "\r")) {
			return fmt.Errorf("notices: %s: line %d reads like a block marker of the notices file", what, i+1)
		}
	}
	return nil
}

// writeWrapped writes a paragraph wrapped at the file's width.
func writeWrapped(b *bytes.Buffer, text string) {
	n := 0
	for _, w := range strings.Fields(text) {
		switch {
		case n == 0:
		case n+1+len(w) > noticesWidth:
			b.WriteString("\n")
			n = 0
		default:
			b.WriteString(" ")
			n++
		}
		b.WriteString(w)
		n += len(w)
	}
	b.WriteString("\n")
}

// joinAnd joins names as "a, b and c".
func joinAnd(names []string) string {
	switch len(names) {
	case 0:
		return ""
	case 1:
		return names[0]
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

// NoticeBlock is one verbatim file of a generated notices file: the section
// it belongs to (its heading without the number: a module path and version,
// "The Go standard library" or "The browser collector's vendored code"),
// the file's name and the byte range of its text (from the line after the
// begin marker to the end marker).
type NoticeBlock struct {
	Section, File string
	Start, End    int
}

// ParseNotices reads the blocks of a notices file WriteNotices wrote, in
// order. A marker without its pair, or a block outside every section, is an
// error.
func ParseNotices(text string) ([]NoticeBlock, error) {
	var out []NoticeBlock
	section := ""
	var open *NoticeBlock
	lines := strings.SplitAfter(text, "\n")
	off := 0
	rule := strings.Repeat("=", noticesWidth)
	for i, line := range lines {
		bare := strings.TrimRight(line, "\n")
		if open == nil && bare == rule && i+2 < len(lines) && strings.TrimRight(lines[i+2], "\n") == rule {
			heading := strings.TrimRight(lines[i+1], "\n")
			if _, rest, ok := strings.Cut(heading, ". "); ok {
				section = rest
			}
		}
		if m := noticeMarker.FindStringSubmatch(bare); m != nil {
			switch {
			case m[1] == "begin" && open == nil:
				if section == "" {
					return nil, fmt.Errorf("notices: line %d: a block outside every section", i+1)
				}
				open = &NoticeBlock{Section: section, File: m[2], Start: off + len(line)}
			case m[1] == "end" && open != nil && open.File == m[2]:
				open.End = off
				out = append(out, *open)
				open = nil
			default:
				return nil, fmt.Errorf("notices: line %d: an unpaired %s marker for %s", i+1, m[1], m[2])
			}
		}
		off += len(line)
	}
	if open != nil {
		return nil, fmt.Errorf("notices: the block of %s in %s has no end marker", open.File, open.Section)
	}
	return out, nil
}

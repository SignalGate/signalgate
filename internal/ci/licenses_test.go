package ci

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The licence texts the classifier is tested on, laid out as licence
// files are (copyright lines, line breaks, punctuation), with made-up
// holders.
const (
	testMIT = `MIT License

Copyright (c) 2024 Example Holder

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
`
	testBSD3 = `Copyright (c) 2009 Example Holder. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the name of Example Holder nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
`
	testISC = `ISC License

Copyright (c) 2015 Example Holder

Permission to use, copy, modify, and/or distribute this software for any
purpose with or without fee is hereby granted, provided that the above
copyright notice and this permission notice appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
`
	testPostgreSQL = `Portions Copyright (c) 1996-2020, Example Development Group

Permission to use, copy, modify, and distribute this software and its
documentation for any purpose, without fee, and without a written agreement
is hereby granted, provided that the above copyright notice and this
paragraph and the following two paragraphs appear in all copies.

IN NO EVENT SHALL EXAMPLE UNIVERSITY BE LIABLE TO ANY PARTY FOR DIRECT,
INDIRECT, SPECIAL, INCIDENTAL, OR CONSEQUENTIAL DAMAGES, INCLUDING LOST
PROFITS, ARISING OUT OF THE USE OF THIS SOFTWARE AND ITS DOCUMENTATION, EVEN
IF EXAMPLE UNIVERSITY HAS BEEN ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

EXAMPLE UNIVERSITY SPECIFICALLY DISCLAIMS ANY WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
PARTICULAR PURPOSE. THE SOFTWARE PROVIDED HEREUNDER IS ON AN "AS IS" BASIS,
AND EXAMPLE UNIVERSITY HAS NO OBLIGATIONS TO PROVIDE MAINTENANCE, SUPPORT,
UPDATES, ENHANCEMENTS, OR MODIFICATIONS.
`
	testApacheNotice = `Copyright 2020 Example Holder

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
`
	// A made-up licence outside the allowlist, named as a real one is.
	testMPLLike = `Mozilla Public License Version 2.0
==================================

This stand-in names the licence the check must refuse; the words that
follow are this test's own and only need to be there.
`
	testGPLLike = `GNU GENERAL PUBLIC LICENSE
Version 3, 29 June 2007

A stand-in for a copyleft licence: the title is what the check looks for.
`
	// Terms no allowed licence holds, long enough to be more than notes,
	// and with none of the restriction words, so only the note budget
	// refuses them.
	testCustomTerms = `Additional terms. You may not use this software in a product with
more than ten users, offer it to others as a service over a network, or
ship it inside a device, without a separate written agreement with the
holder. Any redistribution must keep this paragraph and carry the same
terms, and any change to the software must be published under these same
terms within thirty days of its first distribution to any party, whatever
the form of that distribution. These terms survive any other permission
given above or below them.
`
	// A paragraph that names licences outside the allowlist, written into
	// an allowed licence's text.
	testDeniedParagraph = `
Notwithstanding the above, the Software is provided under the Commons Clause:
the grant does not include the right to Sell the Software. Changes to it are
also subject to the GNU General Public License version 3, and files that
carry a notice saying so are under the Mozilla Public License.

`
	// A short restriction that names no licence and has none of the
	// restriction words, written into an allowed licence's text: only the
	// count of inserted words refuses it.
	testRestriction = `
No one may use the Software in a product with more than ten users
without a separate written agreement with the holder.

`
	// A one-line paragraph led by "Copyright", with none of the
	// restriction words: a copyright line only in its first word.
	testCopyrightLed = "Copyright notwithstanding, the grant above does not cover any use of the Software in a product " +
		"that has more than ten users, nor shipping it inside a device, nor offering it to others as a service " +
		"over a network, and each copy must carry this paragraph.\n"
	// The same paragraph as a "(c)" list item.
	testListItem = "(c) the grant above does not cover any use of the Software in a product that has more than ten " +
		"users, nor shipping it inside a device, nor offering it to others as a service over a network.\n"
	// Lines that each hold "authors" or "rights", with none of the
	// restriction words, after a licence: notes, more than the budget.
	testAttribution = `
The authors add: the rights granted above do not cover any use of the
Software in a product that has more than ten users; the authors keep the
rights to any such use, to shipping the Software inside a device and to
offering it to others as a service over a network, which the authors do
not grant here; the authors also keep every right to change these terms
for any later copy, and the rights above end for anyone who breaks them.
`
	// The original four-clause BSD licence: BSD-3-Clause plus the
	// advertising clause.
	testBSD4 = `Copyright (c) 1998 Example Holder. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions
are met:
1. Redistributions of source code must retain the above copyright
   notice, this list of conditions and the following disclaimer.
2. Redistributions in binary form must reproduce the above copyright
   notice, this list of conditions and the following disclaimer in the
   documentation and/or other materials provided with the distribution.
3. All advertising materials mentioning features or use of this software
   must display the following acknowledgement:
   This product includes software developed by Example Holder.
4. Neither the name of Example Holder nor the names of its contributors
   may be used to endorse or promote products derived from this software
   without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY EXAMPLE HOLDER AND CONTRIBUTORS ` + "``AS IS''" + ` AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
ARE DISCLAIMED. IN NO EVENT SHALL EXAMPLE HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
SUCH DAMAGE.
`
)

// insertBefore is text with insert placed before the first occurrence of
// at, which must be there.
func insertBefore(t *testing.T, text, at, insert string) string {
	t.Helper()
	i := strings.Index(text, at)
	if i < 0 {
		t.Fatalf("the stand-in does not hold %q", at)
	}
	return text[:i] + insert + text[i:]
}

// apacheFilled is the Apache License as projects copy it: the appendix's
// copyright line filled in (apacheFilledLine).
func apacheFilled(t *testing.T) string {
	t.Helper()
	const line = "Copyright [yyyy] [name of copyright owner]"
	if !strings.Contains(apacheText, line) {
		t.Fatal("the verbatim Apache text has no appendix copyright line")
	}
	return strings.Replace(apacheText, line, apacheFilledLine, 1)
}

const apacheFilledLine = "Copyright 2021 Example Holder and its contributors"

// insertAfter is text with insert placed after the first occurrence of
// at, which must be there.
func insertAfter(t *testing.T, text, at, insert string) string {
	t.Helper()
	i := strings.Index(text, at)
	if i < 0 {
		t.Fatalf("the stand-in does not hold %q", at)
	}
	return text[:i+len(at)] + insert + text[i+len(at):]
}

// apacheWithoutEnd is the Apache License cut after section 9, as some
// projects ship it (no END line, no appendix).
func apacheWithoutEnd(t *testing.T) string {
	t.Helper()
	i := strings.Index(apacheText, "END OF TERMS AND CONDITIONS")
	if i < 0 {
		t.Fatal("the verbatim Apache text has no END line")
	}
	return apacheText[:i]
}

func mit0() string {
	return strings.Replace(testMIT, ", subject to the following conditions:\n\nThe above copyright notice and this permission notice shall be included in all\ncopies or substantial portions of the Software.", ".", 1)
}

func bsd2() string {
	return strings.Replace(testBSD3, `   * Neither the name of Example Holder nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.
`, "", 1)
}

// TestClassifyLicense_Allowed: each allowed licence is recognised by
// itself, with notes around it, with a holder's name in its holder slots,
// and in a file holding several.
func TestClassifyLicense_Allowed(t *testing.T) {
	if mit0() == testMIT || bsd2() == testBSD3 {
		t.Fatal("the MIT-0 or BSD-2 stand-in did not change")
	}
	regents := strings.NewReplacer("Example Holder nor", "the Regents of the University of California nor",
		"THE COPYRIGHT HOLDERS AND CONTRIBUTORS", "THE REGENTS AND CONTRIBUTORS",
		"THE COPYRIGHT\nOWNER OR CONTRIBUTORS", "THE REGENTS OF THE\nUNIVERSITY OF CALIFORNIA OR CONTRIBUTORS").Replace(testBSD3)
	if regents == testBSD3 {
		t.Fatal("the holder stand-in did not change")
	}
	cases := []struct {
		name, text string
		want       []string
		inserted   int // the words that differ from the licence, outside its holder slots
	}{
		{"MIT", testMIT, []string{"MIT"}, 0},
		{"MIT-0", mit0(), []string{"MIT-0"}, 0},
		{"BSD-3", testBSD3, []string{"BSD-3-Clause"}, 0},
		{"BSD-2", bsd2(), []string{"BSD-2-Clause"}, 0},
		{"ISC", testISC, []string{"ISC"}, 0},
		{"PostgreSQL", testPostgreSQL, []string{"PostgreSQL"}, 0},
		{"Apache notice", testApacheNotice, []string{"Apache-2.0"}, 0},
		{"Apache verbatim", apacheText, []string{"Apache-2.0"}, 0},
		{"Apache with its appendix filled in", apacheFilled(t), []string{"Apache-2.0"}, 0},
		{"Apache without its END line", apacheWithoutEnd(t), []string{"Apache-2.0"}, 0},
		{"a holder's name in each slot", regents, []string{"BSD-3-Clause"}, 0},
		{"the X11 wording", strings.Replace(testMIT, "permission notice shall", "permission notice (including the next\nparagraph) shall", 1), []string{"MIT"}, 4},
		{"UK spelling", strings.ReplaceAll(testMIT, "MIT License", "MIT Licence"), []string{"MIT"}, 0},
		{"two licences with notes", "This project is covered by two different licenses: MIT and Apache.\n" +
			"The files apic.go and emitterc.go keep their original MIT license:\n\n" + testMIT +
			"\nAll the remaining project files are covered by the Apache license:\n\n" + testApacheNotice,
			[]string{"MIT", "Apache-2.0"}, 0},
		{"one licence twice", testMIT + "\n---\n" + testMIT, []string{"MIT", "MIT"}, 0},
		{"BSD after Apache", apacheFilled(t) + "\n" + testBSD3, []string{"Apache-2.0", "BSD-3-Clause"}, 0},
		{"an SPDX line above MIT", "SPDX-License-Identifier: MIT\n\n" + testMIT, []string{"MIT"}, 0},
		{"an SPDX expression of two licences above them", "SPDX-License-Identifier: (MIT OR Apache-2.0)\nLicense texts follow.\n\n" + testMIT + "\n" + testApacheNotice, []string{"MIT", "Apache-2.0"}, 0},
	}
	for _, c := range cases {
		l := ClassifyLicense(c.text)
		if !slices.Equal(l.IDs, c.want) || l.Problem() != "" {
			t.Errorf("%s: ids %v (want %v), denied %v, %d words inserted in %s, unexplained %d of %d words, problem %q", c.name, l.IDs, c.want, l.Denied, l.Inserted, l.InsertedIn, l.Unexplained, l.Words, l.Problem())
		}
		if l.Inserted != c.inserted {
			t.Errorf("%s: %d words inserted in %s, want %d", c.name, l.Inserted, l.InsertedIn, c.inserted)
		}
	}
}

// TestClassifyLicense_Refused: a licence outside the allowlist, alone, in
// a file beside an allowed one or written into an allowed licence's text,
// the four-clause BSD licence, unrecognised text, and terms written into
// or added to an allowed licence fail, each with its reason.
func TestClassifyLicense_Refused(t *testing.T) {
	const mitWarranty = "THE SOFTWARE IS PROVIDED"
	const bsdName = "   * Neither the name"
	const apacheSection4 = "   4. Redistribution."
	const apacheInSection3 = "      or contributory patent infringement"
	longHolder := strings.Replace(testMIT, "AUTHORS OR COPYRIGHT HOLDERS", "AUTHORS, WHO GRANT NO RIGHT TO SHIP THE SOFTWARE IN A DEVICE OR OFFER IT AS A SERVICE,", 1)
	cases := []struct {
		name, text, want string
	}{
		{"MPL alone", testMPLLike, "holds MPL"},
		{"GPL alone", testGPLLike, "holds GPL"},
		{"MIT and MPL in one file", testMIT + "\n" + testMPLLike, "holds MPL"},
		{"Apache and GPL in one file", apacheText + "\n" + testGPLLike, "holds GPL"},
		{"denied licences inside MIT", insertBefore(t, testMIT, mitWarranty, testDeniedParagraph), "holds GPL, MPL, Commons-Clause"},
		{"denied licences inside BSD-3", insertBefore(t, testBSD3, bsdName, testDeniedParagraph), "holds GPL, MPL, Commons-Clause"},
		{"denied licences inside Apache", insertBefore(t, apacheText, apacheSection4, testDeniedParagraph), "holds GPL, MPL, Commons-Clause"},
		{"BSD-4", testBSD4, "holds BSD-4-Clause"},
		{"a restriction inside MIT", insertBefore(t, testMIT, mitWarranty, testRestriction), "inside its MIT text"},
		{"a restriction inside BSD-3", insertBefore(t, testBSD3, bsdName, testRestriction), "inside its BSD-3-Clause text"},
		{"a restriction inside Apache", insertBefore(t, apacheFilled(t), apacheInSection3, testRestriction), "inside its Apache-2.0 text"},
		{"a restriction inside the second licence", testISC + "\n" + insertBefore(t, testMIT, mitWarranty, testRestriction), "inside its MIT text"},
		{"a holder slot holding terms", longHolder, "inside its MIT text"},
		{"unrecognised text", testCustomTerms, "holds no licence the check recognises"},
		{"terms added to MIT", testMIT + "\n" + testCustomTerms, "that no allowed licence explains"},
		{"terms added to Apache", apacheText + "\n" + testCustomTerms, "that no allowed licence explains"},
		{"Apache headings around other words", apacheHeadingsOnly(t), "holds no licence the check recognises"},
		{"empty", "", "holds no licence the check recognises"},
		{"half an MIT", testMIT[:len(testMIT)/2], "holds no licence the check recognises"},

		// A copyright line's notice is exempt, not the line: a paragraph
		// led by "Copyright" or "(c)", or lines holding "authors" or
		// "rights", count as words written into or beside the licence.
		{"a copyright-led paragraph inside MIT", insertBefore(t, testMIT, mitWarranty, testCopyrightLed), "inside its MIT text"},
		{"a copyright-led paragraph inside Apache", insertBefore(t, apacheText, apacheSection4, testCopyrightLed), "inside its Apache-2.0 text"},
		{"a copyright-led paragraph in the Apache appendix", insertAfter(t, apacheFilled(t), apacheFilledLine+"\n", testCopyrightLed), "inside its Apache-2.0 text"},
		{"a (c) list item inside MIT", insertBefore(t, testMIT, mitWarranty, testListItem), "inside its MIT text"},
		{"a (c) list item inside Apache", insertBefore(t, apacheText, apacheSection4, testListItem), "inside its Apache-2.0 text"},
		{"attribution lines after MIT", testMIT + testAttribution, "that no allowed licence explains"},
		{"copyright lines past the holders' bound after MIT", testMIT + "\n" + copyrightLines(9, 10), "that no allowed licence explains"},
		{"one long copyright line after MIT", testMIT + "\n" + copyrightLines(1, 75), "that no allowed licence explains"},

		// A restriction word outside the licences' own wording, wherever
		// it is and however short the text.
		{"a restriction word inside MIT", insertBefore(t, testMIT, mitWarranty, "Not for commercial use.\n"), `holds "commercial"`},
		{"a four-word restriction inside BSD-3", insertBefore(t, testBSD3, bsdName, "For personal use only.\n"), `holds "personal"`},
		{"a restriction word inside Apache", insertBefore(t, apacheText, apacheSection4, "      Not for production use.\n\n"), `holds "production"`},
		{"restriction words on copyright lines inside MIT", insertBefore(t, testMIT, mitWarranty, "Copyright holders grant no right to sell the Software\nCopyright 2024: no hosted or commercial use of it\n"), `holds "sell, hosted, commercial"`},
		{"a copyright-led restriction inside Apache", insertBefore(t, apacheText, apacheSection4, "      Copyright holders grant no right to sell the Work or offer it as a hosted service.\n\n"), `holds "sell, hosted"`},
		{"a restriction on the Apache appendix's copyright line", strings.Replace(apacheFilled(t), apacheFilledLine, "Copyright 2021 Example Holder, no resale", 1), `holds "resale"`},
		{"restriction words on attribution lines after MIT", testMIT + "\nThe authors add: the rights granted above do not include the right to\nsell the Software; the authors reserve the rights to any commercial use\nand to offering it as a hosted service, which the authors forbid.\n", `holds "sell, commercial, hosted, forbid"`},
		{"a restriction word in a holder slot", strings.Replace(testMIT, "AUTHORS OR COPYRIGHT HOLDERS", "AUTHORS (NO SAAS)", 1), `holds "saas"`},
		{"a restriction word in a title", "Non-commercial MIT License\n\n" + testMIT, `holds "commercial"`},

		// Licences named by their SPDX id or a short form.
		{"an SPDX expression above MIT", "SPDX-License-Identifier: MIT AND GPL-3.0-only\n\n" + testMIT, "holds GPL"},
		{"GPL-2.0 beside MIT", testMIT + "\nPortions of this software, the files under internal/legacy, are licensed under the GPL-2.0.\n", "holds GPL"},
		{"AGPLv3 beside MIT", testMIT + "\nThe server directory is licensed under AGPLv3.\n", "holds AGPL"},
		{"LGPL-2.1-or-later beside MIT", testMIT + "\nThe parser is LGPL-2.1-or-later licensed.\n", "holds LGPL"},
		{"SSPL beside MIT", testMIT + "\nThe files under internal/store are under the SSPL.\n", "holds SSPL"},
		{"BUSL-1.1 beside MIT", testMIT + "\nThe cmd directory is BUSL-1.1.\n", "holds BUSL"},
		{"MPL-2.0 and GPLv3 beside MIT", testMIT + "\nThe files under internal/vendored are licensed under the MPL-2.0, and the files under internal/gnu under the GPLv3.\n", "holds MPL, GPL"},
		{"GPLv3 inside MIT", insertBefore(t, testMIT, mitWarranty, "Also GPLv3.\n"), "holds GPL"},
		{"GPL-2.0 inside Apache", insertBefore(t, apacheText, apacheSection4, "      Section 3 is GPL-2.0 only.\n\n"), "holds GPL"},
		{"other short forms beside MIT", testMIT + "\nParts are EPL-2.0, CDDL-1.0, EUPL-1.2, CC0-1.0, CC-BY-4.0, BSL-1.0, ELv2, OSL-3.0, lgplv2 or gpl2.\n", "holds CC, EPL, CDDL, EUPL, BSL, Elastic, OSL, LGPL, GPL"},
		{"another public licence beside MIT", testMIT + "\nThe files under contrib are under the Netscape Public License.\n", "holds a Public License"},
	}
	for _, c := range cases {
		l := ClassifyLicense(c.text)
		if p := l.Problem(); !strings.Contains(p, c.want) {
			t.Errorf("%s: problem %q (ids %v, denied %v, %d words inserted in %s, unexplained %d of %d), want one saying %q", c.name, p, l.IDs, l.Denied, l.Inserted, l.InsertedIn, l.Unexplained, l.Words, c.want)
		}
	}
}

// TestClassifyLicense_Bounds: what may differ from an allowed licence and
// still pass, at each bound and one word past it: words inside a
// licence's text, a holder's name in a holder slot and on the Apache
// appendix's copyright line, notes, and holders' names on copyright lines
// outside the licences, per line and in all.
func TestClassifyLicense_Bounds(t *testing.T) {
	const mitWarranty = "THE SOFTWARE IS PROVIDED"
	slot := func(n int) string {
		return strings.Replace(testMIT, "SHALL THE\nAUTHORS OR COPYRIGHT HOLDERS BE", "SHALL "+strings.ToUpper(fillerWords(n, 0))+" BE", 1)
	}
	appendixHolder := func(n int) string {
		return strings.Replace(apacheFilled(t), apacheFilledLine, "Copyright 2021 "+fillerWords(n, 0), 1)
	}
	cases := []struct {
		name                  string
		text                  string
		inserted, unexplained int
		pass                  bool
	}{
		{"5 words inside MIT", insertBefore(t, testMIT, mitWarranty, fillerWords(5, 0)+"\n"), 5, 0, true},
		{"6 words inside MIT", insertBefore(t, testMIT, mitWarranty, fillerWords(6, 0)+"\n"), 6, 0, false},
		{"a copyright line inside MIT, which has none to fill in", insertBefore(t, testMIT, mitWarranty, "Copyright 2024 "+fillerWords(2, 0)+"\n"), 3, 0, true},
		{"a holder of 10 words in MIT's slot", slot(10), 0, 0, true},
		{"a holder of 11 words in MIT's slot", slot(11), 11, 0, false},
		{"a holder of 10 words on the Apache appendix's line", appendixHolder(10), 0, 0, true},
		{"a holder of 15 words on the Apache appendix's line", appendixHolder(15), 5, 0, true},
		{"a holder of 16 words on the Apache appendix's line", appendixHolder(16), 6, 0, false},
		{"60 note words beside MIT", testMIT + "\n" + fillerWords(60, 0) + "\n", 0, 60, true},
		{"61 note words beside MIT", testMIT + "\n" + fillerWords(61, 0) + "\n", 0, 61, false},
		{"a copyright line naming 10 words beside MIT", copyrightLines(1, 10) + "\n" + testMIT, 0, 0, true},
		{"a copyright line naming 12 words beside MIT", copyrightLines(1, 12) + "\n" + testMIT, 0, 2, true},
		// testMIT's own copyright line names a holder of 2 words.
		{"copyright lines naming 20 words in all beside MIT", copyrightLines(2, 9) + "\n" + testMIT, 0, 0, true},
		{"copyright lines naming 32 words in all beside MIT", copyrightLines(3, 10) + "\n" + testMIT, 0, 12, true},
		{"All rights reserved on its own line", "Copyright (c) 2024 Example Holder\nAll rights reserved.\n\n" + testMIT, 0, 0, true},
		{"a (c) list item of 8 words and its letter beside MIT", testMIT + "\n(c) " + fillerWords(8, 0) + "\n", 0, 9, true},
		{"a line of 8 words holding authors and rights beside MIT", testMIT + "\nAuthors rights " + fillerWords(6, 0) + "\n", 0, 8, true},
	}
	for _, c := range cases {
		l := ClassifyLicense(c.text)
		if l.Inserted != c.inserted || l.Unexplained != c.unexplained || (l.Problem() == "") != c.pass {
			t.Errorf("%s: %d words inserted in %s (want %d), unexplained %d (want %d), problem %q (want pass %v)", c.name, l.Inserted, l.InsertedIn, c.inserted, l.Unexplained, c.unexplained, l.Problem(), c.pass)
		}
	}
}

// TestClassifyLicense_MissingBounds: the words of an allowed licence's
// wording that a copy may lack, at the bound and one word past it, and
// the grant's "and" and "or", whose loss is not counted as a grant's.
func TestClassifyLicense_MissingBounds(t *testing.T) {
	replace := func(text, old, new string) string {
		t.Helper()
		if !strings.Contains(text, old) {
			t.Fatalf("the stand-in does not hold %q", old)
		}
		return strings.Replace(text, old, new, 1)
	}
	cases := []struct {
		name    string
		text    string
		missing int
		pass    bool
	}{
		{"MIT as it is", testMIT, 0, true},
		{"the Apache appendix filled in", apacheFilled(t), 0, true},
		{"5 words out of MIT's warranty", replace(testMIT, "WITHOUT WARRANTY OF ANY KIND, EXPRESS OR\nIMPLIED", "WITHOUT WARRANTY\nIMPLIED"), 5, true},
		{"6 words out of MIT's warranty", replace(testMIT, "WITHOUT WARRANTY OF ANY KIND, EXPRESS OR\nIMPLIED", "WITHOUT\nIMPLIED"), 6, false},
		{"5 words out of BSD-3's name clause", replace(testBSD3, "Neither the name of Example Holder nor the names of its\ncontributors may be used", "The names of its\ncontributors may not be used"), 5, true},
		{"3 words out of the Apache License's section 4", replace(apacheText, "You may reproduce and distribute copies of the\n      Work or Derivative Works thereof in any medium,", "You may reproduce and distribute copies of the\n      Work or Derivative Works thereof"), 3, true},
		{"and/or out of MIT's grant", replace(testMIT, "sublicense, and/or sell", "sublicense, sell"), 2, true},
		{"or out of BSD's grant", replace(testBSD3, "with or without", "with without"), 1, true},
	}
	for _, c := range cases {
		l := ClassifyLicense(c.text)
		if l.Missing != c.missing || len(l.GrantLacks) > 0 || (l.Problem() == "") != c.pass {
			t.Errorf("%s: %d words missing in %s (want %d), grant lacks %v, problem %q (want pass %v)", c.name, l.Missing, l.MissingIn, c.missing, l.GrantLacks, l.Problem(), c.pass)
		}
	}
}

// licenceProbe is a licence file the check must refuse, and what its
// problem says.
type licenceProbe struct{ name, text, want string }

// licenceProbes are the narrowed and the named licences: allowed licences
// with words of their grant taken out, and licences outside the allowlist
// named by an SPDX expression, an SPDX id or short form, or a name beside
// or inside an allowed licence.
func licenceProbes(t *testing.T) []licenceProbe {
	t.Helper()
	const mitWarranty = "THE SOFTWARE IS PROVIDED"
	const apacheSection4 = "   4. Redistribution."
	replace := func(text, old, new string) string {
		t.Helper()
		if !strings.Contains(text, old) {
			t.Fatalf("the stand-in does not hold %q", old)
		}
		return strings.Replace(text, old, new, 1)
	}
	const mitVerbs = "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell\ncopies"
	probes := []licenceProbe{
		// Narrowed: a key word of the grant is missing.
		{"MIT without modify", replace(testMIT, "copy, modify, merge", "copy, merge"), `holds MIT without "modify" of its grant`},
		{"MIT without distribute, sublicense and sell", replace(testMIT, mitVerbs, "to use, copy, modify, merge, publish\ncopies"), `without "distribute, sublicense, sell"`},
		{"MIT granting use, copy, merge and publish only", replace(testMIT, mitVerbs, "to use, copy, merge, publish\ncopies"), `without "modify, distribute, sublicense, sell"`},
		{"MIT granting use and copy only", replace(testMIT, mitVerbs, "to use, copy,\ncopies"), `without "modify, merge, publish, distribute, sublicense, sell"`},
		{"ISC without modify and distribute", replace(testISC, "copy, modify, and/or distribute this", "copy, this"), `holds ISC without "modify, distribute"`},
		{"BSD-3 without with or without modification", replace(testBSD3, "binary forms, with or without\nmodification, are", "binary forms, are"), `holds BSD-3-Clause without "with, without, modification"`},
		{"BSD-3 for source use without modification", replace(testBSD3, "Redistribution and use in source and binary forms, with or without\nmodification, are permitted", "Use in source form, without modification, is permitted"), `holds BSD-3-Clause without "redistribution, binary, forms, with, are"`},
		{"Apache without sublicense and distribute in section 2", replace(apacheText, "publicly perform, sublicense, and distribute the", "publicly perform, the"), `holds Apache-2.0 without "sublicense, distribute"`},
		{"Apache with a revocable, time-limited grant", strings.NewReplacer("irrevocable", "", "perpetual,", "").Replace(apacheText), `holds Apache-2.0 without "perpetual, irrevocable"`},
	}
	// Named by an SPDX expression above MIT: every id outside the
	// allowlist, whatever its family.
	for _, id := range []string{"Elastic-2.0", "BSD-4-Clause", "Apache-1.1", "Artistic-2.0", "MS-PL", "CPL-1.0", "CECILL-2.1", "FSL-1.1-MIT",
		"APSL-2.0", "Zlib", "0BSD", "Sleepycat", "Hippocratic-2.1", "LicenseRef-Proprietary"} {
		probes = append(probes, licenceProbe{"SPDX MIT AND " + id, "SPDX-License-Identifier: MIT AND " + id + "\n\n" + testMIT, "holds " + id + ", which"})
	}
	return append(probes,
		// Named beside MIT by SPDX id, short form or name.
		licenceProbe{"Elastic-2.0 beside MIT", testMIT + "\nThe files under x-pack are licensed under Elastic-2.0.\n", "holds Elastic, which"},
		licenceProbe{"the Functional Source License, Version 1.1, beside MIT", testMIT + "\nThe files under internal/ee are licensed under the Functional Source License, Version 1.1.\n", "holds Functional Source License, which"},
		licenceProbe{"RSALv2 beside MIT", testMIT + "\nThe files under internal/ee are under the Redis Source Available License v2 (RSALv2).\n", "holds RSAL, Redis Source Available License, which"},
		licenceProbe{"the Confluent Community License beside MIT", testMIT + "\nThe files under internal/ee are under the Confluent Community License.\n", "holds Confluent Community License, which"},
		licenceProbe{"the Apple Public Source License beside MIT", testMIT + "\nThe files under internal/ee are covered by the Apple Public Source License.\n", "holds Apple Public Source License, which"},
		licenceProbe{"the Sustainable Use License beside MIT", testMIT + "\nThe files under internal/ee are under the Sustainable Use License.\n", "holds Sustainable Use License, which"},
		licenceProbe{"the Functional Source License beside MIT", testMIT + "\nThe files under internal/ee are under the Functional Source License.\n", "holds Functional Source License, which"},
		licenceProbe{"the Redis Source Available License beside MIT", testMIT + "\nThe files under internal/ee are under the Redis Source Available License.\n", "holds Redis Source Available License, which"},
		licenceProbe{"the Hippocratic License beside MIT", testMIT + "\nThe files under internal/ee are under the Hippocratic License.\n", "holds Hippocratic, which"},
		licenceProbe{"the Sleepycat License beside MIT", testMIT + "\nThe files under internal/ee are under the Sleepycat License.\n", "holds Sleepycat, which"},
		// Named inside an allowed licence's text.
		licenceProbe{"BSD-4-Clause inside MIT", insertBefore(t, testMIT, mitWarranty, "Also BSD-4-Clause.\n"), "holds BSD-4-Clause, which"},
		licenceProbe{"Elastic-2.0 inside MIT", insertBefore(t, testMIT, mitWarranty, "Also Elastic-2.0.\n"), "holds Elastic, which"},
		licenceProbe{"FSL-1.1-Apache-2.0 inside Apache", insertBefore(t, apacheText, apacheSection4, "      FSL-1.1-Apache-2.0 applies.\n\n"), "holds FSL, which"},
		// Named on an SPDX-License-Identifier line, before the tag: the
		// expression is allowed, the words before it are prose.
		licenceProbe{"GPL-3.0-only before an MIT tag", "Portions are GPL-3.0-only; the rest: SPDX-License-Identifier: MIT\n\n" + testMIT, "holds GPL, which"},
		licenceProbe{"the Elastic License 2.0 before an MIT tag", "The files under x-pack are under the Elastic License 2.0. SPDX-License-Identifier: MIT\n\n" + testMIT, "holds Elastic, which"},
		licenceProbe{"MPL-2.0 before an MIT tag", "Files under vendor/ are MPL-2.0 // SPDX-License-Identifier: MIT\n\n" + testMIT, "holds MPL, which"},
		licenceProbe{"BSD-4-Clause before an MIT tag", "Also BSD-4-Clause. SPDX-License-Identifier: MIT\n\n" + testMIT, "holds BSD-4-Clause, which"},
		licenceProbe{"the Business Source License before an MIT tag", "internal/ee: Business Source License 1.1. Other files SPDX-License-Identifier: MIT\n\n" + testMIT, "holds BUSL, which"},
		licenceProbe{"a named licence before an MIT tag", "x-pack is under the Hypothetical License; SPDX-License-Identifier: MIT\n\n" + testMIT, "holds Hypothetical License, which"},
		licenceProbe{"GPL before an MIT tag inside MIT", insertBefore(t, testMIT, mitWarranty, "GPL. SPDX-License-Identifier: MIT\n"), "holds GPL, which"},
	)
}

// TestClassifyLicense_Probes: every narrowed and every named licence of
// licenceProbes fails, with its reason.
func TestClassifyLicense_Probes(t *testing.T) {
	for _, c := range licenceProbes(t) {
		l := ClassifyLicense(c.text)
		if p := l.Problem(); !strings.Contains(p, c.want) {
			t.Errorf("%s: problem %q (ids %v, denied %v, grant lacks %v in %s, %d missing in %s, %d inserted, unexplained %d), want one saying %q",
				c.name, p, l.IDs, l.Denied, l.GrantLacks, l.GrantIn, l.Missing, l.MissingIn, l.Inserted, l.Unexplained, c.want)
		}
	}
}

// TestSgciLicenses_Probes: `sgci licenses` over a module per probe of
// licenceProbes, and two unmodified ones (an MIT and the Apache License
// with its appendix filled in), fails every probe's module with its reason
// and passes the two (exit 1).
func TestSgciLicenses_Probes(t *testing.T) {
	if testing.Short() {
		t.Skip("builds sgci and lists a synthetic module per probe")
	}
	bin := filepath.Join(t.TempDir(), "sgci")
	build := exec.Command("go", "build", "-o", bin, "./internal/ci/cmd/sgci")
	build.Dir = repoRoot(t)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build sgci: %v\n%s", err, out)
	}
	probes := licenceProbes(t)
	mods := map[string]map[string]string{"controlmit": {"LICENSE": testMIT}, "controlapache": {"LICENSE": apacheFilled(t)}}
	for i, p := range probes {
		mods[fmt.Sprintf("probe%02d", i)] = map[string]string{"LICENSE": p.text}
	}
	dir := syntheticMain(t, mods)
	cmd := exec.Command(bin, "licenses", "--dir", dir, "--pkg", ".")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		t.Fatalf("sgci licenses: %v, want exit 1\n%s%s", err, stdout.String(), stderr.String())
	}
	// Each module's line, then its problems indented below it.
	report := map[string]string{}
	var cur string
	for _, ln := range strings.Split(stdout.String(), "\n") {
		if f := strings.Fields(ln); len(f) >= 2 && (f[0] == "ok" || f[0] == "FAIL") {
			cur = strings.TrimPrefix(f[1], "example.test/")
			report[cur] = f[0]
			continue
		}
		if cur != "" && strings.HasPrefix(ln, "     ") {
			report[cur] += "\n" + strings.TrimSpace(ln)
		}
	}
	for _, name := range []string{"controlmit", "controlapache"} {
		if report[name] != "ok" {
			t.Errorf("%s: %q, want ok", name, report[name])
		}
	}
	for i, p := range probes {
		got := report[fmt.Sprintf("probe%02d", i)]
		if !strings.HasPrefix(got, "FAIL\nLICENSE ") || !strings.Contains(got, p.want) {
			t.Errorf("%s: %q, want FAIL and %q", p.name, got, p.want)
		}
	}
	if want := fmt.Sprintf("licenses: %d of %d modules fail", len(probes), len(probes)+3); !strings.Contains(stdout.String(), want) {
		t.Errorf("the summary does not say %q:\n%s", want, stdout.String())
	}
	t.Logf("%d probes and 2 unmodified modules through sgci licenses: %s", len(probes), strings.TrimSpace(stdout.String()[strings.LastIndex(strings.TrimSpace(stdout.String()), "\n")+1:]))
}

// TestSPDXRefused: what an SPDX-License-Identifier line names outside the
// allowlist, read from the raw line as an SPDX expression.
func TestSPDXRefused(t *testing.T) {
	cases := []struct {
		line string
		want []string
	}{
		{"SPDX-License-Identifier: MIT", nil},
		{"// SPDX-License-Identifier: Apache-2.0 OR MIT", nil},
		{"# SPDX-License-Identifier: (MIT AND BSD-3-Clause) or ISC */", nil},
		{"<!-- spdx-license-identifier: mit-0 and postgresql -->", nil},
		{"An SPDX-License-Identifier line names the licence.", nil},
		{"SPDX-License-Identifier: MIT AND BSD-4-Clause", []string{"BSD-4-Clause"}},
		{"SPDX-License-Identifier: MIT OR GPL-2.0-only", []string{"GPL-2.0-only"}},
		{"SPDX-License-Identifier: Apache-2.0+", []string{"Apache-2.0+"}},
		{"SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception", []string{"WITH LLVM-exception"}},
		{"SPDX-License-Identifier: GPL-2.0-only WITH Classpath-exception-2.0", []string{"GPL-2.0-only", "WITH Classpath-exception-2.0"}},
		{"SPDX-License-Identifier: MIT AND LicenseRef-Proprietary", []string{"LicenseRef-Proprietary"}},
		{"SPDX-License-Identifier: DocumentRef-spdx-tool-1.2:LicenseRef-MIT-Style-2", []string{"DocumentRef-spdx-tool-1.2:LicenseRef-MIT-Style-2"}},
		{"SPDX-License-Identifier: (MIT OR (Zlib AND 0BSD))", []string{"Zlib", "0BSD"}},
		{"SPDX-License-Identifier:", []string{unreadableSPDX}},
		{"SPDX-License-Identifier: MIT AND", []string{unreadableSPDX}},
		{"SPDX-License-Identifier: (MIT", []string{unreadableSPDX}},
		{"SPDX-License-Identifier: MIT / Apache-2.0", []string{unreadableSPDX}},
		{"SPDX-License-Identifier: MIT Apache-2.0", []string{unreadableSPDX}},
		{"SPDX-License-Identifier: MIT WITH", []string{unreadableSPDX}},
		{"SPDX-License-Identifier: MIT:LicenseRef-x", []string{unreadableSPDX}},
	}
	for _, c := range cases {
		if got, _ := spdxRefused([]string{c.line}); !slices.Equal(got, c.want) {
			t.Errorf("%q: %q, want %q", c.line, got, c.want)
		}
	}
	if got, at := spdxRefused(strings.Split("x\nSPDX-License-Identifier: MIT AND Zlib\nSPDX-License-Identifier: Zlib OR JSON\n", "\n")); !slices.Equal(got, []string{"Zlib", "JSON"}) || !maps.Equal(at, map[int]int{1: 0, 2: 0}) {
		t.Errorf("two lines: %q (tags at %v), want each id once", got, at)
	}
	// The tag's offset on its line: only the text from there on is the
	// expression's.
	lines := []string{"Portions are GPL-3.0-only; the rest: SPDX-License-Identifier: MIT", "// spdx-license-identifier: MIT", "An SPDX-License-Identifier line."}
	if got, at := spdxRefused(lines); got != nil || !maps.Equal(at, map[int]int{0: 37, 1: 3}) {
		t.Errorf("tags at %v (refused %q), want {0: 37, 1: 3}", at, got)
	}
}

// TestJudgedWords: on an SPDX-License-Identifier line only the tag and its
// expression are blank; the words before the tag are judged like the
// file's other words, a comment marker holds none, and a word written onto
// the tag stays.
func TestJudgedWords(t *testing.T) {
	cases := []struct{ text, want string }{
		{"SPDX-License-Identifier: MIT", "_ _ _ _"},
		{"// SPDX-License-Identifier: MIT OR Apache-2.0\nMIT License", "_ _ _ _ _ _ _ _ mit license"},
		{"Portions are GPL-3.0-only; the rest: SPDX-License-Identifier: MIT", "portions are gpl 3 0 only the rest _ _ _ _"},
		{"x-pack: the Elastic License 2.0 /* SPDX-License-Identifier: MIT */", "x pack the elastic license 2 0 _ _ _ _"},
		{"xSPDX-License-Identifier: MIT", "xspdx _ _ _"},
		{"An SPDX-License-Identifier line names the licence.", "an spdx license identifier line names the license"},
		{"one\n\nGPL. SPDX-License-Identifier: MIT\ntwo", "one gpl _ _ _ _ two"},
	}
	for _, c := range cases {
		lines := strings.Split(c.text, "\n")
		_, at := spdxRefused(lines)
		got := judgedWords(lines, at)
		for i, w := range got {
			if w == "" {
				got[i] = "_"
			}
		}
		if strings.Join(got, " ") != c.want || len(got) != len(normWords(c.text)) {
			t.Errorf("%q: %q, want %q", c.text, strings.Join(got, " "), c.want)
		}
	}
}

// TestNamedLicences: "<Name> License" outside the allowed licences'
// wording names another licence, unless the word before it is one of the
// allowed licences' own or opens a sentence; "license" in lower case and
// "LICENSE" after a word that is not in capitals name nothing.
func TestNamedLicences(t *testing.T) {
	names := func(text string) []string {
		_, raw := splitWords(text)
		// As ClassifyLicense judges them: the words of an
		// SPDX-License-Identifier tag and its expression blank.
		lines := strings.Split(text, "\n")
		_, at := spdxRefused(lines)
		norm := judgedWords(lines, at)
		_, named := deniedIn(norm)
		return namedLicences(norm, raw, make([]bool, len(norm)), named)
	}
	for text, want := range map[string][]string{
		"The files are under the Hypothetical License.":                {"Hypothetical License"},
		"Under the Redis Source Available License v2.":                 {"Redis Source Available License"},
		"THE HYPOTHETICAL LICENSE":                                     {"HYPOTHETICAL LICENSE"},
		"the Sleepycat License":                                        nil, // deniedIn names it by its SPDX id
		"under the Confluent Community Licence":                        {"Confluent Community Licence"},
		"This is the Apple Public Source License.":                     {"Apple Public Source License"},
		"The MIT License (MIT). The BSD 3-Clause License.":             nil,
		"Simplified BSD License, New BSD License, ISC License":         nil,
		"Apache License, Version 2.0. Grant of Patent License.":        nil,
		"This License and the License. Such License. See LICENSE.txt":  nil,
		"MIT LICENSE. THE LICENSE. PostgreSQL License.":                nil,
		"An SPDX-License-Identifier line names the licence.":           nil,
		"SPDX-License-Identifier: MIT\nLicense text":                   nil,
		"Under the Hypothetical License; SPDX-License-Identifier: MIT": {"Hypothetical License"},
		"See the MIT License. SPDX-License-Identifier: MIT":            nil,
		"under the sleepycat license":                                  nil,
		"the Netscape Public License":                                  nil, // deniedCatchAll names it
		"the Common Development and Distribution License":              nil, // deniedSignatures names it
		"the Apache 2.0 License":                                       nil,
		"the Original BSD License":                                     nil, // its last word is BSD's: it passes
	} {
		if got := names(text); !slices.Equal(got, want) {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
}

// fillerWords is n words that no licence, title or restriction word list
// holds, starting at the off-th.
func fillerWords(n, off int) string {
	greek := strings.Fields("alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu nu xi omicron pi rho sigma tau upsilon phi chi psi omega")
	out := make([]string, n)
	for i := range out {
		out[i] = greek[(off+i)%len(greek)]
	}
	return strings.Join(out, " ")
}

// copyrightLines is n copyright lines, each naming a holder of words
// words.
func copyrightLines(n, words int) string {
	var b strings.Builder
	for i := range n {
		b.WriteString("Copyright (c) 2024 " + fillerWords(words, i*words) + "\n")
	}
	return b.String()
}

// apacheHeadingsOnly is the Apache License's title and section headings
// in order around text of this test's own words: the structure without
// the licence.
func apacheHeadingsOnly(t *testing.T) string {
	t.Helper()
	var b strings.Builder
	b.WriteString("Apache License\nVersion 2.0, January 2004\n\n")
	for _, h := range []string{
		"TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION",
		"1. Definitions.",
		"2. Grant of Copyright License.",
		"3. Grant of Patent License.",
		"4. Redistribution. You may reproduce and distribute copies of the Work or Derivative Works thereof",
		"5. Submission of Contributions.",
		"6. Trademarks. This License does not grant permission to use the trade names",
		"7. Disclaimer of Warranty.",
		"8. Limitation of Liability.",
		"9. Accepting Warranty or Additional Liability.",
		"END OF TERMS AND CONDITIONS",
	} {
		b.WriteString(h + " Words of this stand-in fill each section.\n")
	}
	return b.String()
}

// TestDeniedSignatures_NotInAllowedTexts: no allowed licence's wording
// (the templates and the verbatim Apache text) holds a denied phrase, an
// SPDX id or short form of a denied licence, or "Public License", so the
// denied list can run over a whole file.
func TestDeniedSignatures_NotInAllowedTexts(t *testing.T) {
	texts := map[string][]string{"Apache-2.0 verbatim": apacheWords}
	for _, tm := range licenseTemplates {
		texts[tm.id] = tm.words
	}
	for id, words := range texts {
		for _, d := range deniedSignatures {
			if indexWords(words, d.phrase, 0) >= 0 {
				t.Errorf("the %s wording holds the %s phrase", id, d.id)
			}
		}
		if got, _ := deniedIn(words); len(got) > 0 {
			t.Errorf("the %s wording names %v", id, got)
		}
	}
	if got := apacheParts; got.start != 0 || got.end != len(apacheWords) || len(got.anchors) != len(apacheAnchors) {
		t.Errorf("the verbatim Apache layout: %+v", got)
	}
}

// TestDeniedStem: the SPDX ids and short forms of denied licences, as
// normWords leaves them, and words that only look like one.
func TestDeniedStem(t *testing.T) {
	for w, want := range map[string]string{
		"gpl": "GPL", "gplv2": "GPL", "gplv3": "GPL", "gpl2": "GPL", "gpl3": "GPL",
		"lgpl": "LGPL", "lgplv2": "LGPL", "lgplv3": "LGPL", "lgpl21": "LGPL", "agpl": "AGPL", "agplv3": "AGPL",
		"mpl": "MPL", "mpl2": "MPL", "mplv2": "MPL", "epl": "EPL", "cddl": "CDDL", "sspl": "SSPL", "ssplv1": "SSPL",
		"busl": "BUSL", "bsl": "BSL", "eupl": "EUPL", "osl": "OSL", "afl": "AFL", "cpal": "CPAL", "gfdl": "GFDL",
		"ofl": "OFL", "wtfpl": "WTFPL", "unlicense": "Unlicense", "polyform": "PolyForm", "cc0": "CC", "elv2": "Elastic",
	} {
		if got := deniedStem(w, ""); got != want {
			t.Errorf("deniedStem(%q) = %q, want %q", w, got, want)
		}
	}
	for _, w := range []string{"cc", "elv", "gplv", "gplx", "mplayer", "general", "epilogue", "license", "isc", "mit", "bsd", "apache", "v2", "osls", "unlicensed"} {
		if got := deniedStem(w, ""); got != "" {
			t.Errorf("deniedStem(%q) = %q, want none", w, got)
		}
	}
	// The SPDX ids of the families named in full, and the other families,
	// with a version as the next word where the id needs one.
	for _, c := range []struct{ w, next, want string }{
		{"elastic", "2", "Elastic"}, {"artistic", "1", "Artistic"}, {"artistic2", "", "Artistic"}, {"psf", "2", "PSF"},
		{"python", "2", "PSF"}, {"python3", "", "PSF"}, {"zlib", "", "Zlib"}, {"fsl", "1", "FSL"}, {"rsalv2", "", "RSAL"},
		{"apsl", "2", "APSL"}, {"npl", "1", "NPL"}, {"qpl", "1", "QPL"}, {"rpl", "1", "RPL"}, {"cpl", "1", "CPL"},
		{"cecill", "b", "CECILL"}, {"sleepycat", "", "Sleepycat"}, {"hippocratic", "2", "Hippocratic"}, {"cc", "4", "CC"},
		{"elastic", "", ""}, {"elastic", "nv", ""}, {"elasticsearch", "", ""}, {"artistic", "works", ""}, {"python", "", ""},
		{"pythonic", "", ""}, {"python", "bindings", ""}, {"json", "", ""}, {"zlibs", "", ""}, {"cpp", "", ""},
	} {
		if got := deniedStem(c.w, c.next); got != c.want {
			t.Errorf("deniedStem(%q, %q) = %q, want %q", c.w, c.next, got, c.want)
		}
	}
	if got, _ := deniedIn(normWords("Licensed under the GNU GPL v2, the Netscape Public License and CC-BY-SA")); strings.Join(got, ", ") != "CC, GPL" {
		t.Errorf("deniedIn: %s, want the phrase, then the stem, and no catch-all beside them", got)
	}
	// The ids of more than one word, and the JSON licence only by name.
	if got, _ := deniedIn(normWords("Parts are BSD-4-Clause, MS-PL, MS-RL, Apache-1.1, CC-PDDC, under the Apache License, Version 1.0, or the JSON License; json-iterator")); strings.Join(got, ", ") != "BSD-4-Clause, MS-PL, MS-RL, Apache-1, CC, JSON" {
		t.Errorf("deniedIn: %s, want the multi-word ids once each", got)
	}
}

// TestLicenseFileNames: what the walk takes for licence and notice files.
func TestLicenseFileNames(t *testing.T) {
	for _, name := range []string{"LICENSE", "license", "LICENSE.txt", "LICENSE.md", "LICENSE-2.0.txt", "LICENCE", "COPYING", "COPYING.LESSER", "UNLICENSE", "License-MIT"} {
		if !IsLicenseFile(name) {
			t.Errorf("%s is not taken for a licence file", name)
		}
	}
	for _, name := range []string{"licensecheck.go", "licenses.go", "license.go", "LICENSE.json", "LICENSES", "README.md", "NOTICE"} {
		if IsLicenseFile(name) {
			t.Errorf("%s is taken for a licence file", name)
		}
	}
	for _, name := range []string{"NOTICE", "NOTICE.txt", "notice.md", "THIRD-PARTY-NOTICES", "ThirdPartyNotices.txt", "third_party_notices"} {
		if !IsNoticeFile(name) {
			t.Errorf("%s is not taken for a notice file", name)
		}
	}
	for _, name := range []string{"notices.go", "NOTICE_test.go", "LICENSE"} {
		if IsNoticeFile(name) {
			t.Errorf("%s is taken for a notice file", name)
		}
	}
}

// writeModule writes a Go module at dir with one package and the given
// files.
func writeModule(t *testing.T, dir, path string, files map[string]string) {
	t.Helper()
	all := map[string]string{
		"go.mod":       "module " + path + "\n\ngo 1.25\n",
		"pkg/pkg.go":   "package pkg\n\n// V is linked.\nvar V = 1\n",
		"other/doc.go": "package other\n",
	}
	for k, v := range files {
		all[k] = v
	}
	for name, content := range all {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// syntheticMain is a temporary main module that links the pkg package of
// each given module through a directory replacement (no download).
func syntheticMain(t *testing.T, mods map[string]map[string]string) string {
	t.Helper()
	t.Setenv("GOFLAGS", "-mod=mod")
	t.Setenv("GOPROXY", "off")
	t.Setenv("GOWORK", "off")
	t.Setenv("GOTOOLCHAIN", "local")
	dir := t.TempDir()
	gomod := "module example.test/main\n\ngo 1.25\n\nrequire (\n"
	replace := ""
	imports := ""
	names := make([]string, 0, len(mods))
	for name := range mods {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		path := "example.test/" + name
		writeModule(t, filepath.Join(dir, name), path, mods[name])
		gomod += "\t" + path + " v0.0.0\n"
		replace += "replace " + path + " => ./" + name + "\n"
		imports += "\t_ \"" + path + "/pkg\"\n"
	}
	gomod += ")\n\n" + replace
	writeModule(t, dir, "example.test/main", map[string]string{"go.mod": gomod, "main.go": "package main\n\nimport (\n" + imports + ")\n\nfunc main() {}\n", "pkg/pkg.go": "package pkg\n", "other/doc.go": "package other\n"})
	return dir
}

// TestLinkedModules_SyntheticModules: a module whose licence is outside the
// allowlist fails, and so does one whose licence file holds an allowed
// and a refused licence (by name or SPDX id), terms written into or beside
// an allowed licence (on copyright-led and attribution lines too), or a
// refused one in a linked package's directory, or none; an allowed module
// passes. The walk reads the files of the
// linked packages' directories up to the module root, and not of a
// package the binary does not link.
func TestLinkedModules_SyntheticModules(t *testing.T) {
	dir := syntheticMain(t, map[string]map[string]string{
		"allowed":   {"LICENSE": testMIT, "other/LICENSE": testGPLLike},
		"refused":   {"LICENSE": testMPLLike},
		"twolic":    {"LICENSE": testMIT + "\n" + testGPLLike},
		"inside":    {"LICENSE": insertBefore(t, testMIT, "THE SOFTWARE IS PROVIDED", testDeniedParagraph)},
		"bsd4":      {"LICENSE": testBSD4},
		"spdx":      {"LICENSE": testMIT + "\nPortions of this software, the files under internal/legacy, are licensed under the GPL-2.0.\n"},
		"cline":     {"LICENSE": insertBefore(t, testMIT, "THE SOFTWARE IS PROVIDED", testCopyrightLed)},
		"attr":      {"LICENSE": testMIT + testAttribution},
		"sell":      {"LICENSE": testMIT + "\nThe authors add: the rights granted above do not include the right to\nsell the Software.\n"},
		"nolicense": {},
		"subdir":    {"LICENSE.txt": testBSD3, "pkg/LICENSE": testMPLLike, "NOTICE": "Example notice\n"},
	})
	mods, err := LinkedModules(t.Context(), dir, []string{"."}, []Target{{"linux", "amd64"}, {"windows", "arm64"}})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(mods); n != 12 || mods[len(mods)-1].Path != StdModule {
		t.Fatalf("%d modules (want 11 and the standard library last): %+v", n, mods)
	}
	checked, err := CheckLicenses(mods)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]ModuleLicenses{}
	for _, ml := range checked {
		got[strings.TrimPrefix(ml.Module.Path, "example.test/")] = ml
	}
	expect := map[string]string{
		"allowed":   "",
		"refused":   "LICENSE holds MPL",
		"twolic":    "LICENSE holds GPL",
		"inside":    "LICENSE holds GPL, MPL, Commons-Clause",
		"bsd4":      "LICENSE holds BSD-4-Clause",
		"spdx":      "LICENSE holds GPL",
		"cline":     "inside its MIT text",
		"attr":      "beside MIT that no allowed licence explains",
		"sell":      `LICENSE holds "sell" outside the wording of MIT`,
		"nolicense": "no licence file",
		"subdir":    "pkg/LICENSE holds MPL",
		StdModule:   "",
	}
	for name, want := range expect {
		ml, ok := got[name]
		if !ok {
			t.Errorf("%s is not listed", name)
			continue
		}
		problems := strings.Join(ml.Problems, "; ")
		if (want == "") != (problems == "") || !strings.Contains(problems, want) {
			t.Errorf("%s: problems %q, want %q", name, problems, want)
		}
	}
	if f := got["allowed"].Module.LicenseFiles; !slices.Equal(f, []string{"LICENSE"}) {
		t.Errorf("allowed: licence files %v; other/ is not linked and its licence must not be read", f)
	}
	if f, n := got["subdir"].Module.LicenseFiles, got["subdir"].Module.NoticeFiles; !slices.Equal(f, []string{"LICENSE.txt", "pkg/LICENSE"}) || !slices.Equal(n, []string{"NOTICE"}) {
		t.Errorf("subdir: licence files %v, notice files %v", f, n)
	}
	if v := got["allowed"].Module.Version; !strings.Contains(v, "=> ./allowed") {
		t.Errorf("a replaced module's version %q does not name its replacement", v)
	}
}

// TestLinkedModules_TheBinary: every module the signalgate binary links
// on the release targets passes the check (what make licenses runs), the
// list holds gin, go-isatty, pgerrcode, the yaml module, klauspost/compress
// and the standard library, and the BoringCrypto licence is reported, not
// read.
func TestLinkedModules_TheBinary(t *testing.T) {
	mods, err := LinkedModules(t.Context(), repoRoot(t), []string{"./cmd/signalgate"}, ReleaseTargets())
	if err != nil {
		t.Fatal(err)
	}
	checked, err := CheckLicenses(mods)
	if err != nil {
		t.Fatal(err)
	}
	paths := map[string]bool{}
	for _, ml := range checked {
		paths[ml.Module.Path] = true
		for _, p := range ml.Problems {
			t.Errorf("%s %s: %s", ml.Module.Path, ml.Module.Version, p)
		}
	}
	for _, p := range []string{"github.com/gin-gonic/gin", "github.com/mattn/go-isatty", "github.com/jackc/pgerrcode", "gopkg.in/yaml.v3", "github.com/klauspost/compress", StdModule} {
		if !paths[p] {
			t.Errorf("%s is not in the linked set", p)
		}
	}
	std := checked[len(checked)-1].Module
	if std.Path != StdModule || std.Excluded["src/crypto/internal/boring/LICENSE"] == "" || slices.Contains(std.LicenseFiles, "src/crypto/internal/boring/LICENSE") {
		t.Errorf("the standard library entry: files %v, excluded %v", std.LicenseFiles, std.Excluded)
	}
	t.Logf("%d modules (the standard library included) pass on %d targets", len(checked), len(ReleaseTargets()))
}

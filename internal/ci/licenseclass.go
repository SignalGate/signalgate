package ci

import (
	_ "embed"
	"fmt"
	"slices"
	"strings"
	"unicode"
)

// AllowedLicenses are the licences a linked module may carry, as SPDX ids:
// the permissive licences that need only their notice kept. PostgreSQL
// (the ISC-like licence of the PostgreSQL project) covers the error-code
// table of github.com/jackc/pgerrcode.
func AllowedLicenses() []string {
	return []string{"Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "MIT", "MIT-0", "PostgreSQL"}
}

// allowedExceptions are the SPDX licence exceptions that a WITH clause of
// an SPDX-License-Identifier line may name. The allowlist names none, so
// every WITH clause fails.
var allowedExceptions []string

// licenseTemplate is the canonical wording of one allowed licence. A text
// holds it when a word alignment matches at least minMatch of its words
// and, for each required phrase, at least minPhrase of that phrase's words.
// Its holder slots (holderSlot) stand for the copyright holder's name. Its
// grant clauses are what the licence permits: a copy that lacks one of
// their key words (grantKey) is a narrowed licence, and fails.
type licenseTemplate struct {
	id       string
	words    []string
	required [][2]int // word ranges of the required phrases
	grant    [][2]int // word ranges of the grant clauses
}

// grantKey reports whether a word of a grant clause is a key word: every
// word but "and" and "or", whose loss ("sublicense, sell" for
// "sublicense, and/or sell") narrows nothing.
func grantKey(w string) bool { return w != "and" && w != "or" }

const (
	minMatch  = 0.90
	minPhrase = 0.80
)

// holderSlot is the word of a template that stands for the copyright
// holder's name ("{holder}" in the template's text): the text there may
// hold any name of at most maxHolderWords words ("THE AUTHORS OR
// COPYRIGHT HOLDERS", "Google Inc.", "THE UNIVERSITY OF CALIFORNIA"). It
// never equals a text word.
const (
	holderSlot     = "\x00holder"
	maxHolderWords = 10
)

// templateWords is the words of a template's text, each "{holder}" a
// holderSlot.
func templateWords(text string) []string {
	var out []string
	for i, part := range strings.Split(text, "{holder}") {
		if i > 0 {
			out = append(out, holderSlot)
		}
		out = append(out, normWords(part)...)
	}
	return out
}

// The short permissive licences, word for word, with a holder slot where
// the licence names the copyright holder (an alignment skips the text's
// extra words, and counts them).
var licenseTemplates = func() []licenseTemplate {
	const (
		mitGrant = "Permission is hereby granted, free of charge, to any person obtaining a copy of this software " +
			"and associated documentation files (the \"Software\"), to deal in the Software without restriction, " +
			"including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, " +
			"and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so"
		mitCondition = "subject to the following conditions: The above copyright notice and this permission notice " +
			"shall be included in all copies or substantial portions of the Software."
		mitWarranty = "THE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING " +
			"BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND " +
			"NONINFRINGEMENT. IN NO EVENT SHALL {holder} BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER " +
			"LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN " +
			"CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE."
		bsdConditions = "Redistribution and use in source and binary forms, with or without modification, are " +
			"permitted provided that the following conditions are met: Redistributions of source code must retain " +
			"the above copyright notice, this list of conditions and the following disclaimer. Redistributions in " +
			"binary form must reproduce the above copyright notice, this list of conditions and the following " +
			"disclaimer in the documentation and/or other materials provided with the distribution."
		bsdName = "Neither the name of {holder} nor the names of its contributors may be used to " +
			"endorse or promote products derived from this software without specific prior written permission."
		bsdWarranty = "THIS SOFTWARE IS PROVIDED BY {holder} \"AS IS\" AND ANY EXPRESS " +
			"OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND " +
			"FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL {holder} " +
			"BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL " +
			"DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, " +
			"DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN " +
			"CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE " +
			"USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE."
		isc = "Permission to use, copy, modify, and/or distribute this software for any purpose with or without " +
			"fee is hereby granted, provided that the above copyright notice and this permission notice appear in " +
			"all copies. THE SOFTWARE IS PROVIDED \"AS IS\" AND {holder} DISCLAIMS ALL WARRANTIES WITH REGARD TO " +
			"THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL " +
			"{holder} BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER " +
			"RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER " +
			"TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE."
		postgres = "Permission to use, copy, modify, and distribute this software and its documentation for any " +
			"purpose, without fee, and without a written agreement is hereby granted, provided that the above " +
			"copyright notice and this paragraph and the following two paragraphs appear in all copies. IN NO EVENT " +
			"SHALL {holder} BE LIABLE TO ANY PARTY FOR DIRECT, INDIRECT, SPECIAL, INCIDENTAL, OR CONSEQUENTIAL DAMAGES, " +
			"INCLUDING LOST PROFITS, ARISING OUT OF THE USE OF THIS SOFTWARE AND ITS DOCUMENTATION, EVEN IF {holder} " +
			"HAS BEEN ADVISED OF THE POSSIBILITY OF SUCH DAMAGE. {holder} SPECIFICALLY DISCLAIMS ANY WARRANTIES, " +
			"INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR " +
			"PURPOSE. THE SOFTWARE PROVIDED HEREUNDER IS ON AN \"AS IS\" BASIS, AND {holder} HAS NO OBLIGATIONS TO " +
			"PROVIDE MAINTENANCE, SUPPORT, UPDATES, ENHANCEMENTS, OR MODIFICATIONS."
		apacheNotice = "Licensed under the Apache License, Version 2.0 (the \"License\"); you may not use this file " +
			"except in compliance with the License. You may obtain a copy of the License at " +
			"http://www.apache.org/licenses/LICENSE-2.0 Unless required by applicable law or agreed to in writing, " +
			"software distributed under the License is distributed on an \"AS IS\" BASIS, WITHOUT WARRANTIES OR " +
			"CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing " +
			"permissions and limitations under the License."
		// The grant clauses: what each licence permits.
		bsdGrant = "Redistribution and use in source and binary forms, with or without modification, are permitted"
		iscGrant = "Permission to use, copy, modify, and/or distribute this software for any purpose with or without " +
			"fee is hereby granted"
		postgresGrant = "Permission to use, copy, modify, and distribute this software and its documentation for any " +
			"purpose, without fee, and without a written agreement is hereby granted"
	)
	phrases := func(id, what string, words []string, phrases []string) [][2]int {
		var out [][2]int
		for _, phrase := range phrases {
			pw := templateWords(phrase)
			at := indexWords(words, pw, 0)
			if at < 0 {
				panic("ci: a " + what + " is not part of the " + id + " template")
			}
			out = append(out, [2]int{at, at + len(pw)})
		}
		return out
	}
	tmpl := func(id string, parts, required, grant []string) licenseTemplate {
		t := licenseTemplate{id: id, words: templateWords(strings.Join(parts, " "))}
		t.required = phrases(id, "required phrase", t.words, required)
		t.grant = phrases(id, "grant clause", t.words, grant)
		return t
	}
	// The order matters: a longer wording is tried before the shorter one
	// it contains (BSD-3 before BSD-2, MIT before MIT-0).
	return []licenseTemplate{
		tmpl("BSD-3-Clause", []string{bsdConditions, bsdName, bsdWarranty}, []string{bsdName}, []string{bsdGrant}),
		tmpl("BSD-2-Clause", []string{bsdConditions, bsdWarranty}, nil, []string{bsdGrant}),
		tmpl("MIT", []string{mitGrant, mitCondition, mitWarranty}, []string{mitCondition}, []string{mitGrant}),
		tmpl("MIT-0", []string{mitGrant + ".", mitWarranty}, nil, []string{mitGrant}),
		tmpl("ISC", []string{isc}, nil, []string{iscGrant}),
		tmpl("PostgreSQL", []string{postgres}, nil, []string{postgresGrant}),
		// The file notice points to the licence and grants nothing itself.
		tmpl("Apache-2.0", []string{apacheNotice}, nil, nil),
	}
}()

// The Apache License 2.0 is recognised by its structure and its text. Its
// section headings, in order from the title (or the terms heading) to "END
// OF TERMS AND CONDITIONS" and optionally its appendix, give its layout;
// then each part is aligned with the same part of the licence's verbatim
// text (apache-2.0.txt, https://www.apache.org/licenses/LICENSE-2.0.txt),
// and only the words that align are the licence's.
//
//go:embed apache-2.0.txt
var apacheText string

var (
	apacheTitle   = normWords("Apache License Version 2.0, January 2004")
	apacheAnchors = func() [][]string {
		var out [][]string
		for _, s := range []string{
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
			out = append(out, normWords(s))
		}
		return out
	}()
	apacheAppendix    = normWords("APPENDIX: How to apply the Apache License to your work.")
	apacheAppendixEnd = normWords("limitations under the License.")

	// apacheWords and apacheParts are the verbatim text's words and its
	// layout (title, terms and appendix all present).
	apacheWords = normWords(apacheText)
	apacheParts = func() apacheLayout {
		l, ok := findApacheLayout(apacheWords, make([]bool, len(apacheWords)), 0)
		if !ok || l.start == l.anchors[0] || l.appStart == l.end || l.start != 0 || l.end != len(apacheWords) {
			panic("ci: apache-2.0.txt is not the Apache License 2.0 with its title and appendix")
		}
		return l
	}()

	// apacheGrants are the grant clauses of sections 2 and 3 in the
	// verbatim text (word ranges): the copyright licence and the patent
	// licence, up to what each permits. A copy that lacks one of their key
	// words is a narrowed licence.
	apacheGrants = func() [][2]int {
		var out [][2]int
		for _, s := range []string{
			"Subject to the terms and conditions of this License, each Contributor hereby grants to You a perpetual, " +
				"worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license to reproduce, prepare " +
				"Derivative Works of, publicly display, publicly perform, sublicense, and distribute the Work and such " +
				"Derivative Works in Source or Object form.",
			"Subject to the terms and conditions of this License, each Contributor hereby grants to You a perpetual, " +
				"worldwide, non-exclusive, no-charge, royalty-free, irrevocable (except as stated in this section) patent " +
				"license to make, have made, use, offer to sell, sell, import, and otherwise transfer the Work",
		} {
			w := normWords(s)
			at := indexWords(apacheWords, w, 0)
			if at < 0 || at < apacheParts.anchors[2] || at+len(w) > apacheParts.anchors[4] {
				panic("ci: a grant clause is not part of sections 2 and 3 of apache-2.0.txt")
			}
			out = append(out, [2]int{at, at + len(w)})
		}
		return out
	}()

	// apachePlaceholder is the appendix's "[yyyy] [name of copyright
	// owner]" (a word range of the verbatim text), which a copy fills in
	// with its own year and holder: its words are not missing when a copy
	// has others there.
	apachePlaceholder = func() [2]int {
		w := normWords("Copyright [yyyy] [name of copyright owner]")
		at := indexWords(apacheWords, w, apacheParts.appStart)
		if at < 0 {
			panic("ci: apache-2.0.txt has no appendix copyright line")
		}
		return [2]int{at + 1, at + len(w)}
	}()
)

// apacheLayout is where one Apache License text lies, as word indices: its
// start (the title, or the terms heading when it has no title), each
// heading of apacheAnchors, the end of the terms, and the appendix
// (appStart == end == termsEnd when it has none). A copy without the END
// line has termsEnd == appStart == -1 and ends where section 9's window
// does.
type apacheLayout struct {
	start         int
	anchors       []int
	termsEnd      int
	appStart, end int
}

// The licences outside the allowlist that the check names when the file
// mentions them anywhere, inside an allowed licence's text too: by name
// (deniedSignatures), by SPDX id or short form (deniedStems and
// deniedIDs), as any other "Public License" (deniedCatchAll), or as any
// other "<Name> License" (namedLicences). On an SPDX-License-Identifier
// line every licence id outside the allowlist is named (spdxRefused). Any
// other text that no allowed licence explains counts as unexplained or
// inserted words.
var deniedSignatures = []struct {
	id     string
	phrase []string
}{
	{"GPL", normWords("GNU General Public License")},
	{"LGPL", normWords("GNU Lesser General Public License")},
	{"LGPL", normWords("GNU Library General Public License")},
	{"AGPL", normWords("GNU Affero General Public License")},
	{"MPL", normWords("Mozilla Public License")},
	{"EPL", normWords("Eclipse Public License")},
	{"CDDL", normWords("Common Development and Distribution License")},
	{"SSPL", normWords("Server Side Public License")},
	{"BUSL", normWords("Business Source License")},
	{"Elastic", normWords("Elastic License")},
	{"Commons-Clause", normWords("Commons Clause")},
	{"CC", normWords("Creative Commons")},
	{"EUPL", normWords("European Union Public Licence")},
	{"EUPL", normWords("European Union Public License")},
	{"Artistic", normWords("Artistic License")},
	{"BSL-1.0", normWords("Boost Software License")},
	{"JSON", normWords("The Software shall be used for Good, not Evil.")},
	{"Unlicense", normWords("This is free and unencumbered software released into the public domain")},
	{"Zlib", normWords("Permission is granted to anyone to use this software for any purpose, including commercial applications")},
	{"OSL", normWords("Open Software License")},
	{"AFL", normWords("Academic Free License")},
	{"PSF", normWords("Python Software Foundation License")},
	// The advertising clause of the original four-clause BSD licence, whose
	// other clauses are BSD-3-Clause's.
	{"BSD-4-Clause", normWords("All advertising materials mentioning features or use of this software must display")},
	{"CC", normWords("CC-BY")},
}

// deniedStems are the SPDX ids and short forms of licences outside the
// allowlist, as words: a word of the file that is a stem, alone or with a
// version written onto it ("GPL", "GPLv3", "gpl2", "AGPLv3", "LGPLv2"), is
// that licence. An id with a separate version reads as the stem and its
// digits ("GPL-2.0-only" is gpl 2 0 only, "MPL-2.0" mpl 2 0, "BUSL-1.1"
// busl 1 1), so the stem alone names it. A stem that needs a version is
// only a licence with one, written on or as the next word ("CC0", "ELv2",
// "Elastic-2.0", "Artistic-2.0", "PSF-2.0", "Python-2.0").
var deniedStems = []struct {
	stem, id    string
	needVersion bool
}{
	{"agpl", "AGPL", false}, {"lgpl", "LGPL", false}, {"gpl", "GPL", false},
	{"mpl", "MPL", false}, {"epl", "EPL", false}, {"cddl", "CDDL", false},
	{"sspl", "SSPL", false}, {"busl", "BUSL", false}, {"bsl", "BSL", false},
	{"eupl", "EUPL", false}, {"osl", "OSL", false}, {"afl", "AFL", false},
	{"cpal", "CPAL", false}, {"gfdl", "GFDL", false}, {"ofl", "OFL", false},
	{"wtfpl", "WTFPL", false}, {"unlicense", "Unlicense", false}, {"polyform", "PolyForm", false},
	{"cc", "CC", true}, {"elv", "Elastic", true},
	// The SPDX ids of the families deniedSignatures names by their full
	// names (Elastic-2.0, Artistic-1.0 and -2.0, Zlib, PSF-2.0 and
	// Python-2.0); BSD-4-Clause and the JSON licence are in deniedIDs.
	{"elastic", "Elastic", true}, {"artistic", "Artistic", true}, {"zlib", "Zlib", false},
	{"psf", "PSF", true}, {"python", "PSF", true},
	// Other source-available and copyleft families, by SPDX id or short
	// form: the Functional Source License (FSL-1.1-MIT, FSL-1.1-Apache-2.0),
	// the Redis Source Available License (RSALv2), APSL, NPL, QPL, RPL, CPL,
	// CeCILL, Sleepycat and the Hippocratic License.
	{"fsl", "FSL", false}, {"rsal", "RSAL", false}, {"apsl", "APSL", false}, {"npl", "NPL", false},
	{"qpl", "QPL", false}, {"rpl", "RPL", false}, {"cpl", "CPL", false}, {"cecill", "CECILL", false},
	{"sleepycat", "Sleepycat", false}, {"hippocratic", "Hippocratic", false},
}

// deniedIDs are SPDX ids of licences outside the allowlist that read as
// more than one word, as words ("BSD-4-Clause" is bsd 4 clause, "MS-PL"
// ms pl); "apache 1" is the Apache License 1.0 or 1.1 ("Apache-1.1"), and
// "apache license version 1" the same named in full.
var deniedIDs = []struct {
	id    string
	words []string
}{
	{"BSD-4-Clause", normWords("BSD-4-Clause")},
	// "JSON" alone is a word of holders' names (json-iterator's MIT).
	{"JSON", normWords("JSON License")},
	{"MS-PL", normWords("MS-PL")}, {"MS-RL", normWords("MS-RL")},
	{"Apache-1", normWords("Apache-1")}, {"Apache-1", normWords("Apache License 1")},
	{"Apache-1", normWords("Apache License, Version 1")},
	{"CC", normWords("CC-PDDC")},
}

// deniedStem returns the licence a word names by its SPDX id or short
// form, or "": next is the word after it ("" at the end), which may hold
// the version a stem needs.
func deniedStem(w, next string) string {
	for _, s := range deniedStems {
		rest, ok := strings.CutPrefix(w, s.stem)
		if !ok {
			continue
		}
		if rest == "" && (!s.needVersion || allDigits(next)) {
			return s.id
		}
		if v := strings.TrimPrefix(rest, "v"); v != "" && allDigits(v) {
			return s.id
		}
	}
	return ""
}

// deniedCatchAll is any other "Public License" (Common, Microsoft,
// Netscape, Reciprocal and the like): reported as "a Public License" when
// the file names no other licence outside the allowlist. No allowed
// licence's wording holds the phrase.
var deniedCatchAll = normWords("Public License")

// Licensing is what one licence file holds.
type Licensing struct {
	// IDs are the allowed licences found, in text order (a file may hold
	// several, and one licence more than once).
	IDs []string
	// Denied names licences outside the allowlist that the file mentions,
	// wherever they are, inside an allowed licence's text too.
	Denied []string
	// Unexplained counts the words outside every allowed licence's text
	// but title words and the notice of each copyright line (a line led by
	// "Copyright", "©" or "(c)" and a year: its mark, years, "All rights
	// reserved" and a holder's name of at most 10 words, maxHolderWords,
	// with at most MaxHolderNoteWords such words in the file); "All rights
	// reserved" on a line of its own is not counted either.
	Unexplained int
	// Inserted counts, in the allowed licence's text that has the most of
	// them, the words between its first and last word that are not the
	// licence's own: not aligned with its wording, not a holder's name of
	// at most 10 words in one of its holder slots, not a clause number or
	// list letter, and, in an Apache appendix only (where the licence has
	// a copyright line to fill in), not the notice of a copyright line,
	// whose holders' names may take 10 words in all there. They are terms
	// written into the licence.
	Inserted int
	// InsertedIn is the licence that Inserted counts the words of.
	InsertedIn string
	// GrantLacks are the key words (grantKey) of an allowed licence's
	// grant clauses that the file's copy of it lacks, in the licence's
	// order: MIT's and MIT-0's grant sentence (with its verbs "use, copy,
	// modify, merge, publish, distribute, sublicense, and/or sell"), ISC's
	// and PostgreSQL's grant, BSD's "Redistribution and use in source and
	// binary forms, with or without modification, are permitted", and the
	// grant clauses of Apache sections 2 and 3. GrantIn is that licence,
	// the first in the file that lacks any. Such a licence is narrowed.
	GrantLacks []string
	GrantIn    string
	// Missing counts, in the allowed licence's text that lacks the most,
	// the words of the licence's wording that the copy does not have
	// (outside its holder slots and the Apache appendix's "[yyyy] [name of
	// copyright owner]"); MissingIn is that licence.
	Missing   int
	MissingIn string
	// Restrictions are the words of RestrictionWords that the file holds
	// outside its allowed licences' own wording (in a note, a title, a
	// copyright line, a holder slot or words written into a licence), each
	// once, in text order.
	Restrictions []string
	// Words counts the file's words.
	Words int
}

// RestrictionWords are the words of a restriction on selling, commercial,
// production or personal use, hosting, competing, fees or revocation.
// None is part of a file's text unless an allowed licence's wording holds
// it there (MIT's "sell copies", Apache's "termination"): the check
// refuses any other one, wherever it is. No licence file of the module
// cache that passes the check holds one.
func RestrictionWords() []string {
	return slices.Clone(restrictionWords)
}

var restrictionWords = []string{
	"sell", "sells", "selling", "sold", "sale", "sales", "resell", "resells", "reselling", "resale",
	"commercial", "commercially", "noncommercial", "noncommercially", "production", "nonproduction",
	"personal", "evaluation", "hosted", "hosting", "saas", "compete", "competing", "competitor", "competitors",
	"forbid", "forbids", "forbidden", "forbidding", "prohibit", "prohibits", "prohibited", "prohibiting", "prohibition",
	"restrict", "restricts", "restricted", "restricting", "restriction", "restrictions",
	"royalty", "royalties", "fee", "fees", "payment", "payments", "pay", "paid", "price", "purchase",
	"revenue", "monetize", "monetization", "subscription", "subscriptions", "rent", "rental", "lease",
	"revoke", "revokes", "revoked", "revocable", "revocation", "terminate", "terminates", "terminated", "termination",
}

// Problem says why the file fails the check, or "" when it passes: a
// licence outside the allowlist, no allowed licence, an allowed licence
// whose grant lacks a key word, a restriction word outside the licences'
// wording, words written into an allowed licence's text, words missing
// from it, or more text than a title and copyright lines that no allowed
// licence explains (another licence, or terms added to one).
func (l Licensing) Problem() string {
	switch {
	case len(l.Denied) > 0:
		return fmt.Sprintf("holds %s, which the allowlist (%s) does not admit", strings.Join(l.Denied, ", "), strings.Join(AllowedLicenses(), ", "))
	case len(l.IDs) == 0:
		return fmt.Sprintf("holds no licence the check recognises (allowed: %s)", strings.Join(AllowedLicenses(), ", "))
	case len(l.GrantLacks) > 0:
		return fmt.Sprintf("holds %s without %q of its grant: a narrowed licence", l.GrantIn, strings.Join(l.GrantLacks, ", "))
	case len(l.Restrictions) > 0:
		return fmt.Sprintf("holds %q outside the wording of %s: terms written into or beside it", strings.Join(l.Restrictions, ", "), strings.Join(dedupe(l.IDs), ", "))
	case l.Inserted > MaxInserted:
		return fmt.Sprintf("holds %d words inside its %s text that the licence does not have (at most %d may differ): terms written into it", l.Inserted, l.InsertedIn, MaxInserted)
	case l.Missing > MaxMissing:
		return fmt.Sprintf("lacks %d words of the %s wording (at most %d may be missing): a narrowed licence", l.Missing, l.MissingIn, MaxMissing)
	case l.Unexplained > MaxNoteWords:
		return fmt.Sprintf("holds %d words beside %s that no allowed licence explains (at most %d may be notes): another licence, or terms added to one", l.Unexplained, strings.Join(dedupe(l.IDs), ", "), MaxNoteWords)
	}
	return ""
}

// MaxNoteWords is how many words of a file, outside its licences' texts,
// may be notes around them (such as "This project is covered by two
// different licenses" and the files each one covers; the longest among
// the linked modules has 48). Title words and the commonest small words
// are not counted, and neither is a copyright line's notice
// (Licensing.Unexplained). A longer unexplained text is another licence
// or added terms.
const MaxNoteWords = 60

// MaxHolderNoteWords is how many words of holders' names the copyright
// lines outside a file's licences may hold in all without counting as
// notes, at most maxHolderWords on one line (the most among the linked
// modules is 13, on four copyright lines). The words past either bound
// count as notes.
const MaxHolderNoteWords = 20

// MaxInserted is how many words inside one licence's text may differ from
// the licence (Licensing.Inserted) beyond its holder slots and the notice
// of a copyright line: a word changed here and there in a copy, such as
// the X11 wording's "(including the next paragraph)" (4 words; every
// licence file the binary links has 0).
const MaxInserted = 5

// MaxMissing is how many words of an allowed licence's wording one copy of
// it may lack (Licensing.Missing) beyond its holder slots and the Apache
// appendix's placeholder, with every key word of its grant clauses there
// (Licensing.GrantLacks): a clause worded a little differently, such as a
// BSD-3-Clause name clause that reads "The names of its contributors may
// not be used" (5 words; the most among the licence files of the module
// cache that pass, and 0 in every licence file the binary links).
const MaxMissing = 5

func dedupe(ids []string) []string {
	var out []string
	for _, id := range ids {
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}

// lword is one word of a licence file and the line it is on.
type lword struct {
	w    string
	line int
}

// licenceSpan is one allowed licence found in a file: its id, the word
// range from its first aligned word to its last, and the range where the
// licence itself has a copyright line (an Apache appendix; empty for the
// others).
type licenceSpan struct {
	start, end int
	id         string
	notice     [2]int
	missing    int
	lacks      []string
}

// alignment is where a licence's wording lies in a file: the text words
// aligned with its words, and the text words that fill its holder slots.
type alignment struct {
	aligned, holder []int
	// notice is the word range where the licence has a copyright line to
	// fill in: the Apache appendix, when the text has one.
	notice [2]int
	// missing counts the licence's words that no text word aligns with
	// (holder slots and the Apache appendix's placeholder aside), and
	// lacks lists the key words of its grant clauses among them.
	missing int
	lacks   []string
}

// ClassifyLicense reads one licence file.
func ClassifyLicense(text string) Licensing {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	var words []lword
	// raw is each word as the text writes it (its case).
	var raw []string
	// mark is a word of a copyright line's notice that names no holder:
	// its mark, a year, "All rights reserved" (on any line); noticeHolder
	// is a word of a copyright line's holder's name.
	var mark, noticeHolder []bool
	for i, ln := range lines {
		lw, rw := splitWords(ln)
		m, h := noticeWords(ln, lw)
		mark = append(mark, m...)
		noticeHolder = append(noticeHolder, h...)
		raw = append(raw, rw...)
		for _, w := range lw {
			words = append(words, lword{w, i})
		}
	}
	plain := make([]string, len(words))
	for i, w := range words {
		plain[i] = w.w
	}
	res := Licensing{Words: len(words)}
	// covered marks the words an allowed licence's alignment matched (only
	// those are the licence's), holder the words in its holder slots.
	covered := make([]bool, len(words))
	holder := make([]bool, len(words))
	var spans []licenceSpan
	take := func(id string, a alignment) {
		for _, i := range a.aligned {
			covered[i] = true
		}
		for _, i := range a.holder {
			holder[i] = true
		}
		spans = append(spans, licenceSpan{a.aligned[0], a.aligned[len(a.aligned)-1] + 1, id, a.notice, a.missing, a.lacks})
	}

	// The Apache License by its structure and its text, as often as it
	// occurs.
	for from := 0; ; {
		l, ok := findApacheLayout(plain, covered, from)
		if !ok {
			break
		}
		a, ok := alignApache(plain, covered, l)
		if !ok {
			from = l.anchors[0] + 1 // a heading without the licence's text
			continue
		}
		take("Apache-2.0", a)
		from = a.aligned[len(a.aligned)-1] + 1
	}
	// The short licences by alignment, each as often as it occurs.
	for _, t := range licenseTemplates {
		for {
			a, ok := alignTemplate(t, plain, covered)
			if !ok {
				break
			}
			take(t.id, a)
		}
	}
	slices.SortStableFunc(spans, func(a, b licenceSpan) int { return a.start - b.start })
	inside := make([]bool, len(words))
	for _, sp := range spans {
		res.IDs = append(res.IDs, sp.id)
		n := 0
		// Where the licence has a copyright line to fill in (an Apache
		// appendix), copyright lines may name holders in maxHolderWords
		// words in all; their other holder words count, and so does every
		// word of a copyright line anywhere else in a licence's text.
		holderLeft := maxHolderWords
		for i := sp.start; i < sp.end; i++ {
			inside[i] = true
			inNotice := i >= sp.notice[0] && i < sp.notice[1]
			switch {
			case covered[i] || holder[i] || listMarker(words[i].w):
			case inNotice && mark[i]:
			case inNotice && noticeHolder[i] && holderLeft > 0:
				holderLeft--
			default:
				n++
			}
		}
		if n > res.Inserted {
			res.Inserted, res.InsertedIn = n, sp.id
		}
		if sp.missing > res.Missing {
			res.Missing, res.MissingIn = sp.missing, sp.id
		}
		if len(sp.lacks) > 0 && res.GrantIn == "" {
			res.GrantLacks, res.GrantIn = sp.lacks, sp.id
		}
	}
	// The words outside every licence's text: notes, or another licence.
	// A copyright line's holder may take maxHolderWords words of the line
	// and MaxHolderNoteWords of the file.
	holderLeft, line, lineLeft := MaxHolderNoteWords, -1, 0
	for i, w := range words {
		if inside[i] || mark[i] || titleWord(w.w) {
			continue
		}
		if w.line != line {
			line, lineLeft = w.line, maxHolderWords
		}
		if noticeHolder[i] && lineLeft > 0 && holderLeft > 0 {
			lineLeft--
			holderLeft--
			continue
		}
		res.Unexplained++
	}
	// An SPDX-License-Identifier tag and its expression are judged by the
	// expression's parse: those words are not read for licence names and
	// ids again. The words before the tag on its line are read like every
	// other word of the file.
	spdx, tagAt := spdxRefused(lines)
	judged := judgedWords(lines, tagAt)
	if len(judged) != len(plain) {
		panic("ci: the judged words of a licence file are not its words")
	}
	denied, named := deniedIn(judged)
	res.Denied = dedupe(slices.Concat(spdx, denied, namedLicences(judged, raw, covered, named)))
	for i, w := range words {
		if !covered[i] && slices.Contains(restrictionWords, w.w) && !slices.Contains(res.Restrictions, w.w) {
			res.Restrictions = append(res.Restrictions, w.w)
		}
	}
	return res
}

// deniedIn names the licences outside the allowlist that words mention:
// by name, then by SPDX id or short form, each once in that order, and "a
// Public License" for any other public licence when none is named. named
// marks the words of each name, id and short form it found.
func deniedIn(words []string) (out []string, named []bool) {
	named = make([]bool, len(words))
	add := func(id string, from, to int) {
		for i := from; i < to; i++ {
			named[i] = true
		}
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	for _, d := range deniedSignatures {
		for at := indexWords(words, d.phrase, 0); at >= 0; at = indexWords(words, d.phrase, at+1) {
			add(d.id, at, at+len(d.phrase))
		}
	}
	for i, w := range words {
		next := ""
		if i+1 < len(words) {
			next = words[i+1]
		}
		if id := deniedStem(w, next); id != "" {
			add(id, i, i+1)
		}
		for _, d := range deniedIDs {
			if i+len(d.words) <= len(words) && slices.Equal(words[i:i+len(d.words)], d.words) {
				add(d.id, i, i+len(d.words))
			}
		}
	}
	if len(out) == 0 {
		for at := indexWords(words, deniedCatchAll, 0); at >= 0; at = indexWords(words, deniedCatchAll, at+1) {
			add("a Public License", at, at+len(deniedCatchAll))
		}
	}
	return out, named
}

// licenceNameWords are the words that may stand before "License" (or
// "Licence") without naming another licence: the allowed licences' own
// names and title words ("MIT License", "BSD 3-Clause License", "Apache
// License", "Simplified BSD License"), every word that stands before
// "license" in an allowed licence's wording ("this License", "Grant of
// Patent License"), the words that open a sentence about one ("The
// License", "Such License"), and "spdx" ("SPDX-License-Identifier").
var licenceNameWords = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields("mit bsd isc apache postgresql postgres expat x11 clause simplified new revised modified " +
		"attribution the this that these those a an its their our your his her such said same any each every which whose " +
		"other another spdx") {
		m[w] = true
	}
	texts := [][]string{apacheWords}
	for _, t := range licenseTemplates {
		texts = append(texts, t.words)
	}
	for _, words := range texts {
		for i := 1; i < len(words); i++ {
			if words[i] == "license" {
				m[words[i-1]] = true
			}
		}
	}
	return m
}()

// namedLicences names the other licences a file calls "<Name> License" or
// "<Name> Licence" outside the allowed licences' aligned wording: a
// "License" in title case after a word that starts with an upper-case
// letter, or "LICENSE" in capitals after a word in capitals, where that
// word is not one of licenceNameWords, not "Public" (deniedCatchAll names
// those), not part of a name deniedIn found (named) and not a word of an
// SPDX-License-Identifier tag or its expression (blank in norm, by
// judgedWords; the words before the tag on its line are read). The name is
// that word and up to three capitalised words before it ("Redis Source
// Available License", "Hypothetical License").
func namedLicences(norm, raw []string, covered, named []bool) []string {
	var out []string
	for i := 1; i < len(norm); i++ {
		if norm[i] != "license" || covered[i] || named[i] || named[i-1] {
			continue
		}
		p := i - 1
		switch {
		case allCaps(raw[i]):
			if !allCaps(raw[p]) {
				continue
			}
		case startsUpper(raw[i]):
			if !startsUpper(raw[p]) {
				continue
			}
		default:
			continue
		}
		if norm[p] == "" || licenceNameWords[norm[p]] || norm[p] == "public" {
			continue
		}
		k := p
		for k > 0 && k > p-3 && startsUpper(raw[k-1]) && norm[k-1] != "" && !licenceNameWords[norm[k-1]] && !named[k-1] {
			k--
		}
		name := strings.Join(raw[k:i+1], " ")
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out
}

func startsUpper(w string) bool {
	for _, r := range w {
		return unicode.IsUpper(r)
	}
	return false
}

// allCaps reports whether a word has a letter and no lower-case one.
func allCaps(w string) bool {
	letter := false
	for _, r := range w {
		if unicode.IsLower(r) {
			return false
		}
		letter = letter || unicode.IsLetter(r)
	}
	return letter
}

// spdxTag is the tag of an SPDX licence expression line, in lower case.
const spdxTag = "spdx-license-identifier"

// spdxRefused names what the SPDX-License-Identifier lines of a file hold
// that the allowlist does not admit, read from each raw line after its
// "SPDX-License-Identifier:" as an SPDX licence expression (licence ids
// joined by AND, OR and WITH, in parentheses or not; the operators in any
// case): every licence id that is not one of AllowedLicenses (compared
// case-insensitively; an id with "+", "or any later version", is not
// one), every LicenseRef- and DocumentRef- id, every WITH exception
// outside allowedExceptions, and an expression that does not parse, each
// as the line writes it. A line that names an allowed licence alone names
// nothing. tagAt maps the index of each line it read to the byte offset of
// the tag in that line: only the text from there on is the tag's.
func spdxRefused(lines []string) (out []string, tagAt map[int]int) {
	tagAt = map[int]int{}
	for n, ln := range lines {
		lower := asciiLower(ln)
		at := strings.Index(lower, spdxTag)
		if at < 0 {
			continue
		}
		rest := strings.TrimLeft(ln[at+len(spdxTag):], " \t")
		if !strings.HasPrefix(rest, ":") {
			continue // the tag in a sentence, not a tag line
		}
		tagAt[n] = at
		expr := strings.TrimSpace(rest[1:])
		expr = strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(expr, "*/"), "-->"))
		for _, r := range refusedInExpression(expr) {
			if !slices.Contains(out, r) {
				out = append(out, r)
			}
		}
	}
	return out, tagAt
}

// judgedWords is the words of lines (normWords, line by line, as
// ClassifyLicense splits them) with the words of each SPDX-License-Identifier
// tag and its expression blank: on a line of tagAt, every word from the
// tag's offset on. The words before the tag ("Portions are GPL-3.0-only;
// the rest: SPDX-License-Identifier: MIT") stay, so the prose checks read
// them; a comment marker ("//", "#", "/*", "<!--") holds no word. A word
// written onto the tag ("xSPDX-License-Identifier") starts before it and
// stays too.
func judgedWords(lines []string, tagAt map[int]int) []string {
	var out []string
	for n, ln := range lines {
		words := normWords(ln)
		if at, ok := tagAt[n]; ok {
			before := len(normWords(ln[:at]))
			for i := before; i < len(words); i++ {
				words[i] = ""
			}
		}
		out = append(out, words...)
	}
	return out
}

// unreadableSPDX is what spdxRefused names for an expression that does not
// parse.
const unreadableSPDX = "an SPDX expression the check cannot read"

// refusedInExpression parses one SPDX licence expression and returns what
// it holds outside the allowlist (spdxRefused).
func refusedInExpression(expr string) []string {
	toks, ok := spdxTokens(expr)
	if !ok {
		return []string{unreadableSPDX}
	}
	p := &spdxParser{toks: toks}
	if !p.or() || p.pos != len(p.toks) {
		return []string{unreadableSPDX}
	}
	return p.refused
}

// spdxTokens splits an expression into "(", ")" and words of letters,
// digits, ".", "-", "+" and ":"; any other character makes it unreadable.
func spdxTokens(expr string) ([]string, bool) {
	var toks []string
	for i := 0; i < len(expr); {
		switch c := expr[i]; {
		case c == ' ' || c == '\t':
			i++
		case c == '(' || c == ')':
			toks = append(toks, string(c))
			i++
		case spdxWordByte(c):
			j := i
			for j < len(expr) && spdxWordByte(expr[j]) {
				j++
			}
			toks = append(toks, expr[i:j])
			i = j
		default:
			return nil, false
		}
	}
	return toks, len(toks) > 0
}

func spdxWordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '+' || c == ':'
}

// spdxParser reads the tokens of one expression:
//
//	or     = and *("OR" and)
//	and    = with *("AND" with)
//	with   = "(" or ")" / id ["WITH" exception]
type spdxParser struct {
	toks    []string
	pos     int
	refused []string
}

func (p *spdxParser) op(name string) bool {
	if p.pos < len(p.toks) && strings.EqualFold(p.toks[p.pos], name) {
		p.pos++
		return true
	}
	return false
}

func (p *spdxParser) or() bool {
	if !p.and() {
		return false
	}
	for p.op("OR") {
		if !p.and() {
			return false
		}
	}
	return true
}

func (p *spdxParser) and() bool {
	if !p.with() {
		return false
	}
	for p.op("AND") {
		if !p.with() {
			return false
		}
	}
	return true
}

func (p *spdxParser) with() bool {
	if p.pos >= len(p.toks) {
		return false
	}
	if p.toks[p.pos] == "(" {
		p.pos++
		if !p.or() || p.pos >= len(p.toks) || p.toks[p.pos] != ")" {
			return false
		}
		p.pos++
		return true
	}
	id := p.toks[p.pos]
	if !spdxLicenseID(id) {
		return false
	}
	p.pos++
	if !spdxAllowed(id) {
		p.refuse(id)
	}
	if p.op("WITH") {
		if p.pos >= len(p.toks) || !spdxIDString(p.toks[p.pos]) {
			return false
		}
		exc := p.toks[p.pos]
		p.pos++
		if !slices.ContainsFunc(allowedExceptions, func(a string) bool { return strings.EqualFold(a, exc) }) {
			p.refuse("WITH " + exc)
		}
	}
	return true
}

func (p *spdxParser) refuse(what string) {
	if !slices.Contains(p.refused, what) {
		p.refused = append(p.refused, what)
	}
}

// spdxLicenseID reports whether a token is a licence id of an expression:
// an id string with an optional "+", or a LicenseRef- id with an optional
// "DocumentRef-…:" in front; the operators are not.
func spdxLicenseID(tok string) bool {
	for _, op := range []string{"AND", "OR", "WITH"} {
		if strings.EqualFold(tok, op) {
			return false
		}
	}
	if doc, ref, ok := strings.Cut(tok, ":"); ok {
		return hasPrefixFold(doc, "DocumentRef-") && spdxIDString(doc) && hasPrefixFold(ref, "LicenseRef-") && spdxIDString(ref)
	}
	return spdxIDString(strings.TrimSuffix(tok, "+"))
}

// spdxIDString reports whether s is an SPDX idstring: letters, digits,
// "." and "-".
func spdxIDString(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

// spdxAllowed reports whether a licence id of an expression is one of
// AllowedLicenses, case-insensitively.
func spdxAllowed(id string) bool {
	return slices.ContainsFunc(AllowedLicenses(), func(a string) bool { return strings.EqualFold(a, id) })
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

// asciiLower is s with A-Z in lower case and every other byte kept, so
// that its byte offsets are those of s.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// findApacheLayout finds the next Apache License 2.0 layout in words at or
// after from, none of its headings covered yet. A copy that stops after
// section 9, without "END OF TERMS AND CONDITIONS", ends where the
// alignment of section 9 ends.
func findApacheLayout(words []string, covered []bool, from int) (apacheLayout, bool) {
	first := indexUncovered(words, covered, apacheAnchors[0], from)
	if first < 0 {
		return apacheLayout{}, false
	}
	l := apacheLayout{start: first, anchors: []int{first}}
	if t := lastIndexWordsBefore(words, apacheTitle, first, 40); t >= 0 && !anyCovered(covered, t, first) {
		l.start = t
	}
	pos := first + len(apacheAnchors[0])
	last := len(apacheAnchors) - 1
	for k, a := range apacheAnchors[1:] {
		at := indexUncovered(words, covered, a, pos)
		if at < 0 && k+1 == last && len(l.anchors) == last {
			// No END line: section 9 runs on to the end of its text.
			l.termsEnd, l.appStart, l.end = -1, -1, min(len(words), pos+2*apacheSection9Words)
			return l, true
		}
		if at < 0 {
			return apacheLayout{}, false
		}
		l.anchors = append(l.anchors, at)
		pos = at + len(a)
	}
	l.termsEnd, l.appStart, l.end = pos, pos, pos
	if at := indexUncovered(words, covered, apacheAppendix, pos); at >= 0 && at-pos <= 10 {
		if e := indexUncovered(words, covered, apacheAppendixEnd, at); e >= 0 && e-at <= 300 {
			l.appStart, l.end = at, e+len(apacheAppendixEnd)
		}
	}
	return l, true
}

// apacheSection9Words is the number of words of section 9 of the verbatim
// text, its heading included.
var apacheSection9Words = func() int {
	n := len(apacheAnchors)
	idx := indexWords(apacheWords, apacheAnchors[n-2], 0)
	end := indexWords(apacheWords, apacheAnchors[n-1], idx)
	return end - idx
}()

// alignApache aligns each part of the layout l of words (the title, each
// section from its heading to the next, the appendix) with the same part
// of the verbatim text. It returns the alignment when the text holds at
// least minMatch of the licence's words in every part.
func alignApache(words []string, covered []bool, l apacheLayout) (alignment, bool) {
	t := apacheParts
	type part struct{ from, to, tFrom, tTo int }
	var parts []part
	if l.start < l.anchors[0] {
		parts = append(parts, part{l.start, l.anchors[0], t.start, t.anchors[0]})
	}
	for k := range l.anchors {
		var p part
		switch {
		case k+1 < len(l.anchors):
			p = part{l.anchors[k], l.anchors[k+1], t.anchors[k], t.anchors[k+1]}
		case l.termsEnd < 0:
			// No END line: section 9 alone, up to the end of the window.
			p = part{l.anchors[k], l.end, t.anchors[k], t.anchors[k+1]}
		default:
			p = part{l.anchors[k], l.termsEnd, t.anchors[k], t.termsEnd}
		}
		parts = append(parts, p)
	}
	var a alignment
	if l.appStart >= 0 && l.appStart < l.end {
		parts = append(parts, part{l.appStart, l.end, t.appStart, t.end})
		a.notice = [2]int{l.appStart, l.end}
	}
	// state is, for each word of the verbatim text, whether the copy has
	// the part it is in (1) and whether a text word aligns with it (2).
	state := make([]byte, len(apacheWords))
	for _, p := range parts {
		tpos := lcsAlign(apacheWords[p.tFrom:p.tTo], words[p.from:p.to], covered[p.from:p.to])
		got := 0
		for k, j := range tpos {
			state[p.tFrom+k] = 1
			if j >= 0 {
				a.aligned = append(a.aligned, p.from+j)
				state[p.tFrom+k] = 2
				got++
			}
		}
		if float64(got) < minMatch*float64(p.tTo-p.tFrom) {
			return alignment{}, false
		}
	}
	for i, s := range state {
		if s == 1 && (i < apachePlaceholder[0] || i >= apachePlaceholder[1]) {
			a.missing++
		}
	}
	for _, g := range apacheGrants {
		a.lacks = lacking(a.lacks, apacheWords[g[0]:g[1]], func(i int) bool { return state[g[0]+i] == 2 })
	}
	return a, len(a.aligned) > 0
}

// lacking appends to lacks, once each, the key words (grantKey) of a
// grant clause that are not aligned.
func lacking(lacks, clause []string, aligned func(int) bool) []string {
	for i, w := range clause {
		if grantKey(w) && !aligned(i) && !slices.Contains(lacks, w) {
			lacks = append(lacks, w)
		}
	}
	return lacks
}

// alignTemplate finds the best occurrence of t in words that overlaps no
// covered word, when its alignment is good enough.
func alignTemplate(t licenseTemplate, words []string, covered []bool) (alignment, bool) {
	n := len(t.words)
	need := 0
	for _, w := range t.words {
		if w != holderSlot {
			need++
		}
	}
	window := n + n/2 + 20 + maxHolderWords*(n-need)
	starts := map[int]bool{}
	// Candidate starts: a three-word run of the template's first words
	// found in the text.
	for j := 0; j+3 <= n && j < 12; j++ {
		for i := 0; i+3 <= len(words); i++ {
			if words[i] == t.words[j] && words[i+1] == t.words[j+1] && words[i+2] == t.words[j+2] && !covered[i] {
				starts[max(0, i-j-5)] = true
			}
		}
	}
	var best alignment
	bestStart := 0
	for s := range starts {
		e := min(len(words), s+window)
		tpos := lcsAlign(t.words, words[s:e], covered[s:e])
		var a alignment
		for _, j := range tpos {
			if j >= 0 {
				a.aligned = append(a.aligned, s+j)
			}
		}
		if len(a.aligned) == 0 || float64(len(a.aligned)) < minMatch*float64(need) || !phrasesMatched(t, tpos) {
			continue
		}
		a.holder = holderWords(t, tpos, s)
		a.missing = need - len(a.aligned)
		for _, g := range t.grant {
			a.lacks = lacking(a.lacks, t.words[g[0]:g[1]], func(i int) bool { return tpos[g[0]+i] >= 0 })
		}
		if len(a.aligned) > len(best.aligned) || (len(a.aligned) == len(best.aligned) && a.aligned[0] < bestStart) {
			best, bestStart = a, a.aligned[0]
		}
	}
	return best, len(best.aligned) > 0
}

// holderWords are the text words (offset by s) that fill t's holder slots
// under the alignment tpos: the words between the aligned template words
// around each slot, when there are at most maxHolderWords of them.
func holderWords(t licenseTemplate, tpos []int, s int) []int {
	var out []int
	for h, w := range t.words {
		if w != holderSlot {
			continue
		}
		p, q := h-1, h+1
		for p >= 0 && tpos[p] < 0 {
			p--
		}
		for q < len(tpos) && tpos[q] < 0 {
			q++
		}
		if p < 0 || q >= len(tpos) || tpos[q]-tpos[p]-1 > maxHolderWords {
			continue
		}
		for j := tpos[p] + 1; j < tpos[q]; j++ {
			out = append(out, s+j)
		}
	}
	return out
}

func phrasesMatched(t licenseTemplate, tpos []int) bool {
	for _, r := range t.required {
		got, need := 0, 0
		for i := r[0]; i < r[1]; i++ {
			if t.words[i] == holderSlot {
				continue
			}
			need++
			if tpos[i] >= 0 {
				got++
			}
		}
		if float64(got) < minPhrase*float64(need) {
			return false
		}
	}
	return true
}

// lcsAlign aligns the template with a window of text words (a longest
// common subsequence; covered words never match, and neither does a
// holder slot). It returns, for each template word, the window index of
// the text word aligned with it, or -1.
func lcsAlign(tmpl, text []string, covered []bool) []int {
	n, m := len(tmpl), len(text)
	dp := make([][]int32, n+1)
	for i := range dp {
		dp[i] = make([]int32, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			switch {
			case tmpl[i] == text[j] && !covered[j]:
				dp[i][j] = dp[i+1][j+1] + 1
			case dp[i+1][j] >= dp[i][j+1]:
				dp[i][j] = dp[i+1][j]
			default:
				dp[i][j] = dp[i][j+1]
			}
		}
	}
	tpos := make([]int, n)
	for i := range tpos {
		tpos[i] = -1
	}
	for i, j := 0, 0; i < n && j < m; {
		switch {
		case tmpl[i] == text[j] && !covered[j] && dp[i][j] == dp[i+1][j+1]+1:
			tpos[i] = j
			i++
			j++
		case dp[i+1][j] >= dp[i][j+1]:
			i++
		default:
			j++
		}
	}
	return tpos
}

// normWords splits text into lower-case words of letters and digits;
// "licence" is read as "license".
func normWords(text string) []string {
	norm, _ := splitWords(text)
	return norm
}

// splitWords splits text into words of letters and digits: norm in lower
// case ("licence" read as "license"), raw as the text writes them, one for
// one.
func splitWords(text string) (norm, raw []string) {
	var n, r strings.Builder
	flush := func() {
		if n.Len() > 0 {
			w := n.String()
			switch w {
			case "licence":
				w = "license"
			case "licences":
				w = "licenses"
			case "licenced":
				w = "licensed"
			}
			norm, raw = append(norm, w), append(raw, r.String())
			n.Reset()
			r.Reset()
		}
	}
	for _, c := range text {
		if l := unicode.ToLower(c); unicode.IsLetter(l) || unicode.IsDigit(l) {
			n.WriteRune(l)
			r.WriteRune(c)
		} else {
			flush()
		}
	}
	flush()
	return norm, raw
}

// isNoticeLine reports whether a line is shaped like a copyright notice:
// its first word is "Copyright" (or "Portions Copyright", "Parts
// Copyright"), its first mark is "©", or it starts with "(c)" followed by
// a year or "Copyright". A "(c)" list item is not one, and neither is a
// line that only holds a word such as "rights" or "authors".
func isNoticeLine(line string, words []string) bool {
	if len(words) == 0 {
		return false
	}
	for _, r := range strings.TrimSpace(line) {
		if r == '©' {
			return true
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '(' {
			break
		}
	}
	switch {
	case words[0] == "copyright":
		return true
	case len(words) > 1 && (words[0] == "portions" || words[0] == "parts") && words[1] == "copyright":
		return true
	case words[0] == "c" && len(words) > 1 && (allDigits(words[1]) || words[1] == "copyright"):
		return strings.HasPrefix(strings.TrimLeft(strings.ToLower(line), " \t*#/;>-"), "(c)")
	}
	return false
}

// noticeWords splits the words of one line: mark[i] is a word of a
// copyright notice that names no holder (on a copyright line, its
// "Copyright", "Portions", "(c)" and year words; on any line, an "All
// rights reserved"), and holder[i] the other words of a copyright line,
// its holder's name.
func noticeWords(line string, words []string) (mark, holder []bool) {
	mark, holder = make([]bool, len(words)), make([]bool, len(words))
	for i := 0; i+3 <= len(words); i++ {
		if words[i] == "all" && words[i+1] == "rights" && words[i+2] == "reserved" {
			mark[i], mark[i+1], mark[i+2] = true, true, true
		}
	}
	if !isNoticeLine(line, words) {
		return mark, holder
	}
	for i, w := range words {
		switch {
		case mark[i]:
		case w == "copyright" || w == "copyrighted" || w == "c" || allDigits(w):
			mark[i] = true
		case i == 0 && (w == "portions" || w == "parts"):
			mark[i] = true
		default:
			holder[i] = true
		}
	}
	return mark, holder
}

func allDigits(w string) bool {
	if w == "" {
		return false
	}
	for _, r := range w {
		if !unicode.IsDigit(r) {
			return false
		}
	}
	return true
}

// listMarker reports whether a word is a clause number or a list letter
// ("1." or "(a)"), which a licence's copy may add or renumber.
func listMarker(w string) bool {
	if len(w) == 1 {
		return true
	}
	for _, r := range w {
		if !unicode.IsDigit(r) {
			return false
		}
	}
	return true
}

// titleWord reports whether a word is part of a licence's title or a
// heading around it ("The MIT License (MIT)", "BSD 3-Clause License",
// "Apache License, Version 2.0"), a URL piece or a year.
func titleWord(w string) bool {
	switch w {
	case "the", "mit", "license", "licenses", "bsd", "isc", "apache", "version", "clause", "new", "simplified",
		"revised", "modified", "expat", "x11", "no", "attribution", "http", "https", "www", "org", "opensource",
		"txt", "md", "spdx", "identifier", "and", "or", "of", "a", "2", "3", "0", "1", "two", "three":
		return true
	}
	for _, r := range w {
		if !unicode.IsDigit(r) {
			return false
		}
	}
	return true
}

// indexWords returns the first index at or after from where phrase occurs
// in words, or -1.
func indexWords(words, phrase []string, from int) int {
	for i := max(from, 0); i+len(phrase) <= len(words); i++ {
		if slices.Equal(words[i:i+len(phrase)], phrase) {
			return i
		}
	}
	return -1
}

func indexUncovered(words []string, covered []bool, phrase []string, from int) int {
	for at := indexWords(words, phrase, from); at >= 0; at = indexWords(words, phrase, at+1) {
		if !anyCovered(covered, at, at+len(phrase)) {
			return at
		}
	}
	return -1
}

// lastIndexWordsBefore returns the last index of phrase that ends at or
// before end and starts at most within words before it, or -1.
func lastIndexWordsBefore(words, phrase []string, end, within int) int {
	for i := end - len(phrase); i >= 0 && i >= end-within; i-- {
		if slices.Equal(words[i:i+len(phrase)], phrase) {
			return i
		}
	}
	return -1
}

func anyCovered(covered []bool, from, to int) bool {
	for i := from; i < to && i < len(covered); i++ {
		if covered[i] {
			return true
		}
	}
	return false
}

package bootstrap

import (
	"os"
	"path/filepath"
	"testing"
	"unicode/utf16"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// utf16File is text as Windows PowerShell 5.1's > writes it: UTF-16, with
// the byte-order mark of the byte order (little-endian or big-endian).
func utf16File(text string, bigEndian bool) []byte {
	out := []byte{0xFF, 0xFE}
	if bigEndian {
		out = []byte{0xFE, 0xFF}
	}
	for _, u := range utf16.Encode([]rune(text)) {
		if bigEndian {
			out = append(out, byte(u>>8), byte(u))
		} else {
			out = append(out, byte(u), byte(u>>8))
		}
	}
	return out
}

// TestReadSecret_ByteOrderMarks: a secret file that starts with a UTF-16
// byte-order mark is refused with an error that names the file and the
// cause, never the value; a UTF-8 byte-order mark is not part of the value.
func TestReadSecret_ByteOrderMarks(t *testing.T) {
	dir := t.TempDir()
	for name, bigEndian := range map[string]bool{"little-endian": false, "big-endian": true} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(dir, "utf16-"+name)
			require.NoError(t, os.WriteFile(path, utf16File("s3cret-value-1234\r\n", bigEndian), 0o600))
			_, _, err := readSecret(path)
			require.Error(t, err)
			assert.Equal(t, path+" is UTF-16 (Windows PowerShell's > writes UTF-16): save it as UTF-8 or ASCII", err.Error())
		})
	}

	path := filepath.Join(dir, "utf8-bom")
	require.NoError(t, os.WriteFile(path, []byte("\xEF\xBB\xBFs3cret-value-1234\r\n"), 0o600))
	v, present, err := readSecret(path)
	require.NoError(t, err)
	assert.True(t, present)
	assert.Equal(t, "s3cret-value-1234", v, "the UTF-8 byte-order mark is stripped")

	require.NoError(t, os.WriteFile(path, []byte("\xEF\xBB\xBF\r\n"), 0o600))
	_, present, err = readSecret(path)
	require.NoError(t, err)
	assert.False(t, present, "a byte-order mark alone holds no secret")
}

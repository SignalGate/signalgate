// Package fspermtest reads and changes Windows access lists for the
// Windows tests of the packages that call internal/fsperm: what an
// object's access list grants and to whom, a parent directory that lets
// every local user read (as C:\ProgramData does), and a grant to a named
// account as an administrator would add it. Its functions exist on
// Windows alone, and only tests import it.
package fspermtest

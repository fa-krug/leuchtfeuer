package main

import (
	"os"
	"strings"
)

// asciiSymbols maps the status symbols of the output to plain ASCII.
var asciiSymbols = map[string]string{
	"✓": "+",
	"✗": "x",
	"▶": ">",
	"ℹ": "i",
	"·": "-",
	"→": "->",
	"…": "...",
}

// sym returns the status symbol s (✓ ✗ ▶ ℹ · → …), or its ASCII stand-in when the terminal may not
// show it (asciiOutput).
func sym(s string) string {
	if asciiOutput(os.Getenv) {
		if a, ok := asciiSymbols[s]; ok {
			return a
		}
	}
	return s
}

// asciiOutput reports whether output should stay ASCII: TERM=dumb, or a locale (LC_ALL, else
// LC_CTYPE, else LANG) that is set but not UTF-8 (C, POSIX, en_US.ISO-8859-1). No locale at all
// keeps the symbols: most CI runners set none and show UTF-8.
func asciiOutput(getenv func(string) string) bool {
	if getenv("TERM") == "dumb" {
		return true
	}
	for _, k := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		if v := getenv(k); v != "" {
			v = strings.ToLower(v)
			return !strings.Contains(v, "utf-8") && !strings.Contains(v, "utf8")
		}
	}
	return false
}

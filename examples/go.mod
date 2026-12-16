module github.com/andywang2011/go-crypto/examples

go 1.27.5

require github.com/andywang2011/go-crypto v0.6.1

require (
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

// Build the examples against the library in this checkout. Delete this line
// when copying an example into your own project.
replace github.com/andywang2011/go-crypto => ../

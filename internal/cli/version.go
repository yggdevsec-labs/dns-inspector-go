package cli

// version defaults to "dev" unless explicitly overridden
// at build time using -ldflags.
// Builds created with go install do not automatically override this value.
var version = "dev"

package authzhttp

// Exempt marks a handler as intentionally outside this authorization policy.
// Document the reason with a // authz:exempt comment at the route registration.
// Exempt leaves the handler and any authentication or other controls unchanged.
func Exempt[H any](handler H) H {
	return handler
}

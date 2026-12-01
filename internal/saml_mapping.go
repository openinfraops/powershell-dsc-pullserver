package internal

// SAMLUserMapping defines the required mapping from SAML claims to local user fields
// The keys are the expected SAML claim names, the values the local fields
// Example: {"email": "email", "givenName": "first_name", "sn": "last_name"}

type SAMLUserMapping map[string]string

// AppConfig includes the SAML config
// ...existing code...

# Synthetic clean technique fixture

## Server-side request

A server-side request can reach an internal metadata service. The observable signal
is an out-of-band callback from the application server, compared with a control
request that produces no callback. The `X-Forwarded-Host` header is an input to
check, not a payload. No executable payload belongs in this fixture.

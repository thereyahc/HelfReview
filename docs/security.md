# Security

## Trust boundaries

| Input | Treated as | Measures |
|---|---|---|
| Pull request code, titles, comments | Untrusted | Redaction, prompt rules, location checks, sanitized output, permission check for commands |
| Model answers | Untrusted | Strict JSON parsing, sanitizing, fix validation, human approval for changes |
| Dashboard users | Authenticated, by role | Sessions, roles, audit log |

## Protections

- Secrets for platforms and providers are encrypted and never returned by the API.
- A stored token or key is reused only for the address it was entered for.
- Credentials are not sent outside the configured platform address.
- Five failed logins for a username block it for 15 minutes.
- Passwords need at least 12 characters.
- The dashboard has a restrictive content security policy and cannot be framed.
- The container runs as a non-root user, and Compose publishes only on localhost.

## Deploying for a team

Put an HTTPS reverse proxy in front; HelfReview itself serves plain HTTP. Do not expose it to the internet without
one. Give platform tokens access only to the repositories being reviewed. Back up and protect the data volume.

## Known limitations

- AI review can miss vulnerabilities and report false ones. A successful status is not proof of safety.
- Prompt injection from pull request code cannot be ruled out.
- A code suppression hides any later finding on an identical line in the same file, whatever its category.
- Secret detection is pattern based.
- The login limit is per username and kept in memory, so someone with network access can lock a known user out.
- The dashboard uses inline script, so the content security policy allows `unsafe-inline`.
- Redacted source code is sent to the model providers you connect. Check their data terms.

## Reporting a vulnerability

Please report privately through GitHub's **Security → Report a vulnerability** instead of a public issue.

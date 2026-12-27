# Integrations

Tokens are entered under **Integrations**, encrypted at rest and never sent back to the browser. One connection per
platform. Changing the address requires entering the token again.

## Git platforms

| Platform | Address field | Token and permissions | Repository format |
|---|---|---|---|
| GitHub | empty | Fine-grained token: Contents (read/write), Pull requests (read/write), Commit statuses (read/write) | `owner/name` |
| GitHub Enterprise Server | `https://github.example.com` | Same | `owner/name` |
| GitLab | empty | Project or group access token, `api` scope, Developer or higher | `group/name` or `group/sub/name` |
| GitLab self-managed | `https://gitlab.example.com` | Same | Same |
| Bitbucket Cloud | empty, plus account email for API tokens | Repository read/write, pull request read/write; repository admin for comment commands | `workspace/name` |

With an email, Bitbucket uses basic authentication; without it, the token is sent as a bearer token.
Bitbucket Data Center is not supported.

### Platform differences

| Behaviour | GitHub | GitLab | Bitbucket Cloud |
|---|---|---|---|
| Cross-file context | Repository archive | Repository archive | Changed files plus up to 150 source files |
| Inline comments | One review | One discussion each | One comment each |
| Comment commands read from | All pull requests | Reviewed open merge requests | Reviewed open pull requests |
| Permission required for commands | Write or admin | Developer or higher | Write or admin |

## AI providers

| Provider | Endpoint | Notes |
|---|---|---|
| OpenAI | default | |
| Anthropic | default | |
| Google Gemini | default | |
| Azure OpenAI | your resource URL | Model is the deployment name |
| OpenAI compatible | required | For Ollama, vLLM, gateways and others; the key is optional |

With Docker, a model running on the host is not reachable as `localhost`; use an address the container can reach.

Two models from different providers make the vote more useful than two copies of one. Each extra model adds cost,
because every model reads the code and votes.

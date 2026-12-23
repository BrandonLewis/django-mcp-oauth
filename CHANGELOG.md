# Changelog

## 0.1.2

- Support Authlib 1.10 while keeping compatibility with Authlib 1.9.1+:
  - `authorize_view` now resolves the consent grant via `get_consent_grant()` on
    both `GET` and `POST` and passes `grant=` to `create_authorization_response()`,
    which Authlib 1.10 made mandatory.
  - `AuthorizationCodeGrant.save_authorization_code` reads `request.payload.redirect_uri`
    instead of the removed `request.redirect_uri` attribute.
  - `_bearer_token_generator` accepts `request=None` and
    `ClientRegistration.generate_client_{secret,info}` accept and forward
    `client_metadata=None` to clear Authlib 1.10 deprecation warnings while
    preserving Authlib 1.10's `needs_client_secret()` behavior.
  - Note for adopters: Authlib 1.10 changes OAuth authorization redirects from
    HTTP 302 to 303 (per RFC 9700 §4.12); tests asserting `302` on
    `POST /oauth/authorize` should accept `303` (or `(302, 303)`).

## 0.1.1

- Fix: a client that registered without `scope` (optional under RFC 7591, and
  omitted by several MCP clients) was stored with an empty scope, so every
  token it got was clamped to "" and the resource server rejected it as
  `insufficient_scope`. Sign-in looked successful, but the connection never
  worked. Registration now stores `MCP_OAUTH_SCOPE` when none is given, and an
  existing client with no stored scope reads as holding it, so clients that
  already registered start working without re-registering.
- Require `Authlib>=1.9.1` (was 1.7.2). Authlib 1.7.2 and 1.8.x carry
  published advisories (PYSEC-2026-4354..4359, CVE-2026-96760,
  CVE-2026-116672); 1.9.1 is the first release clear of all of them.

## 0.1.0

First cut, extracted from two products that each carried a copy of this
authorization server and had started to drift. Behaviour is the union of the
two: the refresh-rotation grace window from one, and from the other the rule
that a token request naming no scope receives the client's full registered
scope rather than an empty one the resource server would reject. The product
hook (`MCP_OAUTH_AUTHORIZE_USER`) and the consent template are settings;
nothing in the app imports a product.

Requires Django 5.2 or newer and PyJWT 2.15 or newer: Django 5.1 is end-of-life
and every PyJWT 2.10 to 2.14 release carries published advisories. The floors are
what let a dependency audit of an adopter pass.

# WS-Federation Test Service Provider

A throwaway relying party for exercising the [WS-Federation application
plugin](https://github.com/Curity-PS/ws-federation-application-plugin) by hand. It sends a passive
sign-in request, receives the plugin's response, and renders everything that came back —
assertion contents, attributes, authentication method, audience, and the result of verifying the
signature. This is a debugging surface, not a reference implementation of a relying party.

## Running it

```bash
npm install
cp .env.example .env   # then edit it
npm start
```

Then open http://localhost:3000 and use the sign-in form.

The app listens twice. HTTP on `PORT` (default 3000) is what a browser uses. HTTPS on
`HTTPS_PORT` (default 3443) exists only to serve the metadata document, because the plugin
refuses to fetch metadata over plain HTTP. The certificate for it is self-signed and generated on
first run into `tls/`, which is gitignored.

## Layout

| File | What it is |
|------|-----------|
| `config.js` | Every value the app and the config generator have to agree on. Reads `.env`. Start here. |
| `server.js` | The Express app: landing page, `/signin`, `/callback`, and the metadata endpoint. |
| `tls.js` | Generates and caches the self-signed certificate for the HTTPS listener. |
| `generate-config.js` | Writes the Curity configuration this app needs. `npm run config`. |

### Endpoints

| Route | Purpose |
|-------|---------|
| `GET /` | Landing page with the realm dropdown and optional `wfresh` / `wauth` fields. |
| `GET /signin` | Builds the `wa=wsignin1.0` request and redirects to the plugin. |
| `POST /callback` | Receives `wresult`, parses the RSTR, verifies the signature, renders the result. |
| `GET /FederationMetadata/2007-06/FederationMetadata.xml` | This app's metadata, on the HTTPS listener. The path ADFS uses. |

## The two realms

The dropdown offers the same service provider described to Curity in both ways the plugin
supports:

- **`urn:test:sp`** — reply URL configured by hand on the service provider in Curity.
- **`urn:test:sp-metadata`** — Curity fetches this app's metadata document and takes the reply
  URL and the audience from it.

Nothing else about them differs, which is the point: a sign-in that behaves differently between
the two is a difference in how the endpoints were resolved, not in anything about the token. The
metadata realm's entity ID is deliberately *not* its realm, so the audience on the response page
says which source the plugin actually used.

## Regenerating the Curity configuration

```bash
npm run config
```

Writes two files into `conf/`, to be uploaded through Configuration → Changes → Upload, or
dropped in `etc/init/`:

- `conf/app-conf.xml` — the WS-Federation application with both service providers
- `conf/facilities-conf.xml` — the HTTP client that fetches the metadata document, and the
  certificate it has to trust

Both are **generated — edits are lost.** Everything in them derives from `config.js` and the
certificate in `tls/`, so the configuration cannot drift from what the app actually serves.
Regenerate after changing a port, a realm, or the certificate.

`conf/apps-profile.xml` and `conf/client-conf.xml` are hand-written starting points (the apps
profile and an OAuth client), not generated.

## Reaching the app from Curity

`METADATA_HOST` is how the *identity server* reaches this app, which is not how a browser does.
A Curity running in Docker has to leave its container, so set it to `host.docker.internal` and
regenerate the configuration — the certificate covers `localhost`, `host.docker.internal`, and
whatever `METADATA_HOST` is set to.

## Signature verification

`/callback` verifies the assertion's XML signature and reports `valid`, `invalid`, `unsigned`,
`no-cert`, `no-assertion`, or `error`. It takes the signing certificate from the assertion's own
`KeyInfo`, so it proves the token is internally consistent — the references cover the assertion
and the signature was made with the enclosed key — but **not** that it came from Curity. A real
relying party pins the identity provider's certificate. Don't "fix" this by adding trust-store
logic; the looseness is deliberate, so a token from any source can be inspected.

SAML 1.1 needs `AssertionID` registered as an ID attribute before `xml-crypto` can resolve the
reference URI. Without it every 1.1 signature fails to verify even when it is perfectly valid.

## Secrets

**`entra-federation-full-conf.xml` is a real Curity configuration export.** It contains license
keys, encrypted client secrets, and keystore blobs. It is not generated, nothing here reads it,
and it must never be committed or shared. The same goes for anything else dropped in here from a
running server.

`.env` and `tls/` are gitignored. Keep it that way.

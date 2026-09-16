const express = require('express');
const crypto = require('crypto');
const https = require('https');
const { parseStringPromise } = require('xml2js');
const { SignedXml } = require('xml-crypto');
const { DOMParser } = require('@xmldom/xmldom');
const xpath = require('xpath');

const {
    PORT,
    HTTPS_PORT,
    IDP_URL,
    REPLY_URL,
    METADATA_PATH,
    METADATA_URL,
    METADATA_ENTITY_ID,
    METADATA_REALM,
    REALMS,
    DEFAULT_REALM,
    realmById,
} = require('./config');
const { ensureCertificate } = require('./tls');

// ---------------------------------------------------------------------------
// App
// ---------------------------------------------------------------------------

const app = express();

// Parse URL-encoded POST bodies (the WS-Fed response is form-encoded)
app.use(express.urlencoded({ extended: false, limit: '1mb' }));

// ---------------------------------------------------------------------------
// GET / — Landing page with the sign-in form
// ---------------------------------------------------------------------------

app.get('/', (_req, res) => {
    res.type('html').send(`<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <title>WS-Federation Test SP</title>
    <style>
        body { font-family: system-ui, sans-serif; max-width: 600px; margin: 60px auto; padding: 0 20px; color: #333; }
        h1 { font-size: 1.4rem; }
        .config { background: #f5f5f5; padding: 16px; border-radius: 8px; font-size: 0.85rem; margin-bottom: 24px; }
        .config dt { font-weight: 600; margin-top: 8px; }
        .config dd { margin-left: 0; color: #555; word-break: break-all; }
        label { display: block; font-weight: 600; margin-top: 18px; }
        label .param { font-family: ui-monospace, monospace; font-weight: 400; color: #666; }
        input[type=text], select { width: 100%; padding: 8px; font-size: 0.95rem; box-sizing: border-box;
                           border: 1px solid #ccc; border-radius: 4px; margin-top: 4px; background: #fff; }
        .hint { font-size: 0.8rem; color: #666; margin-top: 4px; }
        button { margin-top: 24px; padding: 12px 24px; background: #0066cc; color: #fff; border: 0;
                 border-radius: 6px; font-size: 1rem; cursor: pointer; }
        button:hover { background: #0052a3; }
    </style>
</head>
<body>
    <h1>WS-Federation Test SP</h1>
    <div class="config">
        <dl>
            <dt>IdP URL</dt><dd>${escapeHtml(IDP_URL)}</dd>
            <dt>Reply URL</dt><dd>${escapeHtml(REPLY_URL)}</dd>
            <dt>Metadata</dt><dd><a href="${escapeHtml(METADATA_PATH)}">${escapeHtml(METADATA_PATH)}</a>,
                fetched by the identity server as ${escapeHtml(METADATA_URL)}</dd>
        </dl>
    </div>

    <form method="get" action="/signin">
        <label for="realm">Service provider <span class="param">wtrealm</span></label>
        <select id="realm" name="realm">
            ${REALMS.map(realm => `<option value="${escapeHtml(realm.id)}">${escapeHtml(realm.wtrealm)} &mdash; ${escapeHtml(realm.source)}</option>`).join('\n            ')}
        </select>
        <p class="hint">The same service provider, described to Curity in the two ways the plugin
           supports. Everything else about the two is configured identically, so what differs in
           the response is what came from the metadata document:
           ${REALMS.map(realm => `<br><code>${escapeHtml(realm.wtrealm)}</code>: ${escapeHtml(realm.description)}`).join('')}</p>

        <label for="wfresh">Freshness <span class="param">wfresh</span></label>
        <input type="text" id="wfresh" name="wfresh" placeholder="leave empty to omit">
        <p class="hint">Minutes the existing authentication may be. <code>0</code> re-prompts;
           <code>10</code> accepts an authentication up to ten minutes old. Sent verbatim, so a
           malformed value can be used to check how the identity provider handles one.</p>

        <label for="wauth">Requested authentication method <span class="param">wauth</span></label>
        <input type="text" id="wauth" name="wauth" placeholder="leave empty to omit">
        <p class="hint">The authentication method to ask for. The Curity plugin forwards it as
           OpenID Connect <code>acr_values</code>, and the method the user was actually
           authenticated by comes back as the assertion's <code>AuthenticationMethod</code>
           (SAML 1.1) or <code>AuthnContextClassRef</code> (SAML 2.0) &mdash; shown on the
           response page, so the two can be compared.</p>

        <button type="submit">Sign in with WS-Federation</button>
    </form>
</body>
</html>`);
});

// ---------------------------------------------------------------------------
// GET /signin — Build the sign-in request and redirect to the IdP
// ---------------------------------------------------------------------------

app.get('/signin', (req, res) => {
    const realm = realmById(req.query.realm);

    const params = new URLSearchParams({
        wa: 'wsignin1.0',
        wtrealm: realm.wtrealm,
        wreply: REPLY_URL,
        // The realm rides along in the opaque context, so the response page can say which one
        // was asked for. A relying party is free to put anything here; ADFS uses this shape.
        wctx: new URLSearchParams({ realm: realm.id, nonce: crypto.randomUUID() }).toString(),
    });

    // Optional parameters, omitted entirely when left blank rather than sent empty: an empty
    // wfresh is a different request from no wfresh at all.
    for (const name of ['wfresh', 'wauth']) {
        const value = (req.query[name] || '').trim();
        if (value) {
            params.set(name, value);
        }
    }

    const signInUrl = `${IDP_URL}?${params}`;
    console.log(`\nSigning in as ${realm.wtrealm}: ${signInUrl}`);
    res.redirect(signInUrl);
});

// ---------------------------------------------------------------------------
// GET /FederationMetadata/2007-06/FederationMetadata.xml — this app's metadata
// ---------------------------------------------------------------------------

/**
 * The WS-Federation metadata document of the service provider, in the shape a relying party
 * publishes one: an `ApplicationServiceType` role whose `PassiveRequestorEndpoint` is where a
 * token should be posted. An identity provider's document looks almost the same but declares a
 * `SecurityTokenServiceType` role, and the plugin is careful to tell the two apart, so the role
 * type here is what makes the document usable at all.
 *
 * The `entityID` is not the realm: the plugin audiences the assertion to the entity ID when it
 * has a document to read, which is how a sign-in shows that the document was used.
 *
 * Served on both listeners for convenience, but the identity server has to fetch it over HTTPS.
 */
app.get(METADATA_PATH, (_req, res) => {
    console.log(`Serving federation metadata for ${METADATA_REALM}`);
    res.type('application/xml').send(`<?xml version="1.0" encoding="UTF-8"?>
<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata"
                  xmlns:fed="http://docs.oasis-open.org/wsfed/federation/200706"
                  xmlns:wsa="http://www.w3.org/2005/08/addressing"
                  xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
                  entityID="${escapeXml(METADATA_ENTITY_ID)}">
    <RoleDescriptor xsi:type="fed:ApplicationServiceType"
                    protocolSupportEnumeration="http://docs.oasis-open.org/wsfed/federation/200706">
        <fed:TargetScopes>
            <wsa:EndpointReference>
                <wsa:Address>${escapeXml(METADATA_REALM)}</wsa:Address>
            </wsa:EndpointReference>
        </fed:TargetScopes>
        <fed:PassiveRequestorEndpoint>
            <wsa:EndpointReference>
                <wsa:Address>${escapeXml(REPLY_URL)}</wsa:Address>
            </wsa:EndpointReference>
        </fed:PassiveRequestorEndpoint>
    </RoleDescriptor>
</EntityDescriptor>
`);
});

// ---------------------------------------------------------------------------
// POST /callback — Receive and display the WS-Fed response
// ---------------------------------------------------------------------------

app.post('/callback', async (req, res) => {
    try {
        const { wa, wresult, wctx } = req.body;

        if (wa !== 'wsignin1.0') {
            return res.status(400).send('Unexpected wa value: ' + escapeHtml(wa || '(none)'));
        }

        if (!wresult) {
            return res.status(400).send('Missing wresult in response');
        }

        // Parse the RSTR XML — keep explicitArray:true so we don't lose
        // single-element lists (e.g. a single Attribute or AttributeValue).
        const parsed = await parseStringPromise(wresult, {
            tagNameProcessors: [stripNamespace],
            attrNameProcessors: [stripNamespace],
            explicitArray: true,
        });

        // With explicitArray:true every element is an array — use first() to unwrap.
        const rstr = first(parsed.RequestSecurityTokenResponse);
        const tokenType = text(first(rstr?.TokenType));
        const requestType = text(first(rstr?.RequestType));

        // Lifetime
        const lifetime = first(rstr?.Lifetime);
        const created = text(first(lifetime?.Created));
        const expires = text(first(lifetime?.Expires));

        // AppliesTo
        const appliesTo = text(first(first(first(rstr?.AppliesTo)?.EndpointReference)?.Address));

        // Extract the SAML assertion from RequestedSecurityToken
        const requestedToken = first(rstr?.RequestedSecurityToken);
        const assertion = first(requestedToken?.Assertion);

        if (!assertion) {
            console.error('Parsed RSTR (no assertion found):', JSON.stringify(parsed, null, 2));
            return res.status(400).send('No SAML assertion found in RequestedSecurityToken');
        }

        // Assertion-level data
        const assertionId = assertion.$?.ID || assertion.$?.AssertionID || 'N/A';
        const issueInstant = assertion.$?.IssueInstant || 'N/A';
        const issuer = text(first(assertion.Issuer)) || 'N/A';

        // Subject / NameID (SAML 2.0: Subject > NameID, SAML 1.1: via AttributeStatement > Subject)
        const subjectEl = first(assertion.Subject)
            || first(first(assertion.AttributeStatement)?.Subject)
            || first(first(assertion.AuthenticationStatement)?.Subject);
        let nameId = 'N/A';
        let nameIdFormat = '';
        if (subjectEl) {
            const nameIdNode = first(subjectEl.NameID) || first(subjectEl.NameIdentifier);
            if (nameIdNode) {
                nameId = text(nameIdNode);
                nameIdFormat = (typeof nameIdNode === 'object' ? nameIdNode.$?.Format : '') || '';
            }
        }

        // Conditions
        const conditions = first(assertion.Conditions);
        const notBefore = conditions?.$?.NotBefore || '';
        const notOnOrAfter = conditions?.$?.NotOnOrAfter || '';
        const audienceRaw = first(first(conditions?.AudienceRestriction)?.Audience)
            || first(first(conditions?.AudienceRestrictionCondition)?.Audience);
        const audience = text(audienceRaw);

        // Which service provider the sign-in was started for, from the context sent along with
        // it. Its expected audience is the realm, or the entity ID of the metadata document.
        const requestedRealm = new URLSearchParams(wctx || '').get('realm');
        const realm = requestedRealm ? realmById(requestedRealm) : null;

        // Verify the assertion's signature against the certificate it carries in KeyInfo. Trusting
        // the embedded cert proves the assertion is internally consistent (signature matches its
        // own cert, references cover the assertion body) but says nothing about who issued it —
        // fine for a test SP that just wants to see whether Curity produced a well-formed token.
        const signature = verifyAssertionSignature(wresult);
        console.log(`Signature: ${signature.status}${signature.error ? ` (${signature.error})` : ''}`);

        // Attributes
        const attributes = extractAttributes(assertion);

        // Log attributes to console for easy debugging
        console.log(`\nReceived assertion for subject: ${nameId}`);
        console.log(`Attributes (${attributes.length}):`);
        for (const a of attributes) {
            console.log(`  ${a.name} = ${a.values.join(', ')}`);
        }

        // Authentication context
        const authnStmt = first(assertion.AuthnStatement) || first(assertion.AuthenticationStatement);
        const authnInstant = authnStmt?.$?.AuthnInstant
            || authnStmt?.$?.AuthenticationInstant || '';
        const authnMethod = extractAuthenticationMethod(authnStmt);

        // Render the results
        res.type('html').send(`<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <title>WS-Federation Response</title>
    <style>
        body { font-family: system-ui, sans-serif; max-width: 900px; margin: 40px auto; padding: 0 20px; color: #333; }
        h1 { font-size: 1.4rem; }
        h2 { font-size: 1.1rem; margin-top: 28px; border-bottom: 1px solid #ddd; padding-bottom: 4px; }
        table { border-collapse: collapse; width: 100%; margin-top: 8px; }
        th, td { text-align: left; padding: 8px 12px; border: 1px solid #ddd; }
        th { background: #f5f5f5; width: 240px; }
        td { word-break: break-all; }
        .success { color: #2e7d32; font-weight: 600; }
        .mismatch { color: #c62828; font-weight: 600; }
        details { margin-top: 20px; }
        summary { cursor: pointer; font-weight: 600; }
        pre { background: #f5f5f5; padding: 12px; border-radius: 6px; overflow-x: auto; font-size: 0.8rem; white-space: pre-wrap; word-break: break-all; }
        a { color: #0066cc; }
    </style>
</head>
<body>
    <h1>WS-Federation Response <span class="success">&#10003; Received</span></h1>

    <h2>Token Info</h2>
    <table>
        <tr><th>Token Type</th><td>${escapeHtml(tokenType)}</td></tr>
        <tr><th>Request Type</th><td>${escapeHtml(requestType)}</td></tr>
        <tr><th>Applies To</th><td>${escapeHtml(appliesTo)}</td></tr>
        <tr><th>RSTR Created</th><td>${escapeHtml(created)}</td></tr>
        <tr><th>RSTR Expires</th><td>${escapeHtml(expires)}</td></tr>
        <tr><th>Context (wctx)</th><td>${escapeHtml(wctx || '')}</td></tr>
        ${realm ? `<tr><th>Requested realm</th><td>${escapeHtml(realm.wtrealm)} &mdash; ${escapeHtml(realm.source)}</td></tr>` : ''}
    </table>

    <h2>Assertion</h2>
    <table>
        <tr><th>Assertion ID</th><td>${escapeHtml(assertionId)}</td></tr>
        <tr><th>Issuer</th><td>${escapeHtml(issuer)}</td></tr>
        <tr><th>Issue Instant</th><td>${escapeHtml(issueInstant)}</td></tr>
        <tr><th>Not Before</th><td>${escapeHtml(notBefore)}</td></tr>
        <tr><th>Not On Or After</th><td>${escapeHtml(notOnOrAfter)}</td></tr>
        <tr><th>Audience</th><td>${escapeHtml(audience)}${audienceNote(realm, audience)}</td></tr>
    </table>

    <h2>Subject</h2>
    <table>
        <tr><th>NameID</th><td>${escapeHtml(nameId)}</td></tr>
        <tr><th>NameID Format</th><td>${escapeHtml(nameIdFormat)}</td></tr>
        <tr><th>AuthnInstant</th><td>${escapeHtml(authnInstant)}</td></tr>
        <tr><th>Authentication Method</th><td>${escapeHtml(authnMethod)}</td></tr>
    </table>

    <h2>Signature</h2>
    ${renderSignature(signature)}

    <h2>Attributes (${attributes.length})</h2>
    ${attributes.length > 0 ? `
    <table>
        <tr><th>Name</th><td><strong>Value</strong></td></tr>
        ${attributes.map(a => `<tr><th>${escapeHtml(a.name)}</th><td>${escapeHtml(a.values.join(', '))}</td></tr>`).join('\n        ')}
    </table>` : '<p>No attributes found in assertion.</p>'}

    <details>
        <summary>Raw wresult XML</summary>
        <pre>${escapeHtml(wresult)}</pre>
    </details>

    <p style="margin-top: 24px;"><a href="/">&#8592; Sign in again</a></p>
</body>
</html>`);

    } catch (err) {
        console.error('Error processing WS-Fed response:', err);
        res.status(500).send(`<pre>Error processing response:\n${escapeHtml(err.message)}\n\nRaw wresult:\n${escapeHtml(req.body?.wresult || '(none)')}</pre>`);
    }
});

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/**
 * Strip XML namespace prefixes from tag/attribute names.
 * e.g. "saml:Assertion" → "Assertion", "t:RequestSecurityTokenResponse" → "RequestSecurityTokenResponse"
 */
function stripNamespace(name) {
    const idx = name.indexOf(':');
    return idx >= 0 ? name.substring(idx + 1) : name;
}

/**
 * Get the first element of an array, or return the value as-is if not an array.
 */
function first(arr) {
    if (arr == null) return undefined;
    return Array.isArray(arr) ? arr[0] : arr;
}

/**
 * Safely extract text content from a parsed XML node.
 * xml2js can return a string, an object with `_` text, or undefined.
 */
function text(node) {
    if (node == null) return '';
    if (typeof node === 'string') return node;
    if (typeof node === 'object' && node._) return node._;
    return '';
}

/**
 * Extract attributes from a SAML assertion's AttributeStatement.
 * Handles both SAML 2.0 and SAML 1.1 structures.
 * With explicitArray:true, every child element is an array.
 */
function extractAttributes(assertion) {
    const attributes = [];

    const attrStatement = first(assertion.AttributeStatement);
    if (!attrStatement) return attributes;

    const attrNodes = attrStatement.Attribute;
    if (!attrNodes || !Array.isArray(attrNodes)) return attributes;

    for (const attr of attrNodes) {
        // SAML 2.0: Name attribute; SAML 1.1: AttributeName attribute
        const name = attr.$?.Name || attr.$?.AttributeName || 'unknown';

        const valueNodes = attr.AttributeValue;
        if (!valueNodes || !Array.isArray(valueNodes)) {
            attributes.push({ name, values: [''] });
            continue;
        }

        const values = valueNodes.map(v => text(v) || (typeof v === 'string' ? v : JSON.stringify(v)));
        attributes.push({ name, values });
    }

    return attributes;
}

/**
 * The authentication method the assertion reports, which is where an identity provider says how
 * the user was authenticated. SAML 1.1 puts it in the statement's AuthenticationMethod attribute;
 * SAML 2.0 nests an AuthnContextClassRef instead.
 */
function extractAuthenticationMethod(authnStmt) {
    if (!authnStmt) return '';
    if (authnStmt.$?.AuthenticationMethod) return authnStmt.$.AuthenticationMethod;
    return text(first(first(authnStmt.AuthnContext)?.AuthnContextClassRef));
}

/**
 * Says whether the audience is the one the selected service provider should have been given: the
 * realm when its endpoints are configured, and the metadata document's entity ID when they are
 * discovered. Getting the other one back means the wrong source was consulted.
 */
function audienceNote(realm, audience) {
    if (!realm || !audience) return '';
    if (audience === realm.expectedAudience) {
        return ` <span class="success">&#10003; ${escapeHtml(realm.audienceLabel)}</span>`;
    }
    return ` <span class="mismatch">&#10007; expected ${escapeHtml(realm.audienceLabel)}, ${escapeHtml(realm.expectedAudience)}</span>`;
}

/**
 * Verify the SAML assertion's XML signature. The signing certificate is taken from the assertion's
 * own KeyInfo — enough to prove the token is internally consistent (references cover the assertion
 * and the signature was made with the enclosed key), but not that it came from Curity. A real
 * relying party pins the identity provider's cert instead.
 *
 * Returns a status:
 *   valid        - references and signature check out
 *   invalid      - signature or a reference digest did not verify
 *   unsigned     - no ds:Signature element inside the assertion
 *   no-assertion - the RSTR had no Assertion at all
 *   no-cert      - a signature was present but had no X509Certificate in KeyInfo
 *   error        - an exception was thrown while verifying (e.g. malformed XML)
 */
function verifyAssertionSignature(wresult) {
    try {
        const doc = new DOMParser().parseFromString(wresult, 'text/xml');
        const assertionNode = xpath.select("//*[local-name()='Assertion']", doc)[0];
        if (!assertionNode) return { status: 'no-assertion' };

        // The envelope signature sits as a direct child of the Assertion element in both SAML 1.1
        // and 2.0, so only look one level down — anything nested deeper is a different signature.
        const signatureNode = xpath.select("./*[local-name()='Signature']", assertionNode)[0];
        if (!signatureNode) return { status: 'unsigned' };

        const certPem = SignedXml.getCertFromKeyInfo(signatureNode);
        if (!certPem) return { status: 'no-cert' };

        const sig = new SignedXml();
        sig.publicCert = certPem;
        // SAML 1.1 names its identifier AssertionID, which xml-crypto does not treat as an ID
        // attribute by default — without this, the Reference URI cannot resolve and every 1.1
        // signature fails to verify even when it is perfectly valid.
        sig.idAttributes = ['AssertionID', ...sig.idAttributes];
        sig.loadSignature(signatureNode);
        const valid = sig.checkSignature(wresult);

        return {
            status: valid ? 'valid' : 'invalid',
            certPem,
            cert: describeCert(certPem),
            signatureAlgorithm: sig.getReferences()[0]?.signatureAlgorithm,
        };
    } catch (err) {
        return { status: 'error', error: err.message };
    }
}

/** Human-readable summary of an X.509 certificate for the response page. */
function describeCert(pem) {
    try {
        const cert = new crypto.X509Certificate(pem);
        return {
            subject: cert.subject,
            issuer: cert.issuer,
            validFrom: cert.validFrom,
            validTo: cert.validTo,
            fingerprint: cert.fingerprint256,
        };
    } catch {
        return null;
    }
}

/** The signature section of the response page: verdict badge, cert summary, and the PEM. */
function renderSignature(signature) {
    const verdicts = {
        valid:          { klass: 'success',  text: '&#10003; Verified against KeyInfo certificate' },
        invalid:        { klass: 'mismatch', text: '&#10007; Signature did not verify' },
        unsigned:       { klass: 'mismatch', text: '&#10007; Assertion was not signed' },
        'no-assertion': { klass: 'mismatch', text: '&#10007; No assertion to verify' },
        'no-cert':      { klass: 'mismatch', text: '&#10007; No X509Certificate in KeyInfo' },
        error:          { klass: 'mismatch', text: '&#10007; Verification error' },
    };
    const v = verdicts[signature.status] || verdicts.error;

    let body = `<p class="${v.klass}">${v.text}${signature.error ? `: ${escapeHtml(signature.error)}` : ''}</p>`;

    if (signature.cert) {
        const c = signature.cert;
        body += `
    <table>
        <tr><th>Subject</th><td>${escapeHtml(c.subject)}</td></tr>
        <tr><th>Issuer</th><td>${escapeHtml(c.issuer)}</td></tr>
        <tr><th>Valid From</th><td>${escapeHtml(c.validFrom)}</td></tr>
        <tr><th>Valid To</th><td>${escapeHtml(c.validTo)}</td></tr>
        <tr><th>SHA-256 Fingerprint</th><td>${escapeHtml(c.fingerprint)}</td></tr>
    </table>`;
    }

    if (signature.certPem) {
        body += `
    <details>
        <summary>Certificate (PEM)</summary>
        <pre>${escapeHtml(signature.certPem)}</pre>
    </details>`;
    }

    return body;
}

/**
 * Escaping for the values interpolated into the metadata document. They come from this app's own
 * configuration rather than from a request, but a realm or a URL may legitimately contain an
 * ampersand, which would leave the document malformed.
 */
function escapeXml(str) {
    if (!str) return '';
    return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
}

/**
 * Basic HTML escaping to prevent XSS.
 */
function escapeHtml(str) {
    if (!str) return '';
    return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

// ---------------------------------------------------------------------------
// Start server
// ---------------------------------------------------------------------------

app.listen(PORT, () => {
    // The metadata document is also served here, over TLS, because the plugin will not fetch it
    // over anything else. The certificate is self-signed, so the identity server needs it in a
    // truststore: `npm run config` writes one that has it.
    const { key, cert } = ensureCertificate();
    https.createServer({ key, cert }, app).listen(HTTPS_PORT, () => {
        console.log(`\nWS-Federation Test SP`);
        console.log(`────────────────────────────────────────`);
        console.log(`  Listening:  http://localhost:${PORT}`);
        console.log(`              https://localhost:${HTTPS_PORT} (metadata)`);
        console.log(`  IdP URL:    ${IDP_URL}`);
        console.log(`  Reply URL:  ${REPLY_URL}`);
        console.log(`  Realms:`);
        for (const realm of REALMS) {
            const marker = realm === DEFAULT_REALM ? '*' : ' ';
            console.log(`   ${marker} ${realm.wtrealm.padEnd(24)} ${realm.source}`);
        }
        console.log(`  Metadata:   ${METADATA_URL}`);
        console.log(`────────────────────────────────────────\n`);
    });
});

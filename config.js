/**
 * Everything the app and the configuration generator have to agree on.
 *
 * The two realms below are the same service provider described to Curity in the two ways the
 * plugin supports: one with its endpoints configured by hand, one with them discovered from the
 * metadata document this app publishes. Nothing else about them differs, so a sign-in that
 * behaves differently is a difference in how the endpoints were resolved.
 */

require('dotenv').config();

const path = require('path');

/** Where a browser reaches this app. */
const PORT = Number(process.env.PORT || 3000);
const BASE_URL = process.env.BASE_URL || `http://localhost:${PORT}`;
const REPLY_URL = process.env.REPLY_URL || `${BASE_URL}/callback`;

/** The plugin's endpoint in the identity server: where sign-in requests go. */
const IDP_URL = process.env.IDP_URL || 'https://localhost:8443/apps/ws-federation-app';

/**
 * The metadata document is served over HTTPS on a port of its own, because the plugin refuses
 * to fetch metadata over plain HTTP — an unsigned document over an unauthenticated channel
 * would let anyone who can answer redirect a service provider's tokens.
 */
const HTTPS_PORT = Number(process.env.HTTPS_PORT || 3443);

/**
 * How the identity server reaches this app, which is not necessarily how a browser does: a
 * Curity running in Docker has to leave its container, as `host.docker.internal`.
 */
const METADATA_HOST = process.env.METADATA_HOST || 'localhost';

/** The path ADFS publishes its federation metadata under, which relying parties expect. */
const METADATA_PATH = '/FederationMetadata/2007-06/FederationMetadata.xml';
const METADATA_URL = `https://${METADATA_HOST}:${HTTPS_PORT}${METADATA_PATH}`;

const STATIC_REALM = process.env.REALM || 'urn:test:sp';
const METADATA_REALM = process.env.METADATA_REALM || 'urn:test:sp-metadata';

/**
 * The entity ID the metadata document publishes. Deliberately not the realm: the plugin
 * audiences an assertion to the entity ID when it has a document to read it from, and to the
 * realm otherwise, so the audience on the response page says which one was used.
 */
const METADATA_ENTITY_ID = process.env.METADATA_ENTITY_ID || `${BASE_URL}/metadata-sp`;

const REALMS = [
    {
        id: 'static',
        wtrealm: STATIC_REALM,
        source: 'endpoints configured in Curity',
        description: 'The reply URL is configured on the service provider in Curity.',
        expectedAudience: STATIC_REALM,
        /** What the expected audience is, for the response page to say which one arrived. */
        audienceLabel: 'the realm',
    },
    {
        id: 'metadata',
        wtrealm: METADATA_REALM,
        source: "endpoints discovered from this app's metadata",
        description: `Curity fetches ${METADATA_URL} and takes the reply URL and the audience from it.`,
        expectedAudience: METADATA_ENTITY_ID,
        audienceLabel: 'the entity ID from the metadata document',
    },
];

const DEFAULT_REALM = REALMS[0];

/** The realm the dropdown asked for, falling back to the default rather than failing. */
function realmById(id) {
    return REALMS.find((realm) => realm.id === id) || DEFAULT_REALM;
}

/** The self-signed material for the HTTPS listener, generated on first use by tls.js. */
const TLS_DIR = path.join(__dirname, 'tls');
const TLS_KEY_FILE = path.join(TLS_DIR, 'key.pem');
const TLS_CERT_FILE = path.join(TLS_DIR, 'cert.pem');

module.exports = {
    PORT,
    HTTPS_PORT,
    BASE_URL,
    REPLY_URL,
    IDP_URL,
    METADATA_HOST,
    METADATA_PATH,
    METADATA_URL,
    METADATA_ENTITY_ID,
    STATIC_REALM,
    METADATA_REALM,
    REALMS,
    DEFAULT_REALM,
    realmById,
    TLS_DIR,
    TLS_KEY_FILE,
    TLS_CERT_FILE,
};

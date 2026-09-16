/**
 * Writes the Curity configuration this test service provider needs, for both ways the plugin
 * can be told about a service provider: `npm run config`.
 *
 * Two files come out, both written to conf/, to be loaded into the identity server
 * (Configuration > Changes > Upload, or `idsvr` with them in etc/init/):
 *
 *   conf/app-conf.xml         the WS-Federation application, with one statically configured
 *                             service provider and one described by this app's metadata document
 *   conf/facilities-conf.xml  the HTTP client the plugin fetches that document with, and the
 *                             certificates it has to trust to do so
 *
 * Everything in them is derived from config.js and from the certificate in tls/, so the
 * configuration cannot drift from what the app actually serves. Regenerate after changing a
 * port, a realm or the certificate.
 */

const { execFileSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const {
    IDP_URL,
    METADATA_URL,
    REPLY_URL,
    STATIC_REALM,
    METADATA_REALM,
} = require('./config');
const { ensureCertificate } = require('./tls');

/** The id of the HTTP client and of the truststore entry this generator writes. */
const HTTP_CLIENT_ID = 'ws-federation-test-sp';

/**
 * The claims the assertion carries, as the claim types a relying party built on Windows Identity
 * Foundation expects, each taken from one claim of the ID token the plugin receives.
 */
const ATTRIBUTES = [
    ['http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name', 'preferred_username'],
    ['http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname', 'given_name'],
    ['http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname', 'family_name'],
];

function main() {
    const { certificatePem } = ensureCertificate();
    const applicationId = new URL(IDP_URL).pathname.split('/').filter(Boolean).pop();

    write('app-conf.xml', applicationConfiguration(applicationId));
    write('facilities-conf.xml', facilitiesConfiguration(certificatePem));

    console.log(`\nThe application is configured at ${IDP_URL}`);
    console.log(`  ${STATIC_REALM.padEnd(24)} reply URL configured as ${REPLY_URL}`);
    console.log(`  ${METADATA_REALM.padEnd(24)} reply URL discovered from ${METADATA_URL}`);
    console.log(`\nThe OAuth client ws-fed-app needs the redirect URI ${IDP_URL}/callback`);
    console.log('Load both files into the identity server, then start the app with `npm start`.\n');
}

function write(fileName, content) {
    const dir = path.join(__dirname, 'conf');
    fs.mkdirSync(dir, { recursive: true });
    const file = path.join(dir, fileName);
    fs.writeFileSync(file, content);
    console.log(`Wrote ${file}`);
}

// ---------------------------------------------------------------------------
// The application, with one service provider of each kind
// ---------------------------------------------------------------------------

function applicationConfiguration(applicationId) {
    return `${generatedBy()}
<config xmlns="http://tail-f.com/ns/config/1.0">
    <profiles xmlns="https://curity.se/ns/conf/base">
        <profile>
            <id>apps</id>
            <type xmlns:apps="https://curity.se/ns/conf/profile/apps">apps:apps-service</type>
            <settings>
                <apps-service xmlns="https://curity.se/ns/conf/profile/apps">
                    <applications>
                        <application>
                            <id>${applicationId}</id>
                            <ws-federation xmlns="https://curity.se/ns/ext-conf/ws-federation">
                                <!--
                                  ~ One client makes both of the plugin's outbound calls: the
                                  ~ token endpoint of the linked OAuth profile, and a service
                                  ~ provider's metadata document. See facilities-conf.xml.
                                  -->
                                <http-client>
                                    <id>${HTTP_CLIENT_ID}</id>
                                </http-client>
                                <signing-key>
                                    <id>default-signing-key</id>
                                </signing-key>
                                <base-url>${IDP_URL}</base-url>
                                <entity-id>${IDP_URL}</entity-id>
                                <oauth-client>
                                    <id>ws-fed-app</id>
                                </oauth-client>
${serviceProvider({
        realm: STATIC_REALM,
        comment: `The reply URL is configured here. Nothing is fetched, and with no <audience>
                                  ~ of its own the assertion is audienced to the realm.`,
        source: `<static-configuration>
                                        <reply-url>${REPLY_URL}</reply-url>
                                    </static-configuration>`,
    })}
${serviceProvider({
        realm: METADATA_REALM,
        comment: `The same service provider, described by the document it publishes. The reply
                                  ~ URL and the audience come from that document, so neither is configured
                                  ~ here; the token settings below still are, because a WS-Federation
                                  ~ metadata document says nothing about how a token should be shaped.`,
        source: `<metadata>
                                        <metadata-url>${METADATA_URL}</metadata-url>
                                        <cache-timeout-seconds>60</cache-timeout-seconds>
                                    </metadata>`,
    })}
                            </ws-federation>
                        </application>
                    </applications>
                </apps-service>
            </settings>
        </profile>
    </profiles>
</config>
`;
}

/**
 * One service provider. The token settings are identical for both, so that a difference in what
 * arrives at the app is a difference in how its endpoints were resolved.
 */
function serviceProvider({ realm, comment, source }) {
    const attributes = ATTRIBUTES.map(([attributeName, claimName]) => `                                    <attributes>
                                        <attribute-name>${attributeName}</attribute-name>
                                        <claim-name>${claimName}</claim-name>
                                    </attributes>`).join('\n');

    return `                                <!--
                                  ~ ${comment}
                                  -->
                                <service-providers>
                                    <realm>${realm}</realm>
                                    ${source}
                                    <token-version>saml-11</token-version>
${attributes}
                                </service-providers>`;
}

// ---------------------------------------------------------------------------
// The HTTP client that fetches the metadata document, and what it trusts
// ---------------------------------------------------------------------------

function facilitiesConfiguration(certificatePem) {
    const identityServer = identityServerCertificate();

    return `${generatedBy()}
<config xmlns="http://tail-f.com/ns/config/1.0">
    <facilities xmlns="https://curity.se/ns/conf/base">
        <http>
            <!--
              ~ The client the plugin uses. Fetching the metadata document means TLS to this app,
              ~ which presents a self-signed certificate, so the client trusts the server
              ~ truststore below rather than the JVM's CA bundle. Plain HTTP requests through the
              ~ same client are unaffected by these settings.
              -->
            <client>
                <id>${HTTP_CLIENT_ID}</id>
                <scheme>https</scheme>
                <tls>
                    <use-truststore>true</use-truststore>
                </tls>
            </client>
        </http>
        <crypto>
            <ssl>
                <server-truststore>
                    <!-- The certificate test-sp presents on its HTTPS listener. -->
                    <server-certificate>
                        <id>${HTTP_CLIENT_ID}</id>
                        <keystore>${certificatePem}</keystore>
                        <type>rsa</type>
                    </server-certificate>
${identityServerTrust(identityServer)}
                </server-truststore>
            </ssl>
        </crypto>
    </facilities>
</config>
`;
}

/**
 * The identity server's own certificate, which the same client needs when the runtime is served
 * over HTTPS: the plugin calls the token endpoint through it, and a truststore replaces the
 * JVM's CA bundle rather than adding to it.
 */
function identityServerTrust(certificatePem) {
    if (!certificatePem) {
        return `                    <!--
                      ~ Add the identity server's own SSL certificate here as a second
                      ~ <server-certificate>. The plugin calls the token endpoint through this
                      ~ same client, and this truststore replaces the JVM's CA bundle rather
                      ~ than adding to it, so an HTTPS runtime is unreachable without it.
                      ~ Nothing answered at ${new URL(IDP_URL).host} when this was generated;
                      ~ start the identity server and run \`npm run config\` again to have its
                      ~ certificate included here.
                      -->`;
    }

    return `                    <!-- The identity server's own certificate, read from ${new URL(IDP_URL).host}. -->
                    <server-certificate>
                        <id>identity-server</id>
                        <keystore>${certificatePem}</keystore>
                        <type>rsa</type>
                    </server-certificate>`;
}

/** Reads the certificate the identity server presents, or null when it cannot be reached. */
function identityServerCertificate() {
    const { hostname, port, protocol } = new URL(IDP_URL);
    if (protocol !== 'https:') {
        return null;
    }

    const address = `${hostname}:${port || 443}`;
    try {
        const handshake = execFileSync(
            'openssl',
            ['s_client', '-connect', address, '-servername', hostname],
            { input: '', encoding: 'utf8', timeout: 10000, stdio: ['pipe', 'pipe', 'ignore'] });
        const certificate = handshake.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/);
        return certificate ? certificate[0] : null;
    } catch {
        console.log(`Could not read the certificate of ${address}; leaving a note in the file instead`);
        return null;
    }
}

function generatedBy() {
    return `<?xml version="1.0" encoding="UTF-8"?>
<!--
  ~ Generated by generate-config.js. Run \`npm run config\` to write it again; edits here are
  ~ lost. What it contains comes from config.js and tls/cert.pem.
  -->`;
}

main();

/**
 * The certificate this app presents on its HTTPS listener.
 *
 * It is generated on first use and kept in test-sp/tls/, so the certificate in a generated
 * Curity configuration keeps matching the one the app presents. Delete the directory to start
 * over with a new key, and regenerate the configuration afterwards.
 */

const { execFileSync } = require('child_process');
const fs = require('fs');

const { TLS_DIR, TLS_KEY_FILE, TLS_CERT_FILE, METADATA_HOST } = require('./config');

/** @returns {{key: Buffer, cert: Buffer, certificatePem: string}} */
function ensureCertificate() {
    if (!fs.existsSync(TLS_KEY_FILE) || !fs.existsSync(TLS_CERT_FILE)) {
        generateCertificate();
    }

    return {
        key: fs.readFileSync(TLS_KEY_FILE),
        cert: fs.readFileSync(TLS_CERT_FILE),
        certificatePem: fs.readFileSync(TLS_CERT_FILE, 'utf8').trim(),
    };
}

function generateCertificate() {
    fs.mkdirSync(TLS_DIR, { recursive: true });

    // Every name the identity server might reach this app under, so that hostname verification
    // holds wherever it runs. A configured METADATA_HOST is added in case it is none of these.
    const names = [...new Set(['localhost', 'host.docker.internal', METADATA_HOST])];
    const subjectAltName = names
        .map((name) => (isIpAddress(name) ? `IP:${name}` : `DNS:${name}`))
        .concat('IP:127.0.0.1')
        .join(',');

    execFileSync('openssl', [
        'req', '-x509', '-newkey', 'rsa:2048', '-sha256', '-days', '3650', '-nodes',
        '-keyout', TLS_KEY_FILE,
        '-out', TLS_CERT_FILE,
        '-subj', '/CN=localhost/O=WS-Federation Test SP',
        '-addext', `subjectAltName=${subjectAltName}`,
    ], { stdio: ['ignore', 'ignore', 'ignore'] });

    console.log(`Generated a self-signed certificate for ${names.join(', ')} in ${TLS_DIR}`);
}

function isIpAddress(name) {
    return /^[0-9.]+$/.test(name) || name.includes(':');
}

module.exports = { ensureCertificate };

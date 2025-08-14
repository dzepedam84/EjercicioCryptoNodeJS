const { generateKeyPairSync } = require('crypto');
const fs = require('fs');

// Generar un par de claves RSA
const { publicKey, privateKey } = generateKeyPairSync('rsa', {
  modulusLength: 2048, // longitud de la clave en bits
});

// Exportar la clave pública en formato PEM
const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' });
fs.writeFileSync('publicKey.pem', publicKeyPem);

// Exportar la clave privada en formato PEM
const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' });
fs.writeFileSync('privateKey.pem', privateKeyPem);

console.log('Claves generadas y guardadas en publicKey.pem y privateKey.pem');

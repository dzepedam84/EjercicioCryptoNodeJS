const express = require('express');
const router = express.Router();
const db = require('../db');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

// Cargar la clave pública y privada desde los archivos
const publicKey = fs.readFileSync(path.join(__dirname, '../publicKey.pem'), 'utf8');
const privateKey = fs.readFileSync(path.join(__dirname, '../privateKey.pem'), 'utf8');

// 4) Guardar usuario
router.post('/registro', (req, res) => {
  const { nombre } = req.body;
  if (!nombre || !nombre.trim()) {
    return res.status(400).json({ mensaje: 'este campo no puede estar vacío' });
  }

  // Cifrar el nombre
  const encryptedNombre = crypto.publicEncrypt(
    {
      key: publicKey,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: "sha256",
    },
    Buffer.from(nombre.trim(), 'utf-8')
  ).toString('base64'); // Convertir a base64 para almacenar

  // SQL para insertar tanto el nombre original como el cifrado
  const sql = 'INSERT INTO usuarios (nombre, encriptado) VALUES (?, ?)';
  db.query(sql, [nombre.trim(), encryptedNombre], (err) => {
    if (err) {
      console.error(err);
      return res.status(500).json({ mensaje: 'error al guardar' });
    }
    res.json({ mensaje: 'registro exitoso', encriptado: encryptedNombre });
  });
});

// 8) Verificar existencia y desencriptar
router.post('/verificar', (req, res) => {
  const { encryptedNombre } = req.body; // Cambia el nombre del campo a 'encryptedNombre'
  if (!encryptedNombre || !encryptedNombre.trim()) {
    return res.status(400).json({ mensaje: 'el campo no puede estar vacío' });
  }

  // Desencriptar el nombre usando la clave privada
  let decryptedNombre;
  try {
    const buffer = Buffer.from(encryptedNombre, 'base64');
    decryptedNombre = crypto.privateDecrypt(
      {
        key: privateKey,
        padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
        oaepHash: "sha256",
      },
      buffer
    ).toString('utf-8');
  } catch (err) {
    console.error(err);
    return res.status(500).json({ mensaje: 'error al desencriptar' });
  }

  // Verificar si el nombre desencriptado existe en la base de datos
  const sql = 'SELECT 1 FROM usuarios WHERE nombre = ? LIMIT 1';
  db.query(sql, [decryptedNombre], (err, results) => {
    if (err) {
      console.error(err);
      return res.status(500).json({ mensaje: 'error en la consulta' });
    }
    if (results.length > 0) {
      res.json({ mensaje: `ya existe el usuario ${decryptedNombre}` });
    } else {
      res.json({ mensaje: `no existe el usuario ${decryptedNombre}` });
    }
  });
});


// Exporta el enrutador
module.exports = router;

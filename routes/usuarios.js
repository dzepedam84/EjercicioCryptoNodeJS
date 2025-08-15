const express = require('express');
const router = express.Router();
const db = require('../db');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

// Cargar archivos de llave pública y privada
const publicKey = fs.readFileSync(path.join(__dirname, '../publicKey.pem'), 'utf8');
const privateKey = fs.readFileSync(path.join(__dirname, '../privateKey.pem'), 'utf8');

/** Ruta para encriptar nombre
 *  @param {string} nombre - Nombre
 *  @returns {json} respuesta del servicio
 */
router.post('/registro', (req, res) => {
  const { nombre } = req.body;
  if (!nombre || !nombre.trim()) {
    return res.status(400).json({ mensaje: 'El campo nombre no puede estar vacío' });
  }

  // Cifrar el nombre
  const nombre_encriptado = crypto.publicEncrypt(
    {
      key: publicKey,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: "sha256",
    },
    Buffer.from(nombre.trim(), 'utf-8')
  ).toString('base64'); // Convertir a base64 para almacenar en BD

  // SQL para insertar tanto el nombre original como el cifrado
  const sql = 'INSERT INTO usuarios (nombre, encriptado) VALUES (?, ?)';
  db.query(sql, [nombre.trim(), nombre_encriptado], (err) => {
    if (err) {
      console.error(err);
      return res.status(500).json({ mensaje: 'Error al guardar datos en BD' });
    }
    res.json({ mensaje: 'Registro exitoso', encriptado: nombre_encriptado });
  });
});

/** Ruta para desencriptar nombre 
 *  @param {string} nombre_encriptado - Nombre encriptado
 *  @returns {json} respuesta del servicio
 */
router.post('/verificar', (req, res) => {
  const { nombre_encriptado } = req.body; // Cambia el nombre del campo a 'nombre_encriptado'
  if (!nombre_encriptado || !nombre_encriptado.trim()) {
    return res.status(400).json({ mensaje: 'El campo nombre no puede estar vacío' });
  }

  // Desencriptar el nombre usando la clave privada
  let nombre_desencriptado;
  try {
    const buffer = Buffer.from(nombre_encriptado, 'base64');
    nombre_desencriptado = crypto.privateDecrypt(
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
  db.query(sql, [nombre_desencriptado], (err, results) => {
    if (err) {
      console.error(err);
      return res.status(500).json({ mensaje: 'error en la consulta' });
    }
    if (results.length > 0) {
      res.json({ mensaje: `Cadena desencriptada: ${nombre_desencriptado}`  });
    } else {
      res.json({ mensaje: `Cadena desencriptada: ${nombre_desencriptado} no esta en la BD` });
    }
  });
});


// Exporta el enrutador
module.exports = router;

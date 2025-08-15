/**
 * Modulo express para servicios
 * @module routers/users
 * @requires express
 */
const express = require('express');
/**
 * Express router
 * @type {object}
 * @const
 * @namespace usuarios
 */
const router = express.Router();
const db = require('../db');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

/** Cargar archivos de llave pública y privada */
const publicKey = fs.readFileSync(path.join(__dirname, '../publicKey.pem'), 'utf8');
const privateKey = fs.readFileSync(path.join(__dirname, '../privateKey.pem'), 'utf8');

/**
 * Ruta encriptado
 * @name POST /registro
 * @function
 * @memberof module:routers/users~usuarios
 * @inner
 * @param {Object} req - La solicitud HTTP.
 * @param {Object} req.body - El cuerpo de la solicitud.
 * @param {string} req.body.nombre - La cadena ingresada que se va a encriptar.
 * @returns {Object} 500 - Mensaje de error si hay un problema al guardar en la base de datos.
 * @example { "nombre": "cadena de texto" }
 */
router.post('/registro', (req, res) => {
  const { nombre } = req.body;
  if (!nombre || !nombre.trim()) {
    return res.status(400).json({ mensaje: 'El campo nombre no puede estar vacío' });
  }

  const nombre_encriptado = crypto.publicEncrypt(
    {
      key: publicKey,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: "sha256",
    },
    Buffer.from(nombre.trim(), 'utf-8')
  ).toString('base64'); 
  
  const sql = 'INSERT INTO usuarios (nombre, encriptado) VALUES (?, ?)';
  db.query(sql, [nombre.trim(), nombre_encriptado], (err) => {
    if (err) {
      console.error(err);
      return res.status(500).json({ mensaje: 'Error al guardar datos en BD' });
    }
    res.json({ mensaje: 'Registro exitoso', encriptado: nombre_encriptado });
  });
});

/**
 * Ruta desencriptado
 * @name POST /verificar
 * @function
 * @memberof module:routers/users~usuarios
 * @inner
 * @param {Object} req - La solicitud HTTP.
 * @param {Object} req.body - El cuerpo de la solicitud.
 * @param {string} req.body.nombre - La cadena ingresada que se va a desencriptar.
 * @returns {Object} 500 - Mensaje de error si hay un problema al consultar la base de datos.
 * @example { "nombre_encriptado": "cadena encriptada" }
 */
router.post('/verificar', (req, res) => {
  const { nombre_encriptado } = req.body; // Cambia el nombre del campo a 'nombre_encriptado'
  if (!nombre_encriptado || !nombre_encriptado.trim()) {
    return res.status(400).json({ mensaje: 'El campo nombre no puede estar vacío' });
  }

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


/** 
 * Exporta el enrutador para su uso en otras partes de la aplicación.
 * @module usuarios
 */
module.exports = router;

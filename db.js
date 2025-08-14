const mysql = require('mysql2');

// Parametros para la conexion con la BD
const connection = mysql.createConnection({
  host: 'localhost',
  user: 'root',
  password: '',
  database: 'ejercicio'
});

// Conectar a BD
connection.connect((err) => {
  if (err) {
    console.error('Error al conectar a MySQL:', err);
    return;
  }
  console.log('Conectado a MySQL');
});

module.exports = connection;
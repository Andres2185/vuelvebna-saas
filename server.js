const express = require('express');
const { DatabaseSync } = require('node:sqlite');
const crypto = require('crypto');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const AUTH_SECRET = process.env.AUTH_SECRET || 'cambia-esta-clave-secreta-en-produccion-2026';

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// Inicializa base de datos SQLite nativa de Node.js
const db = new DatabaseSync('vuelvena.db');
db.exec('PRAGMA foreign_keys = ON;');

db.exec(`
  CREATE TABLE IF NOT EXISTS salones (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nombre_salon TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    creado_en TEXT DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS clientes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    salon_id INTEGER NOT NULL,
    nombre TEXT NOT NULL,
    telefono TEXT NOT NULL,
    servicio TEXT NOT NULL,
    valor_servicio INTEGER NOT NULL DEFAULT 50000,
    frecuencia_dias INTEGER NOT NULL DEFAULT 21,
    ultima_visita TEXT NOT NULL,
    visitas_totales INTEGER NOT NULL DEFAULT 1,
    ingresos_recuperados INTEGER NOT NULL DEFAULT 0,
    creado_en TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (salon_id) REFERENCES salones(id) ON DELETE CASCADE
  );
`);

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  const [salt, key] = stored.split(':');
  if (!salt || !key) return false;
  const hashBuffer = crypto.scryptSync(password, salt, 64);
  const keyBuffer = Buffer.from(key, 'hex');
  if (hashBuffer.length !== keyBuffer.length) return false;
  return crypto.timingSafeEqual(hashBuffer, keyBuffer);
}

function crearToken(payloadObj) {
  const data = Buffer.from(JSON.stringify(payloadObj)).toString('base64url');
  const sig = crypto.createHmac('sha256', AUTH_SECRET).update(data).digest('base64url');
  return `${data}.${sig}`;
}

function verificarToken(token) {
  if (!token || !token.includes('.')) return null;
  const [data, sig] = token.split('.');
  const expectedSig = crypto.createHmac('sha256', AUTH_SECRET).update(data).digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  try {
    const parsed = JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
    if (parsed.exp && Date.now() > parsed.exp) return null;
    return parsed;
  } catch {
    return null;
  }
}

function obtenerCookies(req) {
  const header = req.headers.cookie || '';
  return header.split(';').reduce((acc, part) => {
    const [k, ...v] = part.trim().split('=');
    if (k) acc[k] = decodeURIComponent(v.join('='));
    return acc;
  }, {});
}

function establecerCookieSesion(res, token) {
  res.setHeader(
    'Set-Cookie',
    `vuelvena_session=${encodeURIComponent(token)}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${60 * 60 * 24 * 14}`
  );
}

function requerirAuth(req, res, next) {
  const cookies = obtenerCookies(req);
  const session = verificarToken(cookies.vuelvena_session);
  if (!session || !session.salonId) {
    return res.status(401).json({ error: 'Sesión no válida o expirada.' });
  }
  const salon = db.prepare('SELECT id, nombre_salon, email FROM salones WHERE id = ?').get(session.salonId);
  if (!salon) {
    return res.status(401).json({ error: 'Negocio no encontrado.' });
  }
  req.salon = salon;
  next();
}

// Cuenta demo inicial si no hay salones aún
const totalSalones = db.prepare('SELECT COUNT(*) as total FROM salones').get().total;
if (totalSalones === 0) {
  const info = db.prepare(`
    INSERT INTO salones (nombre_salon, email, password_hash)
    VALUES (?, ?, ?)
  `).run('Estética Demo Bogotá', 'demo@vuelvena.co', hashPassword('demo1234'));

  const demoSalonId = Number(info.lastInsertRowid);
  const hoy = new Date();
  const haceDias = (d) => {
    const fecha = new Date(hoy);
    fecha.setDate(fecha.getDate() - d);
    return fecha.toISOString().split('T')[0];
  };

  const insertCliente = db.prepare(`
    INSERT INTO clientes (salon_id, nombre, telefono, servicio, valor_servicio, frecuencia_dias, ultima_visita, visitas_totales, ingresos_recuperados)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  insertCliente.run(demoSalonId, 'Camila Restrepo', '3001234567', 'Balayage y cepillado', 180000, 30, haceDias(28), 3, 360000);
  insertCliente.run(demoSalonId, 'Mateo Valencia', '3109876543', 'Corte y perfilado de barba', 45000, 15, haceDias(22), 5, 180000);
  insertCliente.run(demoSalonId, 'Valentina Gómez', '3154448899', 'Diseño de cejas y pestañas', 70000, 21, haceDias(10), 2, 70000);
}

app.post('/api/auth/register', (req, res) => {
  const { nombre_salon, email, password } = req.body;

  if (!nombre_salon || !email || !password) {
    return res.status(400).json({ error: 'Todos los campos son obligatorios.' });
  }
  if (String(password).length < 6) {
    return res.status(400).json({ error: 'La contraseña debe tener al menos 6 caracteres.' });
  }

  const emailNorm = String(email).trim().toLowerCase();
  const existente = db.prepare('SELECT id FROM salones WHERE email = ?').get(emailNorm);
  if (existente) {
    return res.status(409).json({ error: 'Ya existe una cuenta registrada con ese correo.' });
  }

  const info = db.prepare(`
    INSERT INTO salones (nombre_salon, email, password_hash)
    VALUES (?, ?, ?)
  `).run(nombre_salon.trim(), emailNorm, hashPassword(password));

  const salonId = Number(info.lastInsertRowid);
  const token = crearToken({ salonId, exp: Date.now() + 1000 * 60 * 60 * 24 * 14 });
  establecerCookieSesion(res, token);

  res.status(201).json({
    ok: true,
    salon: { id: salonId, nombre_salon: nombre_salon.trim(), email: emailNorm }
  });
});

app.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) {
    return res.status(400).json({ error: 'Ingresa tu correo y contraseña.' });
  }

  const emailNorm = String(email).trim().toLowerCase();
  const salon = db.prepare('SELECT * FROM salones WHERE email = ?').get(emailNorm);

  if (!salon || !verifyPassword(password, salon.password_hash)) {
    return res.status(401).json({ error: 'Correo o contraseña incorrectos.' });
  }

  const token = crearToken({ salonId: salon.id, exp: Date.now() + 1000 * 60 * 60 * 24 * 14 });
  establecerCookieSesion(res, token);

  res.json({
    ok: true,
    salon: { id: salon.id, nombre_salon: salon.nombre_salon, email: salon.email }
  });
});

app.post('/api/auth/logout', (req, res) => {
  res.setHeader('Set-Cookie', 'vuelvena_session=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0');
  res.json({ ok: true });
});

app.get('/api/auth/me', requerirAuth, (req, res) => {
  res.json({ salon: req.salon });
});

function calcularEstado(ultimaVisitaStr, frecuenciaDias) {
  const hoy = new Date();
  hoy.setHours(0, 0, 0, 0);

  const ultima = new Date(`${ultimaVisitaStr}T00:00:00`);
  const diasTranscurridos = Math.floor((hoy - ultima) / (1000 * 60 * 60 * 24));
  const diasRestantes = frecuenciaDias - diasTranscurridos;

  const proximaFecha = new Date(ultima);
  proximaFecha.setDate(proximaFecha.getDate() + frecuenciaDias);

  let estado = 'al_dia';
  let etiquetaEstado = 'Al día';

  if (diasTranscurridos >= frecuenciaDias + 14) {
    estado = 'dormido';
    etiquetaEstado = 'Dormido (rescatar)';
  } else if (diasRestantes <= 4) {
    estado = 'proximo';
    etiquetaEstado = diasRestantes < 0 ? `Vencido (${Math.abs(diasRestantes)}d)` : `Vuelve en ${diasRestantes}d`;
  }

  return {
    diasTranscurridos,
    diasRestantes,
    proximaFecha: proximaFecha.toISOString().split('T')[0],
    estado,
    etiquetaEstado
  };
}

function normalizarTelefonoCO(telefono) {
  const soloDigitos = String(telefono).replace(/\D/g, '');
  if (soloDigitos.startsWith('57') && soloDigitos.length === 12) {
    return soloDigitos;
  }
  return `57${soloDigitos}`;
}

function construirMensaje(cliente, calculo, nombreSalon) {
  const primerNombre = cliente.nombre.split(' ')[0];
  if (calculo.estado === 'dormido') {
    return `Hola ${primerNombre} 👋 ¡Te extrañamos en ${nombreSalon}! Hace unos días que no nos visitas para tu ${cliente.servicio}. Esta semana tenemos espacios disponibles y queremos consentirte. ¿Qué día te queda mejor?`;
  }
  return `Hola ${primerNombre} ✨ Te saludamos de ${nombreSalon}. Ya se acerca el momento ideal para tu ${cliente.servicio} (cada ${cliente.frecuencia_dias} días). Tenemos cupos esta semana si quieres agendar tu espacio. ¡Escríbenos y te reservamos!`;
}

app.get('/api/clientes', requerirAuth, (req, res) => {
  const filtro = req.query.filtro || 'todos';
  const rows = db
    .prepare('SELECT * FROM clientes WHERE salon_id = ? ORDER BY id DESC')
    .all(req.salon.id);

  const enriquecidos = rows.map((c) => {
    const calculo = calcularEstado(c.ultima_visita, c.frecuencia_dias);
    const telInternacional = normalizarTelefonoCO(c.telefono);
    const mensaje = construirMensaje(c, calculo, req.salon.nombre_salon);
    const waLink = `https://wa.me/${telInternacional}?text=${encodeURIComponent(mensaje)}`;

    return {
      ...c,
      ...calculo,
      mensaje,
      waLink
    };
  });

  const filtrados = filtro === 'todos'
    ? enriquecidos
    : enriquecidos.filter((item) => item.estado === filtro);

  const resumen = {
    totalClientes: enriquecidos.length,
    proximosARecordar: enriquecidos.filter((i) => i.estado === 'proximo').length,
    dormidos: enriquecidos.filter((i) => i.estado === 'dormido').length,
    ingresosRecuperados: enriquecidos.reduce((acc, i) => acc + (i.ingresos_recuperados || 0), 0)
  };

  res.json({ resumen, clientes: filtrados });
});

app.post('/api/clientes', requerirAuth, (req, res) => {
  const { nombre, telefono, servicio, valor_servicio, frecuencia_dias, ultima_visita } = req.body;

  if (!nombre || !telefono || !servicio) {
    return res.status(400).json({ error: 'Nombre, teléfono y servicio son obligatorios.' });
  }

  const info = db.prepare(`
    INSERT INTO clientes (salon_id, nombre, telefono, servicio, valor_servicio, frecuencia_dias, ultima_visita, visitas_totales, ingresos_recuperados)
    VALUES (?, ?, ?, ?, ?, ?, ?, 1, 0)
  `).run(
    req.salon.id,
    nombre.trim(),
    telefono.trim(),
    servicio.trim(),
    Number(valor_servicio) || 50000,
    Number(frecuencia_dias) || 21,
    ultima_visita || new Date().toISOString().split('T')[0]
  );

  res.status(201).json({ id: info.lastInsertRowid, ok: true });
});

app.post('/api/clientes/:id/visita', requerirAuth, (req, res) => {
  const id = Number(req.params.id);
  const cliente = db
    .prepare('SELECT * FROM clientes WHERE id = ? AND salon_id = ?')
    .get(id, req.salon.id);

  if (!cliente) {
    return res.status(404).json({ error: 'Cliente no encontrado en este negocio.' });
  }

  const hoyStr = new Date().toISOString().split('T')[0];
  const monto = Number(req.body?.valor_servicio) || cliente.valor_servicio;

  db.prepare(`
    UPDATE clientes
    SET ultima_visita = ?,
        visitas_totales = visitas_totales + 1,
        ingresos_recuperados = ingresos_recuperados + ?
    WHERE id = ? AND salon_id = ?
  `).run(hoyStr, monto, id, req.salon.id);

  res.json({ ok: true });
});

app.delete('/api/clientes/:id', requerirAuth, (req, res) => {
  const id = Number(req.params.id);
  db.prepare('DELETE FROM clientes WHERE id = ? AND salon_id = ?').run(id, req.salon.id);
  res.json({ ok: true });
});

app.listen(PORT, () => {
  console.log(`VuelveYa Multi-Negocio corriendo en http://localhost:${PORT}`);
});
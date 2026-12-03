require('dotenv').config();
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const { ObjectId } = require('mongodb');
const { connectDB, getDB } = require('./conection');

const app = express();
const PORT = process.env.PORT || 8000;

app.use(cors());
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true }));

// ==========================================
// HELPERS GENERALES, TIEMPO MÉXICO Y CIFRADO
// ==========================================

function obtenerTiempoMexico() {
  const ahora = new Date(new Date().toLocaleString('en-US', { timeZone: 'America/Mexico_City' }));
  const diasSemana = ['domingo', 'lunes', 'martes', 'miércoles', 'jueves', 'viernes', 'sábado'];
  const diaHoy = diasSemana[ahora.getDay()];
  const hoyStr = `${ahora.getFullYear()}-${String(ahora.getMonth() + 1).padStart(2, '0')}-${String(ahora.getDate()).padStart(2, '0')}`;
  const minutosAhora = ahora.getHours() * 60 + ahora.getMinutes();
  return { ahora, diaHoy, hoyStr, minutosAhora };
}

function fechaHoyMexico() {
  return obtenerTiempoMexico().hoyStr;
}

function normalizarDias(diasRaw) {
  if (!Array.isArray(diasRaw)) return [];
  return diasRaw
    .map((d) => String(d).trim().toLowerCase())
    .filter(Boolean);
}

async function cifrarPasswordLaravel(passwordPlana) {
  const hash = await bcrypt.hash(String(passwordPlana), 10);
  return hash.replace(/^\$2[ab]\$/, '$2y$');
}

async function verificarPassword(passwordPlana, hashGuardado) {
  if (!passwordPlana || !hashGuardado) return false;
  const passStr = String(passwordPlana);
  const hashStr = String(hashGuardado).trim();

  if (/^\$2[aby]\$/.test(hashStr)) {
    const hashCompatible = hashStr.replace(/^\$2y\$/, '$2a$');
    return await bcrypt.compare(passStr, hashCompatible);
  }

  return passStr === hashStr;
}

function resolverEmail(req, defaultEmail = '') {
  if (req.headers['x-user-email']) {
    return String(req.headers['x-user-email']).trim().toLowerCase();
  }
  if (req.body && req.body.user_email) {
    return String(req.body.user_email).trim().toLowerCase();
  }
  if (req.query && req.query.user_email) {
    return String(req.query.user_email).trim().toLowerCase();
  }
  return defaultEmail;
}

function filtroIdMongo(id) {
  const idStr = String(id);
  if (ObjectId.isValid(idStr) && idStr.length === 24) {
    return { $or: [{ _id: new ObjectId(idStr) }, { _id: idStr }, { id: idStr }] };
  }
  return { $or: [{ _id: idStr }, { id: idStr }] };
}

function cifrarCesar(texto, desplazamiento = 5) {
  if (!texto) return texto;
  let resultado = '';
  for (let i = 0; i < texto.length; i++) {
    const ascii = texto.charCodeAt(i);
    if (ascii >= 65 && ascii <= 90) {
      resultado += String.fromCharCode((((ascii - 65 + desplazamiento) % 26) + 26) % 26 + 65);
    } else if (ascii >= 97 && ascii <= 122) {
      resultado += String.fromCharCode((((ascii - 97 + desplazamiento) % 26) + 26) % 26 + 97);
    } else if (ascii >= 48 && ascii <= 57) {
      resultado += String.fromCharCode((((ascii - 48 + desplazamiento) % 10) + 10) % 10 + 48);
    } else {
      resultado += texto[i];
    }
  }
  return resultado;
}

function descifrarCesar(texto, desplazamiento = 5) {
  if (!texto) return texto;
  return cifrarCesar(texto, -desplazamiento);
}

function formatearHoras(horas) {
  return horas.map((hora) => {
    const h = String(hora).trim();
    if (h.includes(':')) {
      const [hh, mm] = h.split(':');
      return `${String(parseInt(hh, 10) || 0).padStart(2, '0')}:${String(parseInt(mm, 10) || 0).padStart(2, '0')}`;
    }
    if (/^\d+$/.test(h)) {
      return `${String(parseInt(h, 10)).padStart(2, '0')}:00`;
    }
    return h;
  });
}

function ahoraDateTime() {
  return new Date().toISOString().replace('T', ' ').substring(0, 19);
}

function validarDatosPaciente(body) {
  const requeridos = [
    { key: 'nombre', label: 'Nombre completo' },
    { key: 'sexo', label: 'Sexo' },
    { key: 'edad', label: 'Edad' },
    { key: 'domicilio', label: 'Domicilio completo' },
    { key: 'tipo_sangre', label: 'Tipo de sangre' },
    { key: 'alergias', label: 'Alergias conocidas' },
    { key: 'padecimientos', label: 'Padecimientos crónicos' },
    { key: 'contacto_emergencia_nombre', label: 'Nombre del contacto de emergencia' },
    { key: 'contacto_emergencia_parentesco', label: 'Parentesco del contacto' },
    { key: 'contacto_emergencia_telefono', label: 'Teléfono de emergencia' }
  ];

  const faltantes = requeridos.filter(
    (c) => body[c.key] === undefined || body[c.key] === null || String(body[c.key]).trim() === ''
  );

  if (faltantes.length > 0) {
    return `Faltan campos obligatorios del paciente: ${faltantes.map((f) => f.label).join(', ')}.`;
  }
  return null;
}

// ==========================================
// 1. AUTENTICACIÓN
// ==========================================

app.post('/api/iniciar-sesion', async (req, res) => {
  try {
    const { email, correo, password, contrasena } = req.body || {};
    const emailInput = email || correo;
    const passwordInput = password || contrasena;

    if (!emailInput || !passwordInput) {
      return res.status(422).json({
        message: 'La contraseña o correo ingresado es incorrecto.',
        errors: { email: ['La contraseña o correo ingresado es incorrecto.'] }
      });
    }

    const emailLimpio = String(emailInput).trim().toLowerCase();
    const db = getDB();
    const usuario = await db.collection('usuarios').findOne({
      $or: [
        { email: emailLimpio },
        { correo: emailLimpio },
        { id: emailLimpio },
        { _id: emailLimpio }
      ]
    });

    const hashGuardado = usuario ? (usuario.password || usuario.contrasena || '') : '';
    const passwordValido = await verificarPassword(passwordInput, hashGuardado);

    if (!usuario || !passwordValido) {
      return res.status(422).json({
        message: 'La contraseña o correo ingresado es incorrecto.',
        errors: { email: ['La contraseña o correo ingresado es incorrecto.'] }
      });
    }

    const nombre = usuario.nombre || usuario.name || 'Usuario Pulso';
    const tokenAcceso = crypto.randomBytes(30).toString('hex');
    const rolSeguro = usuario.rol && usuario.rol !== 'administrador' ? usuario.rol : 'cuidador';

    return res.json({
      mensaje: 'Inicio de sesión exitoso',
      token_acceso: tokenAcceso,
      tipo_token: 'Bearer',
      usuario: {
        id: String(usuario.id || usuario._id || emailLimpio),
        nombre,
        name: nombre,
        correo: emailLimpio,
        email: emailLimpio,
        avatar:
          usuario.foto ||
          usuario.avatar ||
          `https://ui-avatars.com/api/?name=${encodeURIComponent(nombre)}&background=0D8ABC&color=fff`,
        rol: rolSeguro
      }
    });
  } catch (error) {
    return res.status(500).json({ mensaje: 'Error interno al iniciar sesión', error: error.message });
  }
});

app.get('/api/usuario', async (req, res) => {
  try {
    const email = resolverEmail(req, '');
    if (!email) return res.json(null);

    const db = getDB();
    const usuario = await db.collection('usuarios').findOne(
      { $or: [{ email }, { correo: email }] },
      { projection: { password: 0, contrasena: 0 } }
    );

    if (!usuario) return res.json(null);

    const id = String(usuario.id || usuario._id || usuario.email || '');
    const rolSeguro = usuario.rol && usuario.rol !== 'administrador' ? usuario.rol : 'cuidador';
    return res.json({
      ...usuario,
      id,
      _id: id,
      rol: rolSeguro,
      nombre: usuario.nombre || usuario.name || 'Usuario Pulso',
      name: usuario.nombre || usuario.name || 'Usuario Pulso'
    });
  } catch (_) {
    return res.json(null);
  }
});

app.post('/api/cerrar-sesion', (req, res) => {
  return res.json({ mensaje: 'Sesión cerrada correctamente' });
});

// ==========================================
// 2. PERFIL DE USUARIO, REGISTRO Y CRUD USUARIOS
// ==========================================

app.put('/api/perfil', async (req, res) => {
  try {
    const email = resolverEmail(req);
    const { nombre, telefono, password } = req.body || {};

    const datosPerfil = {
      nombre,
      name: nombre,
      telefono: telefono || ''
    };

    if (password) {
      datosPerfil.password = await cifrarPasswordLaravel(password);
    }

    const db = getDB();
    await db.collection('usuarios').updateOne(
      { $or: [{ email }, { correo: email }] },
      { $set: datosPerfil }
    );
    const userActualizado = await db.collection('usuarios').findOne({ $or: [{ email }, { correo: email }] });

    const { password: _, ...sinPass } = datosPerfil;
    const rolSeguro = userActualizado?.rol && userActualizado.rol !== 'administrador' ? userActualizado.rol : 'cuidador';

    return res.json({
      mensaje: 'Perfil actualizado exitosamente',
      usuario: {
        id: email,
        correo: email,
        email,
        telefono,
        avatar: `https://ui-avatars.com/api/?name=${encodeURIComponent(nombre || 'Usuario')}&background=0D8ABC&color=fff`,
        rol: rolSeguro,
        ...sinPass
      }
    });
  } catch (error) {
    return res.status(500).json({ mensaje: 'Error al actualizar perfil', error: error.message });
  }
});

app.get('/api/usuarios', async (req, res) => {
  try {
    const db = getDB();
    const listaMongo = await db.collection('usuarios').find({}, { projection: { password: 0, contrasena: 0 } }).toArray();
    return res.json(
      listaMongo.map((u) => ({
        ...u,
        rol: u.rol && u.rol !== 'administrador' ? u.rol : 'cuidador'
      }))
    );
  } catch (_) {
    return res.json([]);
  }
});

app.post('/api/usuarios', async (req, res) => {
  try {
    const {
      nombre,
      email,
      rol,
      telefono,
      password,
      acepto_privacidad,
      fecha_aceptacion_legal
    } = req.body || {};

    const rolesValidos = ['paciente', 'cuidador', 'doctor', 'familiar'];
    const rolNormalizado = rol ? String(rol).trim().toLowerCase() : 'cuidador';

    if (!nombre || String(nombre).trim().length < 3) {
      return res.status(422).json({ mensaje: 'El nombre completo es obligatorio (mínimo 3 caracteres).' });
    }
    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(email).trim())) {
      return res.status(422).json({ mensaje: 'Ingresa un correo electrónico válido.' });
    }
    if (!rolesValidos.includes(rolNormalizado)) {
      return res.status(422).json({ mensaje: 'Selecciona un rol válido (cuidador, familiar, doctor o paciente).' });
    }
    if (!password || String(password).length < 8) {
      return res.status(422).json({ mensaje: 'La contraseña debe tener al menos 8 caracteres.' });
    }

    const emailLower = String(email).trim().toLowerCase();
    const db = getDB();

    const yaExiste = await db.collection('usuarios').findOne({
      $or: [{ email: emailLower }, { correo: emailLower }]
    });
    if (yaExiste) {
      return res.status(422).json({ mensaje: 'Ya existe una cuenta registrada con ese correo electrónico.' });
    }

    const hash = await cifrarPasswordLaravel(password);

    const nuevo = {
      id: emailLower,
      _id: emailLower,
      nombre: String(nombre).trim(),
      name: String(nombre).trim(),
      email: emailLower,
      correo: emailLower,
      password: hash,
      rol: rolNormalizado,
      telefono: telefono ? String(telefono).trim() : '',
      acepto_privacidad: Boolean(acepto_privacidad),
      fecha_aceptacion_legal: fecha_aceptacion_legal || new Date().toISOString(),
      estado: 'activo',
      foto: `https://ui-avatars.com/api/?name=${encodeURIComponent(nombre)}&background=0D8ABC&color=fff`,
      created_at: new Date().toISOString()
    };

    await db.collection('usuarios').insertOne({ ...nuevo });

    const { password: _, ...usuarioSinPass } = nuevo;
    return res.status(201).json({
      mensaje: 'Usuario registrado exitosamente',
      usuario: usuarioSinPass
    });
  } catch (error) {
    return res.status(500).json({ mensaje: 'Error al registrar usuario', error: error.message });
  }
});

app.put('/api/usuarios/:id', async (req, res) => {
  try {
    const idLower = String(req.params.id).trim().toLowerCase();
    const { nombre, rol, telefono, estado, password } = req.body || {};

    const datosActualizar = {};
    if (nombre !== undefined) {
      datosActualizar.nombre = nombre;
      datosActualizar.name = nombre;
    }
    if (rol !== undefined) {
      const r = String(rol).toLowerCase();
      datosActualizar.rol = r === 'administrador' ? 'cuidador' : r;
    }
    if (telefono !== undefined) datosActualizar.telefono = telefono;
    if (estado !== undefined) datosActualizar.estado = estado;
    if (password) datosActualizar.password = await cifrarPasswordLaravel(password);

    const db = getDB();
    await db.collection('usuarios').updateMany(
      { $or: [{ email: idLower }, { correo: idLower }, { _id: idLower }] },
      { $set: datosActualizar }
    );

    return res.json({ mensaje: 'Usuario actualizado exitosamente' });
  } catch (error) {
    return res.status(500).json({ mensaje: 'Error al actualizar usuario', error: error.message });
  }
});

app.delete('/api/usuarios/:id', async (req, res) => {
  try {
    const idLower = String(req.params.id).trim().toLowerCase();
    const db = getDB();
    await db.collection('usuarios').deleteMany({
      $or: [{ email: idLower }, { correo: idLower }, { _id: idLower }]
    });

    return res.json({ mensaje: 'Usuario eliminado exitosamente' });
  } catch (error) {
    return res.status(500).json({ mensaje: 'Error al eliminar usuario', error: error.message });
  }
});

// ==========================================
// 2.5 PERFILES DE PACIENTES (AISLADOS POR CUENTA)
// ==========================================

app.post('/api/pacientes', async (req, res) => {
  try {
    const cuidadorEmail = resolverEmail(req);
    const body = req.body || {};

    const errorValidacion = validarDatosPaciente(body);
    if (errorValidacion) {
      return res.status(422).json({ mensaje: errorValidacion });
    }

    const nuevoPaciente = {
      id: crypto.randomBytes(8).toString('hex'),
      cuidador_email: cuidadorEmail,
      nombre: String(body.nombre).trim(),
      edad: Number(body.edad),
      fecha_nacimiento: body.fecha_nacimiento || '',
      sexo: String(body.sexo).trim(),
      telefono: body.telefono ? String(body.telefono).trim() : '',
      domicilio: String(body.domicilio).trim(),
      tipo_sangre: String(body.tipo_sangre).trim(),
      peso: body.peso ? String(body.peso).trim() : '',
      estatura: body.estatura ? String(body.estatura).trim() : '',
      alergias: String(body.alergias).trim(),
      padecimientos: String(body.padecimientos).trim(),
      medico_cabecera: body.medico_cabecera ? String(body.medico_cabecera).trim() : '',
      seguro_medico: body.seguro_medico ? String(body.seguro_medico).trim() : '',
      contacto_emergencia_nombre: String(body.contacto_emergencia_nombre).trim(),
      contacto_emergencia_parentesco: String(body.contacto_emergencia_parentesco).trim(),
      contacto_emergencia_telefono: String(body.contacto_emergencia_telefono).trim(),
      notas: body.notas ? String(body.notas).trim() : '',
      foto: `https://ui-avatars.com/api/?name=${encodeURIComponent(body.nombre)}&background=0D8ABC&color=fff`,
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString()
    };

    const db = getDB();
    await db.collection('pacientes').insertOne({ ...nuevoPaciente });

    return res.status(201).json({
      mensaje: 'Perfil de paciente creado exitosamente',
      paciente: nuevoPaciente
    });
  } catch (error) {
    return res.status(500).json({ mensaje: 'Error al crear perfil de paciente', error: error.message });
  }
});

app.get('/api/pacientes', async (req, res) => {
  try {
    const email = resolverEmail(req);
    const db = getDB();
    const filtro = email ? { cuidador_email: email } : {};

    const pacientes = await db
      .collection('pacientes')
      .find(filtro)
      .sort({ updated_at: -1, created_at: -1 })
      .toArray();

    const normalizados = pacientes.map((p) => {
      const id = String(p.id || p._id || '');
      return { ...p, id, _id: id };
    });

    return res.json(normalizados);
  } catch (error) {
    return res.status(500).json({ mensaje: 'Error al obtener pacientes', error: error.message });
  }
});

app.put('/api/pacientes/contacto-principal', async (req, res) => {
  try {
    const email = resolverEmail(req);
    const { nombre, parentesco, telefono } = req.body || {};
    if (!telefono) {
      return res.status(422).json({ mensaje: 'El teléfono del contacto principal es obligatorio.' });
    }

    const db = getDB();
    const filtro = email ? { cuidador_email: email } : {};
    const paciente = await db.collection('pacientes').findOne(
      filtro,
      { sort: { updated_at: -1, created_at: -1 } }
    );

    if (!paciente) {
      return res.status(404).json({ mensaje: 'No se encontró perfil de paciente.' });
    }

    const updates = {
      contacto_emergencia_nombre: String(nombre || 'Contacto Emergencia').trim(),
      contacto_emergencia_parentesco: String(parentesco || 'Familiar').trim(),
      contacto_emergencia_telefono: String(telefono).trim(),
      updated_at: new Date().toISOString()
    };

    await db.collection('pacientes').updateOne({ _id: paciente._id }, { $set: updates });
    return res.json({ mensaje: 'Contacto principal actualizado correctamente', contacto: updates });
  } catch (error) {
    return res.status(500).json({ mensaje: 'Error al actualizar contacto principal', error: error.message });
  }
});

app.put('/api/pacientes/:id', async (req, res) => {
  try {
    const { id } = req.params;
    const body = req.body || {};

    const errorValidacion = validarDatosPaciente(body);
    if (errorValidacion) {
      return res.status(422).json({ mensaje: errorValidacion });
    }

    const updates = {
      nombre: String(body.nombre).trim(),
      edad: Number(body.edad),
      fecha_nacimiento: body.fecha_nacimiento || '',
      sexo: String(body.sexo).trim(),
      telefono: body.telefono ? String(body.telefono).trim() : '',
      domicilio: String(body.domicilio).trim(),
      tipo_sangre: String(body.tipo_sangre).trim(),
      peso: body.peso ? String(body.peso).trim() : '',
      estatura: body.estatura ? String(body.estatura).trim() : '',
      alergias: String(body.alergias).trim(),
      padecimientos: String(body.padecimientos).trim(),
      medico_cabecera: body.medico_cabecera ? String(body.medico_cabecera).trim() : '',
      seguro_medico: body.seguro_medico ? String(body.seguro_medico).trim() : '',
      contacto_emergencia_nombre: String(body.contacto_emergencia_nombre).trim(),
      contacto_emergencia_parentesco: String(body.contacto_emergencia_parentesco).trim(),
      contacto_emergencia_telefono: String(body.contacto_emergencia_telefono).trim(),
      notas: body.notas ? String(body.notas).trim() : '',
      foto: `https://ui-avatars.com/api/?name=${encodeURIComponent(body.nombre)}&background=0D8ABC&color=fff`,
      updated_at: new Date().toISOString()
    };

    const db = getDB();
    const filtro = filtroIdMongo(id);

    await db.collection('pacientes').updateOne(filtro, { $set: updates });
    const pacienteActualizado = await db.collection('pacientes').findOne(filtro);

    return res.json({
      mensaje: 'Perfil del paciente actualizado correctamente',
      paciente: pacienteActualizado
    });
  } catch (error) {
    return res.status(500).json({ mensaje: 'Error al actualizar paciente', error: error.message });
  }
});

app.delete('/api/pacientes/:id', async (req, res) => {
  try {
    const { id } = req.params;
    const db = getDB();
    const resultado = await db.collection('pacientes').deleteOne(filtroIdMongo(id));

    return res.json({
      mensaje: 'Perfil de paciente eliminado correctamente',
      eliminados: resultado.deletedCount
    });
  } catch (error) {
    return res.status(500).json({ mensaje: 'Error al eliminar paciente', error: error.message });
  }
});

// ==========================================
// 3. RESPALDOS LÓGICOS JSON
// ==========================================

app.get('/api/respaldo/exportar', async (req, res) => {
  const email = resolverEmail(req);
  const db = getDB();

  let userDb = {};
  try {
    userDb = (await db.collection('usuarios').findOne({ $or: [{ email }, { correo: email }] })) || {};
  } catch (_) {}

  const nombre = userDb.nombre || userDb.name || 'Usuario Pulso';
  const correo = userDb.email || userDb.correo || email;
  const filtro = email ? { user_email: email } : {};

  let mediciones = [];
  let eventos = [];
  let medicamentos = [];
  try {
    [mediciones, eventos, medicamentos] = await Promise.all([
      db.collection('mediciones').find(filtro).toArray(),
      db.collection('eventos').find(email ? { usuario_id: email } : {}).toArray(),
      db.collection('medicamentos').find(filtro).toArray()
    ]);
  } catch (_) {}

  const datosRespaldo = {
    version: '1.0',
    fecha_exportacion: new Date().toISOString(),
    usuario: { nombre, correo },
    datos: {
      expediente: userDb.historial_medico || [],
      contactos: userDb.contactos_emergencia || [],
      mediciones,
      eventos,
      medicamentos
    }
  };

  const timestamp = new Date().toISOString().replace(/T/, '_').replace(/:/g, '-').slice(0, 19);
  const nombreArchivo = `respaldo_pulso_${timestamp}.json`;

  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Content-Disposition', `attachment; filename="${nombreArchivo}"`);
  return res.send(JSON.stringify(datosRespaldo, null, 2));
});

app.post('/api/respaldo/importar', async (req, res) => {
  const email = resolverEmail(req);

  try {
    const datos = req.body?.datos || req.body;

    if (!datos || !datos.version) {
      return res.status(422).json({ mensaje: 'El formato del respaldo JSON no es válido.' });
    }

    const db = getDB();
    const updates = {};
    if (datos.datos?.expediente !== undefined) updates.historial_medico = datos.datos.expediente;
    if (datos.datos?.contactos !== undefined) updates.contactos_emergencia = datos.datos.contactos;

    if (Object.keys(updates).length > 0) {
      await db.collection('usuarios').updateOne({ $or: [{ email }, { correo: email }] }, { $set: updates });
    }

    return res.json({ mensaje: 'Respaldo importado y restaurado exitosamente' });
  } catch (_) {
    return res.status(500).json({ mensaje: 'Error al importar el respaldo JSON' });
  }
});

// ==========================================
// 4. HISTORIAL MÉDICO (CIFRADO CÉSAR +5)
// ==========================================

app.get('/api/historial-medico', async (req, res) => {
  const email = resolverEmail(req);
  if (!email) return res.json({ historial: [] });

  let historialCifrado = [];

  try {
    const db = getDB();
    const userDb = await db.collection('usuarios').findOne({ $or: [{ email }, { correo: email }] });
    historialCifrado = userDb?.historial_medico || [];
  } catch (_) {
    historialCifrado = [];
  }

  if (typeof historialCifrado === 'string') {
    try {
      historialCifrado = JSON.parse(historialCifrado);
    } catch (_) {
      historialCifrado = [];
    }
  }

  const historialDescifrado = Array.isArray(historialCifrado)
    ? historialCifrado.map((registro) => {
        const reg = { ...registro };
        if (reg.diagnostico) reg.diagnostico = descifrarCesar(reg.diagnostico);
        if (reg.notas) reg.notas = descifrarCesar(reg.notas);
        return reg;
      })
    : [];

  return res.json({ historial: historialDescifrado });
});

app.post('/api/historial-medico', async (req, res) => {
  const { titulo, diagnostico, notas } = req.body || {};
  if (!titulo || !diagnostico) {
    return res.status(422).json({ mensaje: 'titulo y diagnostico son obligatorios.' });
  }

  const email = resolverEmail(req);
  const nuevoRegistro = {
    id: crypto.randomBytes(8).toString('hex'),
    fecha: new Date().toISOString(),
    titulo: String(titulo),
    diagnostico: cifrarCesar(String(diagnostico)),
    notas: cifrarCesar(notas ? String(notas) : '')
  };

  try {
    const db = getDB();
    const userDb = email
      ? await db.collection('usuarios').findOne({ $or: [{ email }, { correo: email }] })
      : null;

    if (userDb) {
      let historialActual = userDb.historial_medico || [];
      if (typeof historialActual === 'string') {
        historialActual = JSON.parse(historialActual) || [];
      }
      historialActual.push(nuevoRegistro);

      await db.collection('usuarios').updateOne(
        { _id: userDb._id },
        { $set: { historial_medico: historialActual } }
      );
    }
  } catch (_) {}

  return res.json({
    mensaje: 'Registro médico cifrado y guardado en MongoDB Atlas',
    registro: nuevoRegistro
  });
});

// ==========================================
// 5. MEDICIONES DE SALUD (FILTRADAS POR CUENTA)
// ==========================================

app.get('/api/mediciones', async (req, res) => {
  try {
    const email = resolverEmail(req);
    const db = getDB();
    const filtro = email ? { user_email: email } : {};

    const docs = await db.collection('mediciones').find(filtro).toArray();
    const mediciones = docs.map((item) => {
      const id = String(item._id || item.id || '');
      return { ...item, id, _id: id };
    });

    return res.status(200).json({ status: 'success', data: mediciones });
  } catch (error) {
    return res.status(200).json({ status: 'error', message: error.message, data: [] });
  }
});

app.post('/api/mediciones', async (req, res) => {
  try {
    const { tipo_medicion, valor, unidad, notas, fecha_hora } = req.body || {};
    if (!tipo_medicion || !valor || !unidad) {
      return res.status(422).json({ status: 'error', message: 'tipo_medicion, valor y unidad son obligatorios.' });
    }

    const email = resolverEmail(req, '');
    const now = ahoraDateTime();

    const data = {
      user_email: email || null,
      tipo_medicion: String(tipo_medicion),
      valor: String(valor),
      unidad: String(unidad),
      notas: notas || 'Sin notas',
      fecha_hora: fecha_hora || now,
      created_at: now,
      updated_at: now
    };

    const db = getDB();
    const result = await db.collection('mediciones').insertOne(data);
    const stringId = String(result.insertedId);

    return res.status(201).json({
      status: 'success',
      message: 'Medición registrada correctamente',
      data: { ...data, id: stringId, _id: stringId }
    });
  } catch (error) {
    return res.status(500).json({
      status: 'error',
      message: 'Error al guardar la medición: ' + error.message
    });
  }
});

app.delete('/api/mediciones/:id', async (req, res) => {
  try {
    const { id } = req.params;
    const db = getDB();
    const result = await db.collection('mediciones').deleteOne(filtroIdMongo(id));

    return res.status(200).json({
      status: 'success',
      message: 'Medición eliminada correctamente',
      deleted_count: result.deletedCount
    });
  } catch (error) {
    return res.status(500).json({
      status: 'error',
      message: 'Error al eliminar la medición: ' + error.message
    });
  }
});

// ==========================================
// 6. EVENTOS Y CITAS (AVISO ÚNICAMENTE 24 HRS ANTES)
// ==========================================

app.get('/api/eventos', async (req, res) => {
  try {
    const email = resolverEmail(req);
    const db = getDB();
    await sincronizarTodasLasNotificaciones(db);

    const filtro = email ? { usuario_id: email } : {};
    const docs = await db.collection('eventos').find(filtro).sort({ fecha_cita: 1, hora_cita: 1 }).toArray();
    const eventos = docs.map((item) => {
      const id = String(item._id || item.id || '');
      return { ...item, id, _id: id };
    });
    return res.json(eventos);
  } catch (_) {
    return res.json([]);
  }
});

app.post('/api/eventos', async (req, res) => {
  try {
    const {
      titulo,
      descripcion,
      tipo,
      fecha_cita,
      hora_cita,
      ubicacion,
      maps_url
    } = req.body || {};

    if (!titulo || !tipo || !fecha_cita) {
      return res.status(422).json({
        mensaje: 'Título, tipo y fecha de la cita son obligatorios.'
      });
    }

    const email = resolverEmail(req);
    const fechaIsoCompleta = hora_cita ? `${fecha_cita}T${hora_cita}:00` : `${fecha_cita}T09:00:00`;
    const ubiLimpia = ubicacion ? String(ubicacion).trim() : '';
    const linkLimpio = maps_url ? String(maps_url).trim() : '';
    const urlMapsFinal =
      linkLimpio && linkLimpio.startsWith('http')
        ? linkLimpio
        : ubiLimpia
          ? `https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(ubiLimpia)}`
          : '';

    const nuevoEvento = {
      id: crypto.randomBytes(8).toString('hex'),
      usuario_id: String(email),
      titulo: String(titulo).trim(),
      descripcion: descripcion ? String(descripcion).trim() : '',
      tipo: String(tipo),
      fecha_cita: String(fecha_cita),
      hora_cita: hora_cita ? String(hora_cita) : '',
      ubicacion: ubiLimpia,
      maps_url: urlMapsFinal,
      estado: 'pendiente',
      fecha: fechaIsoCompleta,
      created_at: new Date().toISOString()
    };

    const db = getDB();
    await db.collection('eventos').insertOne({ ...nuevoEvento });
    await sincronizarTodasLasNotificaciones(db);

    return res.status(201).json({
      mensaje: 'Cita médica guardada exitosamente.',
      evento: nuevoEvento
    });
  } catch (error) {
    return res.status(500).json({ mensaje: 'Error al guardar evento', error: error.message });
  }
});

app.delete('/api/eventos/:id', async (req, res) => {
  try {
    const { id } = req.params;
    const db = getDB();
    const resultado = await db.collection('eventos').deleteOne(filtroIdMongo(id));

    if (resultado.deletedCount === 0) {
      return res.status(404).json({ mensaje: 'No se encontró la cita médica para eliminar.' });
    }

    return res.json({ mensaje: 'Cita médica eliminada exitosamente' });
  } catch (error) {
    return res.status(500).json({ mensaje: 'Error al eliminar el evento', error: error.message });
  }
});

// ==========================================
// 7. NOTIFICACIONES (SINCRONIZACIÓN EXACTA)
// ==========================================

async function sincronizarTodasLasNotificaciones(db) {
  try {
    const { ahora, diaHoy, hoyStr, minutosAhora } = obtenerTiempoMexico();

    const medicamentos = await db.collection('medicamentos').find({}).toArray();
    for (const med of medicamentos) {
      const diasNorm = normalizarDias(med.dias);

      if (diasNorm.length > 0 && !diasNorm.includes('todos') && !diasNorm.includes('diario')) {
        if (!diasNorm.includes(diaHoy)) continue;
      }

      const fechaInicio = med.fecha_inicio ? String(med.fecha_inicio).slice(0, 10) : null;
      const fechaFin = med.fecha_fin ? String(med.fecha_fin).slice(0, 10) : null;
      if (fechaInicio && hoyStr < fechaInicio) continue;
      if (fechaFin && hoyStr > fechaFin) continue;

      let listaHoras = [];
      if (Array.isArray(med.horas) && med.horas.length) listaHoras = med.horas;
      else if (Array.isArray(med.horarios) && med.horarios.length) listaHoras = med.horarios;
      else if (typeof med.horas === 'string' && med.horas.trim()) listaHoras = med.horas.split(',');
      else if (typeof med.horarios === 'string' && med.horarios.trim()) listaHoras = med.horarios.split(',');
      else if (med.hora) listaHoras = [String(med.hora)];

      const medId = String(med.id || med._id || med.nombre || '');
      const historial = med.tomas_historial && typeof med.tomas_historial === 'object' ? med.tomas_historial : {};
      const tomadasEnDoc = Array.isArray(historial[hoyStr]) ? historial[hoyStr] : [];

      for (const rawHora of listaHoras) {
        const match = String(rawHora).match(/(\d{1,2}):(\d{2})/);
        if (!match) continue;

        const h = Number(match[1]);
        const m = Number(match[2]);
        const horaStr = `${String(h).padStart(2, '0')}:${String(m).padStart(2, '0')}`;
        const dif = minutosAhora - (h * 60 + m);

        if (tomadasEnDoc.includes(horaStr)) continue;

        const yaTomado = await db.collection('tomas_medicamentos').findOne({
          medicamento_id: medId,
          fecha: hoyStr,
          hora: horaStr,
          tomado: true
        });
        if (yaTomado) continue;

        if (dif === 0 || dif === 1) {
          const keyUnica = `med_${medId}_${hoyStr}_${horaStr}`;
          const yaExiste = await db.collection('notificaciones').findOne({ recordatorio_key: keyUnica });
          if (!yaExiste) {
            await db.collection('notificaciones').insertOne({
              id: crypto.randomBytes(8).toString('hex'),
              recordatorio_key: keyUnica,
              modulo: 'medicamentos',
              user_email: med.usuario_id || med.user_email || '',
              titulo: `Es hora de tomar ${med.nombre}`,
              mensaje: `Dosis: ${med.dosis || 'según indicación'} — Horario: ${horaStr} hrs.`,
              tipo: 'alerta',
              leida: false,
              eliminada: false,
              fecha: new Date().toISOString()
            });
          }
        }
      }
    }

    const eventos = await db.collection('eventos').find({}).toArray();
    for (const ev of eventos) {
      const fechaCita = ev.fecha_cita || (ev.fecha ? String(ev.fecha).slice(0, 10) : '');
      if (!fechaCita || !/^\d{4}-\d{2}-\d{2}$/.test(fechaCita)) continue;

      const horaRaw = String(ev.hora_cita || ev.hora || '').trim();
      if (!/^\d{1,2}:\d{2}/.test(horaRaw)) continue;

      const [anioC, mesC, diaC] = fechaCita.split('-').map(Number);
      const [horaC, minC] = horaRaw.split(':').map(Number);
      const horaCitaStr = `${String(horaC).padStart(2, '0')}:${String(minC).padStart(2, '0')}`;

      const fechaHoraCita = new Date(anioC, mesC - 1, diaC, horaC, minC, 0);
      const difMinutosRestantes = Math.floor((fechaHoraCita.getTime() - ahora.getTime()) / 60000);
      const evId = String(ev.id || ev._id || '');

      if (difMinutosRestantes <= 1440 && difMinutosRestantes >= 1439) {
        const keyUnica = `cita_24h_${evId}_${fechaCita}_${horaCitaStr}`;
        const yaExiste = await db.collection('notificaciones').findOne({ recordatorio_key: keyUnica });
        if (!yaExiste) {
          await db.collection('notificaciones').insertOne({
            id: crypto.randomBytes(8).toString('hex'),
            recordatorio_key: keyUnica,
            modulo: 'citas',
            user_email: ev.usuario_id || '',
            titulo: `Aviso de Cita (en 24 hrs): ${ev.titulo}`,
            mensaje: `Mañana a las ${horaCitaStr} hrs${ev.ubicacion ? ` en ${ev.ubicacion}` : ''}.`,
            ubicacion: ev.ubicacion || '',
            tipo: 'recordatorio',
            leida: false,
            eliminada: false,
            fecha: new Date().toISOString()
          });
        }
      }

      if (difMinutosRestantes <= 0 && difMinutosRestantes >= -1) {
        const keyUnica = `cita_hoy_${evId}_${fechaCita}_${horaCitaStr}`;
        const yaExiste = await db.collection('notificaciones').findOne({ recordatorio_key: keyUnica });
        if (!yaExiste) {
          await db.collection('notificaciones').insertOne({
            id: crypto.randomBytes(8).toString('hex'),
            recordatorio_key: keyUnica,
            modulo: 'citas',
            user_email: ev.usuario_id || '',
            titulo: `Es hora de tu cita: ${ev.titulo}`,
            mensaje: `Cita programada hoy a las ${horaCitaStr} hrs${ev.ubicacion ? ` en ${ev.ubicacion}` : ''}.`,
            ubicacion: ev.ubicacion || '',
            tipo: 'alerta',
            leida: false,
            eliminada: false,
            fecha: new Date().toISOString()
          });
        }
      }
    }
  } catch (err) {
    console.error('Error sincronizando notificaciones:', err.message);
  }
}

app.get('/api/notificaciones', async (req, res) => {
  try {
    const email = resolverEmail(req);
    const db = getDB();
    await sincronizarTodasLasNotificaciones(db);

    const filtro = {
      eliminada: { $ne: true },
      ...(email ? { $or: [{ user_email: email }, { user_email: '' }, { user_email: { $exists: false } }] } : {})
    };

    const docs = await db
      .collection('notificaciones')
      .find(filtro)
      .sort({ fecha: -1, _id: -1 })
      .limit(50)
      .toArray();

    const vistas = new Set();
    const notificaciones = [];

    for (const item of docs) {
      const clave = item.recordatorio_key || `${item.titulo}_${item.mensaje}`;
      if (!vistas.has(clave)) {
        vistas.add(clave);
        const id = String(item.id || item._id || '');
        notificaciones.push({ ...item, id, _id: id });
      }
    }

    return res.json(notificaciones);
  } catch (_) {
    return res.json([]);
  }
});

app.post('/api/notificaciones', async (req, res) => {
  try {
    const email = resolverEmail(req);
    const { titulo, mensaje, tipo, modulo, recordatorio_key, ubicacion } = req.body || {};
    if (!titulo) {
      return res.status(422).json({ mensaje: 'El título es obligatorio.' });
    }

    const db = getDB();
    const hoyStr = fechaHoyMexico();
    const tituloStr = String(titulo).trim();
    const mensajeStr = mensaje ? String(mensaje).trim() : '';

    if (recordatorio_key) {
      const existente = await db.collection('notificaciones').findOne({ recordatorio_key });
      if (existente) {
        const idExistente = String(existente.id || existente._id || '');
        return res.json({ ...existente, id: idExistente, _id: idExistente });
      }
    }

    const nueva = {
      id: crypto.randomBytes(8).toString('hex'),
      recordatorio_key: recordatorio_key || `manual_${hoyStr}_${Date.now()}`,
      modulo: modulo || 'general',
      user_email: email || '',
      titulo: tituloStr,
      mensaje: mensajeStr,
      ubicacion: ubicacion ? String(ubicacion) : '',
      tipo: tipo || 'recordatorio',
      leida: false,
      eliminada: false,
      fecha: new Date().toISOString()
    };

    await db.collection('notificaciones').insertOne({ ...nueva });
    return res.status(201).json(nueva);
  } catch (error) {
    return res.status(500).json({ mensaje: 'Error al guardar notificación', error: error.message });
  }
});

app.put('/api/notificaciones/leer-todas', async (req, res) => {
  try {
    const db = getDB();
    await db.collection('notificaciones').updateMany(
      { eliminada: { $ne: true } },
      { $set: { leida: true } }
    );
    return res.json({ mensaje: 'Notificaciones marcadas como leídas.' });
  } catch (error) {
    return res.status(500).json({ mensaje: 'Error al actualizar notificaciones', error: error.message });
  }
});

app.put('/api/notificaciones/:id/leer', async (req, res) => {
  try {
    const { id } = req.params;
    const db = getDB();
    await db.collection('notificaciones').updateMany(filtroIdMongo(id), { $set: { leida: true } });
    return res.json({ mensaje: 'Notificación marcada como leída.' });
  } catch (error) {
    return res.status(500).json({ mensaje: 'Error al marcar notificación', error: error.message });
  }
});

app.delete('/api/notificaciones/:id', async (req, res) => {
  try {
    const { id } = req.params;
    const db = getDB();

    const doc = await db.collection('notificaciones').findOne(filtroIdMongo(id));
    const condiciones = [filtroIdMongo(id)];
    if (doc && doc.recordatorio_key) {
      condiciones.push({ recordatorio_key: doc.recordatorio_key });
    }

    await db.collection('notificaciones').updateMany(
      { $or: condiciones },
      { $set: { eliminada: true, leida: true, fecha_eliminacion: new Date().toISOString() } }
    );

    return res.json({ mensaje: 'Notificación eliminada definitivamente.' });
  } catch (error) {
    return res.status(500).json({ mensaje: 'Error al eliminar notificación', error: error.message });
  }
});

// ==========================================
// 8. CONTACTOS DE EMERGENCIA (SIN MOCKS)
// ==========================================

app.get('/api/contactos', async (req, res) => {
  const email = resolverEmail(req);
  if (!email) return res.json([]);

  let contactos = [];

  try {
    const db = getDB();
    const userDb = await db.collection('usuarios').findOne({ $or: [{ email }, { correo: email }] });
    contactos = userDb?.contactos_emergencia || [];
  } catch (_) {
    contactos = [];
  }

  if (typeof contactos === 'string') {
    try {
      contactos = JSON.parse(contactos);
    } catch (_) {
      contactos = [];
    }
  }

  return res.json(Array.isArray(contactos) ? contactos : []);
});

app.post('/api/contactos', async (req, res) => {
  const { nombre, relacion, telefono } = req.body || {};
  if (!nombre || !relacion || !telefono) {
    return res.status(422).json({ mensaje: 'nombre, relacion y telefono son obligatorios.' });
  }

  const email = resolverEmail(req);
  const nuevoContacto = {
    id: crypto.randomBytes(8).toString('hex'),
    nombre: String(nombre).trim(),
    relacion: String(relacion).trim(),
    telefono: String(telefono).trim()
  };

  try {
    const db = getDB();
    const userDb = email
      ? await db.collection('usuarios').findOne({ $or: [{ email }, { correo: email }] })
      : null;
    if (userDb) {
      const actuales = Array.isArray(userDb.contactos_emergencia) ? userDb.contactos_emergencia : [];
      actuales.push(nuevoContacto);
      await db.collection('usuarios').updateOne(
        { _id: userDb._id },
        { $set: { contactos_emergencia: actuales } }
      );
    }
  } catch (_) {}

  return res.status(201).json({
    mensaje: 'Contacto de emergencia guardado',
    contacto: nuevoContacto
  });
});

app.put('/api/contactos/:id', async (req, res) => {
  const { nombre, relacion, telefono } = req.body || {};
  if (!nombre || !relacion || !telefono) {
    return res.status(422).json({ mensaje: 'nombre, relacion y telefono son obligatorios.' });
  }

  const email = resolverEmail(req);
  const { id } = req.params;

  try {
    const db = getDB();
    const userDb = email
      ? await db.collection('usuarios').findOne({ $or: [{ email }, { correo: email }] })
      : null;
    if (userDb && Array.isArray(userDb.contactos_emergencia)) {
      const actualizados = userDb.contactos_emergencia.map((c) => {
        if (String(c.id || '') === id || String(c._id || '') === id) {
          return { ...c, nombre: String(nombre), relacion: String(relacion), telefono: String(telefono) };
        }
        return c;
      });
      await db.collection('usuarios').updateOne(
        { _id: userDb._id },
        { $set: { contactos_emergencia: actualizados } }
      );
    }
  } catch (_) {}

  return res.json({ mensaje: 'Contacto actualizado con éxito' });
});

app.delete('/api/contactos/:id', async (req, res) => {
  const email = resolverEmail(req);
  const { id } = req.params;

  try {
    const db = getDB();
    const userDb = email
      ? await db.collection('usuarios').findOne({ $or: [{ email }, { correo: email }] })
      : null;
    if (userDb && Array.isArray(userDb.contactos_emergencia)) {
      const filtrados = userDb.contactos_emergencia.filter(
        (c) => String(c.id || '') !== id && String(c._id || '') !== id
      );
      await db.collection('usuarios').updateOne(
        { _id: userDb._id },
        { $set: { contactos_emergencia: filtrados } }
      );
    }
  } catch (_) {}

  return res.json({ mensaje: 'Contacto eliminado con éxito' });
});

// ==========================================
// 9. MEDICAMENTOS (FILTRADOS POR CUENTA + HISTORIAL REAL)
// ==========================================

app.get('/api/medicamentos', async (req, res) => {
  try {
    const email = resolverEmail(req);
    const db = getDB();
    const hoyStr = fechaHoyMexico();
    const filtro = email ? { user_email: email } : {};

    const [docs, todasLasTomas] = await Promise.all([
      db.collection('medicamentos').find(filtro).toArray(),
      db.collection('tomas_medicamentos').find({ tomado: true }).toArray()
    ]);

    const tomasPorMedYFecha = {};
    for (const t of todasLasTomas) {
      const mId = String(t.medicamento_id || '');
      const f = String(t.fecha || '').slice(0, 10);
      const h = t.hora ? formatearHoras([t.hora])[0] : '';
      if (!mId || !f || !h) continue;
      if (!tomasPorMedYFecha[mId]) tomasPorMedYFecha[mId] = {};
      if (!tomasPorMedYFecha[mId][f]) tomasPorMedYFecha[mId][f] = new Set();
      tomasPorMedYFecha[mId][f].add(h);
    }

    const medicamentos = docs.map((item) => {
      const id = String(item._id || item.id || '');
      const horas = Array.isArray(item.horas) ? formatearHoras(item.horas) : [];
      const diasLimpios = normalizarDias(item.dias);
      const fechaInicioEfectiva = item.fecha_inicio
        ? String(item.fecha_inicio).slice(0, 10)
        : item.created_at
          ? String(item.created_at).slice(0, 10)
          : hoyStr;

      const historial = item.tomas_historial && typeof item.tomas_historial === 'object'
        ? { ...item.tomas_historial }
        : {};

      const fechasMed = tomasPorMedYFecha[id] || {};
      for (const [fechaKey, setHoras] of Object.entries(fechasMed)) {
        const prev = new Set(
          Array.isArray(historial[fechaKey]) ? formatearHoras(historial[fechaKey]) : []
        );
        setHoras.forEach((h) => prev.add(h));
        historial[fechaKey] = [...prev];
      }

      const horasTomadas = Array.isArray(historial[hoyStr]) ? historial[hoyStr] : [];
      return {
        ...item,
        id,
        _id: id,
        horas,
        dias: diasLimpios,
        fecha_inicio: fechaInicioEfectiva,
        tomas_historial: historial,
        horas_tomadas_hoy: horasTomadas,
        tomado_hoy: horas.length > 0 && horasTomadas.length >= horas.length
      };
    });

    return res.status(200).json({ status: 'success', data: medicamentos });
  } catch (error) {
    return res.status(200).json({ status: 'error', message: error.message, data: [] });
  }
});

app.post('/api/medicamentos', async (req, res) => {
  try {
    const { nombre, dosis, unidad, instrucciones, frecuencia, dias, horas, fecha_inicio, fecha_fin } = req.body || {};
    if (!nombre || !dosis || !Array.isArray(horas)) {
      return res.status(422).json({ status: 'error', message: 'nombre, dosis y horas (array) son obligatorios.' });
    }

    const email = resolverEmail(req, '');
    const now = ahoraDateTime();
    const hoyStr = fechaHoyMexico();
    const horasLimpias = formatearHoras(horas);
    const diasLimpios = Array.isArray(dias) && dias.length > 0
      ? normalizarDias(dias)
      : ['lunes', 'martes', 'miércoles', 'jueves', 'viernes', 'sábado', 'domingo'];

    const data = {
      user_email: email || null,
      nombre: String(nombre),
      dosis: String(dosis),
      unidad: unidad || 'tableta(s)',
      instrucciones: instrucciones || 'Sin indicaciones',
      frecuencia: diasLimpios.length >= 7 ? 'Diario' : (frecuencia || 'Personalizado'),
      dias: diasLimpios,
      horas: horasLimpias,
      fecha_inicio: fecha_inicio ? String(fecha_inicio).slice(0, 10) : hoyStr,
      fecha_fin: fecha_fin ? String(fecha_fin).slice(0, 10) : null,
      tomas_historial: {},
      horas_tomadas_hoy: [],
      created_at: now,
      updated_at: now
    };

    const db = getDB();
    const result = await db.collection('medicamentos').insertOne(data);
    const stringId = String(result.insertedId);

    await sincronizarTodasLasNotificaciones(db);

    return res.status(201).json({
      status: 'success',
      message: 'Medicamento guardado correctamente',
      data: { ...data, id: stringId, _id: stringId, tomado_hoy: false }
    });
  } catch (error) {
    return res.status(500).json({
      status: 'error',
      message: 'Error al guardar el medicamento: ' + error.message
    });
  }
});

app.post('/api/medicamentos/:id/tomar', async (req, res) => {
  try {
    const rawId = String(req.params.id || '');
    const idLimpio = rawId.replace(/-\d{1,2}:\d{2}$/, '');
    const { hora, tomado = true, origen = 'sistema', fecha } = req.body || {};
    const db = getDB();

    const med = await db.collection('medicamentos').findOne(filtroIdMongo(idLimpio));
    if (!med) {
      return res.status(404).json({ status: 'error', message: 'Medicamento no encontrado' });
    }

    const medId = String(med._id || med.id || idLimpio);
    const hoyStr = fechaHoyMexico();
    const fechaObjetivo = fecha ? String(fecha).slice(0, 10) : hoyStr;
    const horaExtraidaDeId = rawId.match(/-(\d{1,2}:\d{2})$/)?.[1];
    const horaObjetivo = hora
      ? formatearHoras([hora])[0]
      : horaExtraidaDeId
        ? formatearHoras([horaExtraidaDeId])[0]
        : (med.horas?.[0] || '08:00');
    const estadoTomado = Boolean(tomado);

    await db.collection('tomas_medicamentos').updateOne(
      { medicamento_id: medId, fecha: fechaObjetivo, hora: horaObjetivo },
      {
        $set: {
          medicamento_id: medId,
          nombre_medicamento: med.nombre,
          fecha: fechaObjetivo,
          hora: horaObjetivo,
          tomado: estadoTomado,
          origen: String(origen),
          updated_at: new Date().toISOString()
        }
      },
      { upsert: true }
    );

    const historial = med.tomas_historial && typeof med.tomas_historial === 'object'
      ? { ...med.tomas_historial }
      : {};
    const setDia = new Set(
      Array.isArray(historial[fechaObjetivo]) ? formatearHoras(historial[fechaObjetivo]) : []
    );
    if (estadoTomado) setDia.add(horaObjetivo);
    else setDia.delete(horaObjetivo);
    historial[fechaObjetivo] = [...setDia];

    const horasTomadasHoy = Array.isArray(historial[hoyStr]) ? historial[hoyStr] : [];

    await db.collection('medicamentos').updateMany(filtroIdMongo(medId), {
      $set: {
        tomas_historial: historial,
        horas_tomadas_hoy: horasTomadasHoy
      }
    });

    if (estadoTomado) {
      const keyToma = `toma_${medId}_${fechaObjetivo}_${horaObjetivo}`;
      const yaNotificada = await db.collection('notificaciones').findOne({ recordatorio_key: keyToma });
      if (!yaNotificada) {
        await db.collection('notificaciones').insertOne({
          id: crypto.randomBytes(8).toString('hex'),
          recordatorio_key: keyToma,
          modulo: 'medicamentos',
          user_email: med.user_email || '',
          titulo: `Medicamento tomado: ${med.nombre}`,
          mensaje: `Se registró la toma de ${med.dosis} ${med.unidad || ''} (${horaObjetivo} hrs) desde ${origen}.`,
          tipo: 'recordatorio',
          leida: false,
          eliminada: false,
          fecha: new Date().toISOString()
        });
      }
    }

    return res.json({
      status: 'success',
      medicamento_id: medId,
      fecha: fechaObjetivo,
      hora: horaObjetivo,
      tomado: estadoTomado,
      tomas_historial: historial,
      horas_tomadas_hoy: horasTomadasHoy
    });
  } catch (error) {
    return res.status(500).json({ status: 'error', message: error.message });
  }
});

app.get('/api/medicamentos/tomas-hoy', async (req, res) => {
  try {
    const db = getDB();
    const hoyStr = fechaHoyMexico();
    const tomas = await db.collection('tomas_medicamentos').find({ fecha: hoyStr, tomado: true }).toArray();
    return res.json({ status: 'success', fecha: hoyStr, data: tomas });
  } catch (error) {
    return res.json({ status: 'error', data: [] });
  }
});

app.put('/api/medicamentos/:id', async (req, res) => {
  try {
    const { id } = req.params;
    const { nombre, dosis, unidad, instrucciones, frecuencia, dias, horas, fecha_inicio, fecha_fin } = req.body || {};

    const updates = { updated_at: ahoraDateTime() };
    if (nombre !== undefined) updates.nombre = String(nombre);
    if (dosis !== undefined) updates.dosis = String(dosis);
    if (unidad !== undefined) updates.unidad = unidad;
    if (instrucciones !== undefined) updates.instrucciones = instrucciones;
    if (Array.isArray(dias)) {
      const diasLimpios = normalizarDias(dias);
      updates.dias = diasLimpios;
      updates.frecuencia = diasLimpios.length >= 7 ? 'Diario' : (frecuencia || 'Personalizado');
    } else if (frecuencia !== undefined) {
      updates.frecuencia = frecuencia;
    }
    if (Array.isArray(horas)) updates.horas = formatearHoras(horas);
    if (fecha_inicio !== undefined) updates.fecha_inicio = fecha_inicio ? String(fecha_inicio).slice(0, 10) : null;
    if (fecha_fin !== undefined) updates.fecha_fin = fecha_fin ? String(fecha_fin).slice(0, 10) : null;

    const db = getDB();
    await db.collection('medicamentos').updateOne(filtroIdMongo(id), { $set: updates });
    await sincronizarTodasLasNotificaciones(db);

    const item = await db.collection('medicamentos').findOne(filtroIdMongo(id));
    let respuestaItem;
    if (item) {
      const stringId = String(item._id || item.id || id);
      respuestaItem = { ...item, id: stringId, _id: stringId };
    } else {
      respuestaItem = { id: String(id), _id: String(id), ...updates };
    }

    return res.status(200).json({
      status: 'success',
      message: 'Medicamento actualizado correctamente',
      data: respuestaItem
    });
  } catch (error) {
    return res.status(500).json({
      status: 'error',
      message: 'Error al actualizar el medicamento: ' + error.message
    });
  }
});

app.delete('/api/medicamentos/:id', async (req, res) => {
  try {
    const { id } = req.params;
    const db = getDB();
    const result = await db.collection('medicamentos').deleteOne(filtroIdMongo(id));

    return res.status(200).json({
      status: 'success',
      message: 'Medicamento eliminado correctamente',
      deleted_count: result.deletedCount
    });
  } catch (error) {
    return res.status(500).json({
      status: 'error',
      message: 'Error al eliminar el medicamento: ' + error.message
    });
  }
});

// ==========================================
// 10. CHAT MÉDICO EN VIVO
// ==========================================

app.get('/api/chat/contactos', async (req, res) => {
  try {
    const emailActual = resolverEmail(req);
    const db = getDB();
    const usuarios = await db.collection('usuarios').find({}, { projection: { password: 0, contrasena: 0 } }).toArray();

    const contactosValidos = usuarios.filter((u) => {
      const e = String(u.email || u.correo || '').trim().toLowerCase();
      return e !== '' && e !== emailActual;
    });

    return res.json(contactosValidos);
  } catch (_) {
    return res.json([]);
  }
});

app.get('/api/chat/conversacion/:receptorEmail', async (req, res) => {
  try {
    const emailActual = resolverEmail(req);
    const receptorEmailLower = String(req.params.receptorEmail || '').trim().toLowerCase();
    const db = getDB();

    const mensajes = await db.collection('mensajes_chat').find({}).toArray();

    const conversacion = mensajes.filter((msg) => {
      const remitente = String(msg.remitente_email || '').trim().toLowerCase();
      const receptor = String(msg.receptor_email || '').trim().toLowerCase();
      return (
        (remitente === emailActual && receptor === receptorEmailLower) ||
        (remitente === receptorEmailLower && receptor === emailActual)
      );
    });

    return res.json(conversacion);
  } catch (_) {
    return res.json([]);
  }
});

app.post('/api/chat/enviar', async (req, res) => {
  try {
    const { receptor_email, mensaje } = req.body || {};
    if (!receptor_email || !mensaje) {
      return res.status(422).json({ mensaje: 'receptor_email y mensaje son obligatorios.' });
    }

    const emailActual = resolverEmail(req);
    const receptorLower = String(receptor_email).trim().toLowerCase();
    const db = getDB();

    const receptorDb = await db.collection('usuarios').findOne({ $or: [{ email: receptorLower }, { correo: receptorLower }] });
    if (!receptorDb) {
      return res.status(422).json({
        mensaje: 'El usuario destinatario ya no cuenta con cuenta activa en el sistema.'
      });
    }

    const remitenteDb = await db.collection('usuarios').findOne({ $or: [{ email: emailActual }, { correo: emailActual }] });
    const nombreActual = remitenteDb?.nombre || remitenteDb?.name || req.body.remitente || 'Usuario';

    const nuevoMensaje = {
      id: crypto.randomBytes(8).toString('hex'),
      remitente_email: emailActual,
      receptor_email: receptorLower,
      remitente: nombreActual,
      mensaje: String(mensaje),
      fecha: new Date().toISOString()
    };

    await db.collection('mensajes_chat').insertOne({ ...nuevoMensaje });

    return res.json({
      mensaje: 'Mensaje enviado exitosamente',
      datos: nuevoMensaje
    });
  } catch (error) {
    return res.status(500).json({ mensaje: 'Error al enviar mensaje', error: error.message });
  }
});

// ==========================================
// 11. ARCHIVOS MÉDICOS (FILTRADOS POR CUENTA)
// ==========================================

app.get('/api/archivos', async (req, res) => {
  try {
    const email = resolverEmail(req);
    const db = getDB();
    const filtro = email ? { user_email: email } : {};

    const docs = await db
      .collection('archivos_medicos')
      .find(filtro)
      .sort({ created_at: -1 })
      .toArray();

    const archivos = docs.map((item) => {
      const id = String(item._id || item.id || '');
      return { ...item, id, _id: id };
    });

    return res.json(archivos);
  } catch (error) {
    return res.status(500).json({ mensaje: 'Error al obtener archivos médicos', error: error.message });
  }
});

app.post('/api/archivos', async (req, res) => {
  try {
    const email = resolverEmail(req);
    const { nombre, usuario, tipo, mime_type, tamano, contenido_base64 } = req.body || {};

    if (!nombre || !usuario || !contenido_base64) {
      return res.status(422).json({
        mensaje: 'El nombre del archivo, el paciente y el contenido son obligatorios.'
      });
    }

    const nuevoArchivo = {
      id: crypto.randomBytes(8).toString('hex'),
      user_email: email,
      nombre: String(nombre).trim(),
      usuario: String(usuario).trim(),
      tipo: String(tipo || 'PDF').toUpperCase(),
      mime_type: mime_type || 'application/pdf',
      tamano: tamano || '0 KB',
      fecha: new Date().toISOString().slice(0, 10),
      contenido_base64,
      created_at: new Date().toISOString()
    };

    const db = getDB();
    await db.collection('archivos_medicos').insertOne({ ...nuevoArchivo });

    return res.status(201).json({
      mensaje: 'Archivo médico guardado exitosamente',
      archivo: nuevoArchivo
    });
  } catch (error) {
    return res.status(500).json({ mensaje: 'Error al guardar archivo médico', error: error.message });
  }
});

app.delete('/api/archivos/:id', async (req, res) => {
  try {
    const { id } = req.params;
    const db = getDB();

    await db.collection('archivos_medicos').deleteOne(filtroIdMongo(id));
    return res.json({ mensaje: 'Archivo médico eliminado exitosamente' });
  } catch (error) {
    return res.status(500).json({ mensaje: 'Error al eliminar archivo médico', error: error.message });
  }
});

// ==========================================
// 2.6 RESUMEN DE CUENTA PARA CONFIGURACIÓN DE PERFIL
// ==========================================

app.get('/api/perfil/resumen', async (req, res) => {
  try {
    const email = resolverEmail(req);
    const db = getDB();

    const usuario = email
      ? await db.collection('usuarios').findOne(
          { $or: [{ email }, { correo: email }] },
          { projection: { password: 0, contrasena: 0 } }
        )
      : null;

    const [pacientes, eventos, medicamentos, mediciones] = await Promise.all([
      db.collection('pacientes').countDocuments(email ? { cuidador_email: email } : {}),
      db.collection('eventos').countDocuments(email ? { usuario_id: email } : {}),
      db.collection('medicamentos').countDocuments(email ? { user_email: email } : {}),
      db.collection('mediciones').countDocuments(email ? { user_email: email } : {})
    ]);

    const contactos = Array.isArray(usuario?.contactos_emergencia)
      ? usuario.contactos_emergencia.length
      : 0;

    return res.json({
      usuario: usuario
        ? {
            ...usuario,
            id: String(usuario.id || usuario._id || email),
            rol: usuario.rol && usuario.rol !== 'administrador' ? usuario.rol : 'cuidador'
          }
        : null,
      metricas: {
        pacientes,
        contactos,
        medicamentos,
        eventos,
        mediciones
      }
    });
  } catch (error) {
    return res.status(500).json({ mensaje: 'Error al obtener resumen de cuenta', error: error.message });
  }
});

// ==========================================
// 12. APIS EXCLUSIVAS PARA SMARTWATCH (WEAR OS)
// ==========================================

// A. VINCULACIÓN RÁPIDA DEL RELOJ MEDIANTE CÓDIGO DE 6 DÍGITOS
app.post('/api/smartwatch/generar-codigo', async (req, res) => {
  try {
    const email = resolverEmail(req);
    if (!email) {
      return res.status(422).json({ mensaje: 'Se requiere x-user-email para generar código de vinculación.' });
    }

    const codigo = String(Math.floor(100000 + Math.random() * 900000));
    const expira = new Date(Date.now() + 10 * 60 * 1000).toISOString(); // 10 min

    const db = getDB();
    await db.collection('vinculacion_reloj').updateOne(
      { user_email: email },
      {
        $set: {
          user_email: email,
          codigo,
          expira_en: expira,
          vinculado: false,
          created_at: new Date().toISOString()
        }
      },
      { upsert: true }
    );

    return res.json({ status: 'success', codigo, expira_en: expira });
  } catch (error) {
    return res.status(500).json({ status: 'error', mensaje: error.message });
  }
});

app.post('/api/smartwatch/vincular', async (req, res) => {
  try {
    const { codigo, modelo_reloj = 'Galaxy Watch Wear OS' } = req.body || {};
    if (!codigo) {
      return res.status(422).json({ status: 'error', mensaje: 'Ingresa el código de 6 dígitos.' });
    }

    const db = getDB();
    const registro = await db.collection('vinculacion_reloj').findOne({
      codigo: String(codigo).trim()
    });

    if (!registro) {
      return res.status(404).json({ status: 'error', mensaje: 'Código inválido o no encontrado.' });
    }

    const email = registro.user_email;
    const tokenReloj = crypto.randomBytes(24).toString('hex');

    await db.collection('vinculacion_reloj').updateOne(
      { _id: registro._id },
      {
        $set: {
          vinculado: true,
          modelo_reloj: String(modelo_reloj),
          token_reloj: tokenReloj,
          ultima_conexion: new Date().toISOString()
        }
      }
    );

    const paciente = await db.collection('pacientes').findOne({ cuidador_email: email });

    return res.json({
      status: 'success',
      mensaje: 'Smartwatch vinculado correctamente',
      token_reloj: tokenReloj,
      user_email: email,
      paciente_nombre: paciente?.nombre || 'Paciente Pulso'
    });
  } catch (error) {
    return res.status(500).json({ status: 'error', mensaje: error.message });
  }
});

// B. TELEMETRÍA CONTINUA DEL RELOJ (BPM, SPO2, TEMPERATURA, PASOS, BATERÍA)
app.post('/api/smartwatch/telemetria', async (req, res) => {
  try {
    const email = resolverEmail(req);
    const body = req.body || {};

    const bpm = body.bpm ?? body.heart_rate ?? body.frecuencia_cardiaca;
    const spo2 = body.spo2 ?? body.oxygen ?? body.oxigeno;
    const temperatura = body.temperatura ?? body.temp;
    const pasos = body.pasos ?? body.steps;
    const bateria = body.bateria ?? body.battery;
    const modelo_reloj = body.modelo_reloj || 'Galaxy Watch Wear OS';

    if (!email) {
      return res.status(422).json({ status: 'error', mensaje: 'Falta x-user-email del paciente/cuidador.' });
    }

    const db = getDB();
    const now = ahoraDateTime();
    const lecturasInsertadas = [];

    // Mantener activo el vínculo del reloj en cada sincronización
    await db.collection('vinculacion_reloj').updateOne(
      { user_email: email },
      {
        $set: {
          user_email: email,
          vinculado: true,
          modelo_reloj: String(modelo_reloj),
          ultima_conexion: new Date().toISOString(),
          ...(bateria !== undefined && bateria !== null ? { bateria: Number(bateria) } : {})
        }
      },
      { upsert: true }
    );

    if (bpm !== undefined && bpm !== null && Number(bpm) > 0) {
      lecturasInsertadas.push({
        user_email: email,
        tipo_medicion: 'Frecuencia cardíaca',
        valor: String(bpm),
        unidad: 'bpm',
        origen: String(modelo_reloj),
        notas: 'Lectura automática smartwatch',
        fecha_hora: now,
        created_at: now,
        updated_at: now
      });
    }

    if (spo2 !== undefined && spo2 !== null && Number(spo2) > 0) {
      lecturasInsertadas.push({
        user_email: email,
        tipo_medicion: 'Oxígeno en sangre',
        valor: String(spo2),
        unidad: '%',
        origen: String(modelo_reloj),
        notas: 'Lectura automática smartwatch',
        fecha_hora: now,
        created_at: now,
        updated_at: now
      });
    }

    if (temperatura !== undefined && temperatura !== null && Number(temperatura) > 0) {
      lecturasInsertadas.push({
        user_email: email,
        tipo_medicion: 'Temperatura',
        valor: Number(temperatura).toFixed(1),
        unidad: '°C',
        origen: String(modelo_reloj),
        notas: 'Lectura smartwatch',
        fecha_hora: now,
        created_at: now,
        updated_at: now
      });
    }

    if (pasos !== undefined && pasos !== null && Number(pasos) >= 0) {
      lecturasInsertadas.push({
        user_email: email,
        tipo_medicion: 'Pasos diarios',
        valor: String(pasos),
        unidad: 'pasos',
        origen: String(modelo_reloj),
        notas: 'Conteo diario smartwatch',
        fecha_hora: now,
        created_at: now,
        updated_at: now
      });
    }

    if (bateria !== undefined && bateria !== null && Number(bateria) >= 0) {
      lecturasInsertadas.push({
        user_email: email,
        tipo_medicion: 'Batería smartwatch',
        valor: String(bateria),
        unidad: '%',
        origen: String(modelo_reloj),
        notas: 'Estado de batería del reloj',
        fecha_hora: now,
        created_at: now,
        updated_at: now
      });
    }

    if (lecturasInsertadas.length > 0) {
      await db.collection('mediciones').insertMany(lecturasInsertadas);
    }

    // Alerta automática si ritmo cardíaco fuera de rango (< 45 o > 130 bpm)
    if (bpm && (Number(bpm) < 45 || Number(bpm) > 130)) {
      await db.collection('notificaciones').insertOne({
        id: crypto.randomBytes(8).toString('hex'),
        recordatorio_key: `bpm_anomalo_${email}_${Date.now()}`,
        modulo: 'emergencia',
        user_email: email,
        titulo: `Alerta de Ritmo Cardíaco: ${bpm} bpm`,
        mensaje: `El smartwatch detectó una frecuencia cardíaca fuera de rango (${bpm} bpm).`,
        tipo: 'alerta',
        leida: false,
        eliminada: false,
        fecha: new Date().toISOString()
      });
    }

    // Alerta automática si temperatura fuera de rango (>= 38.0 °C o < 35.0 °C)
    if (temperatura !== undefined && temperatura !== null && Number(temperatura) > 0) {
      const tempNum = Number(temperatura);
      if (tempNum >= 38.0 || tempNum < 35.0) {
        await db.collection('notificaciones').insertOne({
          id: crypto.randomBytes(8).toString('hex'),
          recordatorio_key: `temp_anomala_${email}_${Date.now()}`,
          modulo: 'emergencia',
          user_email: email,
          titulo: tempNum >= 38.0
            ? `Alerta de Fiebre: ${tempNum.toFixed(1)} °C`
            : `Alerta de Hipotermia: ${tempNum.toFixed(1)} °C`,
          mensaje: `Se registró una temperatura corporal fuera de rango (${tempNum.toFixed(1)} °C) desde el smartwatch.`,
          tipo: 'alerta',
          leida: false,
          eliminada: false,
          fecha: new Date().toISOString()
        });
      }
    }

    return res.status(201).json({
      status: 'success',
      mensaje: 'Telemetría sincronizada',
      registradas: lecturasInsertadas.length
    });
  } catch (error) {
    return res.status(500).json({ status: 'error', mensaje: error.message });
  }
});

// B.2 CONSULTAR HISTORIAL DE TEMPERATURA DEL SMARTWATCH
app.get('/api/smartwatch/temperatura', async (req, res) => {
  try {
    const email = resolverEmail(req);
    const db = getDB();
    const filtro = {
      tipo_medicion: 'Temperatura',
      ...(email ? { user_email: email } : {})
    };

    const docs = await db
      .collection('mediciones')
      .find(filtro)
      .sort({ fecha_hora: -1, _id: -1 })
      .limit(30)
      .toArray();

    return res.json({
      status: 'success',
      ultima: docs[0] || null,
      data: docs
    });
  } catch (error) {
    return res.status(500).json({ status: 'error', mensaje: error.message, data: [] });
  }
});

// B.3 REGISTRAR TEMPERATURA INDIVIDUAL DESDE EL SMARTWATCH
app.post('/api/smartwatch/temperatura', async (req, res) => {
  try {
    const email = resolverEmail(req);
    const {
      temperatura,
      valor,
      modelo_reloj = 'Galaxy Watch Wear OS',
      notas = 'Lectura de temperatura smartwatch'
    } = req.body || {};

    if (!email) {
      return res.status(422).json({ status: 'error', mensaje: 'Falta x-user-email del paciente/cuidador.' });
    }

    const tempRaw = temperatura !== undefined ? temperatura : valor;
    const tempNum = Number(tempRaw);

    if (tempRaw === undefined || tempRaw === null || Number.isNaN(tempNum) || tempNum <= 0) {
      return res.status(422).json({ status: 'error', mensaje: 'Debes enviar una temperatura válida en °C.' });
    }

    const db = getDB();
    const now = ahoraDateTime();
    const valorFormateado = tempNum.toFixed(1);

    const registro = {
      user_email: email,
      tipo_medicion: 'Temperatura',
      valor: valorFormateado,
      unidad: '°C',
      origen: String(modelo_reloj),
      notas: String(notas),
      fecha_hora: now,
      created_at: now,
      updated_at: now
    };

    const result = await db.collection('mediciones').insertOne(registro);

    // Alerta automática si hay fiebre (>= 38.0 °C) o hipotermia (< 35.0 °C)
    if (tempNum >= 38.0 || tempNum < 35.0) {
      await db.collection('notificaciones').insertOne({
        id: crypto.randomBytes(8).toString('hex'),
        recordatorio_key: `temp_anomala_${email}_${Date.now()}`,
        modulo: 'emergencia',
        user_email: email,
        titulo: tempNum >= 38.0
          ? `Alerta de Fiebre: ${valorFormateado} °C`
          : `Alerta de Hipotermia: ${valorFormateado} °C`,
        mensaje: `Se registró una temperatura corporal fuera de rango (${valorFormateado} °C) desde el smartwatch.`,
        tipo: 'alerta',
        leida: false,
        eliminada: false,
        fecha: new Date().toISOString()
      });
    }

    return res.status(201).json({
      status: 'success',
      mensaje: 'Temperatura registrada correctamente',
      data: {
        ...registro,
        id: String(result.insertedId),
        _id: String(result.insertedId)
      }
    });
  } catch (error) {
    return res.status(500).json({ status: 'error', mensaje: error.message });
  }
});

// C. ALERTA DE CAÍDA AUTOMÁTICA O BOTÓN SOS DESDE EL RELOJ
app.post('/api/smartwatch/emergencia', async (req, res) => {
  try {
    const email = resolverEmail(req);
    const {
      tipo_evento = 'SOS_MANUAL', // 'CAIDA_DETECTADA' | 'SOS_MANUAL'
      bpm = null,
      latitud = null,
      longitud = null
    } = req.body || {};

    if (!email) {
      return res.status(422).json({ status: 'error', mensaje: 'Se requiere x-user-email.' });
    }

    const db = getDB();
    const paciente = await db.collection('pacientes').findOne({ cuidador_email: email });
    const usuario = await db.collection('usuarios').findOne({ $or: [{ email }, { correo: email }] });

    const nombrePaciente = paciente?.nombre || 'Adulto mayor';
    const esCaida = String(tipo_evento).toUpperCase() === 'CAIDA_DETECTADA';
    const tituloAlerta = esCaida
      ? `¡CAÍDA DETECTADA! — ${nombrePaciente}`
      : `¡BOTÓN SOS ACTIVADO! — ${nombrePaciente}`;

    const linkMaps = latitud && longitud
      ? `https://maps.google.com/?q=${latitud},${longitud}`
      : '';

    const mensajeAlerta = `${tituloAlerta}.${bpm ? ` Ritmo cardíaco: ${bpm} bpm.` : ''}${
      linkMaps ? ` Ubicación GPS: ${linkMaps}` : ' Ubicación enviada al teléfono del cuidador.'
    }`;

    const alertaDoc = {
      id: crypto.randomBytes(8).toString('hex'),
      recordatorio_key: `sos_watch_${email}_${Date.now()}`,
      modulo: 'emergencia',
      user_email: email,
      tipo_evento: String(tipo_evento).toUpperCase(),
      titulo: tituloAlerta,
      mensaje: mensajeAlerta,
      bpm,
      latitud,
      longitud,
      maps_url: linkMaps,
      tipo: 'alerta',
      leida: false,
      eliminada: false,
      atendida: false,
      fecha: new Date().toISOString()
    };

    await db.collection('notificaciones').insertOne(alertaDoc);

    const contactos = Array.isArray(usuario?.contactos_emergencia) ? usuario.contactos_emergencia : [];
    if (paciente?.contacto_emergencia_telefono) {
      contactos.unshift({
        nombre: paciente.contacto_emergencia_nombre || 'Contacto Principal',
        relacion: paciente.contacto_emergencia_parentesco || 'Emergencia',
        telefono: paciente.contacto_emergencia_telefono
      });
    }

    return res.status(201).json({
      status: 'success',
      mensaje: 'Alerta de emergencia disparada',
      alerta: alertaDoc,
      contactos_emergencia: contactos
    });
  } catch (error) {
    return res.status(500).json({ status: 'error', mensaje: error.message });
  }
});

// D. RECORDATORIOS DE MEDICAMENTOS PARA LA PANTALLA DEL RELOJ (HOY)
app.get('/api/smartwatch/medicamentos-hoy', async (req, res) => {
  try {
    const email = resolverEmail(req);
    if (!email) return res.json({ status: 'success', data: [] });

    const db = getDB();
    const { diaHoy, hoyStr } = obtenerTiempoMexico();

    const meds = await db.collection('medicamentos').find({ user_email: email }).toArray();
    const agendaHoy = [];

    for (const med of meds) {
      const diasNorm = normalizarDias(med.dias);
      const aplicaHoy =
        diasNorm.length === 0 ||
        diasNorm.includes(diaHoy) ||
        diasNorm.includes('diario') ||
        diasNorm.includes('todos');

      if (!aplicaHoy) continue;

      const fechaInicio = med.fecha_inicio ? String(med.fecha_inicio).slice(0, 10) : null;
      const fechaFin = med.fecha_fin ? String(med.fecha_fin).slice(0, 10) : null;
      if (fechaInicio && hoyStr < fechaInicio) continue;
      if (fechaFin && hoyStr > fechaFin) continue;

      const medId = String(med._id || med.id || '');
      const horas = Array.isArray(med.horas) ? formatearHoras(med.horas) : [];
      const historial = med.tomas_historial && typeof med.tomas_historial === 'object' ? med.tomas_historial : {};
      const tomadasHoy = Array.isArray(historial[hoyStr]) ? historial[hoyStr] : [];

      for (const hora of horas) {
        agendaHoy.push({
          medicamento_id: medId,
          nombre: med.nombre,
          dosis: `${med.dosis} ${med.unidad || ''}`.trim(),
          instrucciones: med.instrucciones || '',
          hora,
          tomado: tomadasHoy.includes(hora)
        });
      }
    }

    agendaHoy.sort((a, b) => a.hora.localeCompare(b.hora));
    return res.json({ status: 'success', fecha: hoyStr, data: agendaHoy });
  } catch (error) {
    return res.status(500).json({ status: 'error', mensaje: error.message, data: [] });
  }
});

// E. MARCAR TOMA DESDE EL SMARTWATCH (SINCRONIZA CON WEB Y MÓVIL)
app.post('/api/smartwatch/medicamentos/:id/tomar', async (req, res) => {
  try {
    const rawId = String(req.params.id || '');
    const { hora, tomado = true } = req.body || {};
    const db = getDB();

    const med = await db.collection('medicamentos').findOne(filtroIdMongo(rawId));
    if (!med) {
      return res.status(404).json({ status: 'error', mensaje: 'Medicamento no encontrado' });
    }

    const medId = String(med._id || med.id || rawId);
    const hoyStr = fechaHoyMexico();
    const horaObj = hora ? formatearHoras([hora])[0] : (med.horas?.[0] || '08:00');
    const estadoTomado = Boolean(tomado);

    await db.collection('tomas_medicamentos').updateOne(
      { medicamento_id: medId, fecha: hoyStr, hora: horaObj },
      {
        $set: {
          medicamento_id: medId,
          nombre_medicamento: med.nombre,
          fecha: hoyStr,
          hora: horaObj,
          tomado: estadoTomado,
          origen: 'Smartwatch Wear OS',
          updated_at: new Date().toISOString()
        }
      },
      { upsert: true }
    );

    const historial = med.tomas_historial && typeof med.tomas_historial === 'object' ? { ...med.tomas_historial } : {};
    const setDia = new Set(Array.isArray(historial[hoyStr]) ? formatearHoras(historial[hoyStr]) : []);
    if (estadoTomado) setDia.add(horaObj);
    else setDia.delete(horaObj);
    historial[hoyStr] = [...setDia];

    await db.collection('medicamentos').updateMany(filtroIdMongo(medId), {
      $set: { tomas_historial: historial, horas_tomadas_hoy: historial[hoyStr] }
    });

    if (estadoTomado) {
      const keyToma = `toma_${medId}_${hoyStr}_${horaObj}`;
      const yaExiste = await db.collection('notificaciones').findOne({ recordatorio_key: keyToma });
      if (!yaExiste) {
        await db.collection('notificaciones').insertOne({
          id: crypto.randomBytes(8).toString('hex'),
          recordatorio_key: keyToma,
          modulo: 'medicamentos',
          user_email: med.user_email || '',
          titulo: `Toma confirmada en reloj: ${med.nombre}`,
          mensaje: `El adulto mayor confirmó ${med.dosis} ${med.unidad || ''} (${horaObj} hrs) desde el smartwatch.`,
          tipo: 'recordatorio',
          leida: false,
          eliminada: false,
          fecha: new Date().toISOString()
        });
      }
    }

    return res.json({ status: 'success', medicamento_id: medId, hora: horaObj, tomado: estadoTomado });
  } catch (error) {
    return res.status(500).json({ status: 'error', mensaje: error.message });
  }
});

// F. LISTAR RELOJES VINCULADOS DE LA CUENTA
app.get('/api/smartwatch/dispositivos', async (req, res) => {
  try {
    const email = resolverEmail(req);
    if (!email) return res.json([]);

    const db = getDB();
    const registros = await db
      .collection('vinculacion_reloj')
      .find({ user_email: email, vinculado: true })
      .toArray();

    return res.json(registros);
  } catch (error) {
    return res.status(500).json({ status: 'error', mensaje: error.message });
  }
});

// G. ELIMINAR DISPOSITIVO VINCULADO POR ID
app.delete('/api/smartwatch/dispositivos/:id', async (req, res) => {
  try {
    const { id } = req.params;
    const email = resolverEmail(req);
    const db = getDB();

    const filtro = {
      ...filtroIdMongo(id),
      ...(email ? { user_email: email } : {})
    };

    const resultado = await db.collection('vinculacion_reloj').deleteOne(filtro);

    if (resultado.deletedCount === 0) {
      return res.status(404).json({ mensaje: 'Dispositivo no encontrado.' });
    }

    return res.json({
      status: 'success',
      ok: true,
      mensaje: 'Dispositivo eliminado correctamente.',
      id
    });
  } catch (error) {
    console.error('Error al eliminar dispositivo:', error);
    return res.status(500).json({ status: 'error', mensaje: error.message });
  }
});

// H. DESVINCULAR DISPOSITIVO POR ID O POR MODELO_RELOJ
app.post('/api/smartwatch/desvincular', async (req, res) => {
  try {
    const { id, modelo_reloj } = req.body || {};
    const email = resolverEmail(req);
    const db = getDB();

    const filtro = {};
    if (email) filtro.user_email = email;

    if (id) {
      Object.assign(filtro, filtroIdMongo(id));
    } else if (modelo_reloj) {
      filtro.modelo_reloj = String(modelo_reloj);
    } else {
      return res.status(400).json({ mensaje: 'Debes indicar el id o modelo_reloj.' });
    }

    const resultado = await db.collection('vinculacion_reloj').deleteMany(filtro);

    return res.json({
      status: 'success',
      ok: true,
      mensaje: 'Dispositivo desvinculado correctamente.',
      eliminados: resultado.deletedCount
    });
  } catch (error) {
    console.error('Error al desvincular dispositivo:', error);
    return res.status(500).json({ status: 'error', mensaje: error.message });
  }
});

// ==========================================
// RUTA BASE E INICIO DEL SERVIDOR
// ==========================================

app.get('/', (req, res) => {
  res.json({ status: 'ok', servicio: 'Pulso API Express' });
});

connectDB()
  .then(() => {
    app.listen(PORT, '0.0.0.0', () => {
      console.log(`API Pulso corriendo en http://0.0.0.0:${PORT}/api`);
    });
  })
  .catch((err) => {
    console.error('Error al conectar con MongoDB:', err);
    process.exit(1);
  });
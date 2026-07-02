const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const ROOT_DIR = __dirname;
const DATA_DIR = path.join(ROOT_DIR, "data");
const CUSTOMERS_FILE = path.join(DATA_DIR, "customers.json");
const PORT = Number(process.env.PORT) || 3000;
const ADMIN_LIST_TOKEN = process.env.ADMIN_LIST_TOKEN || "admin-123";
const ADMIN_LOGIN_NAME = process.env.ADMIN_LOGIN_NAME || "KES1975";
const ADMIN_LOGIN_PASSWORD = process.env.ADMIN_LOGIN_PASSWORD || "Kascas1975@";

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".svg": "image/svg+xml",
  ".webp": "image/webp",
  ".ico": "image/x-icon"
};

function withCors(res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
}

function sendJson(res, statusCode, payload) {
  withCors(res);
  res.writeHead(statusCode, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(payload));
}

function normalizeText(value) {
  return String(value || "").trim().toLowerCase();
}

function isValidEmail(email) {
  const normalized = String(email || "").trim();
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/i.test(normalized);
}

function isStrongPassword(password) {
  const value = String(password || "");
  if (value.length < 8) {
    return false;
  }

  const hasUpper = /[A-Z]/.test(value);
  const hasLower = /[a-z]/.test(value);
  const hasNumber = /\d/.test(value);
  return hasUpper && hasLower && hasNumber;
}

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString("hex");
}

function createPasswordHash(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  return `${salt}:${hashPassword(password, salt)}`;
}

function verifyPassword(password, storedHash) {
  const parts = String(storedHash || "").split(":");
  if (parts.length !== 2) {
    return false;
  }

  const [salt, expectedHash] = parts;
  const actualHash = hashPassword(password, salt);
  return crypto.timingSafeEqual(Buffer.from(expectedHash, "hex"), Buffer.from(actualHash, "hex"));
}

function sanitizeCustomer(customer) {
  return {
    id: customer.id,
    name: customer.name,
    email: customer.email,
    createdAt: customer.createdAt
  };
}

function ensureDataFile() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }

  if (!fs.existsSync(CUSTOMERS_FILE)) {
    fs.writeFileSync(CUSTOMERS_FILE, "[]\n", "utf8");
  }
}

function loadCustomers() {
  ensureDataFile();

  try {
    const raw = fs.readFileSync(CUSTOMERS_FILE, "utf8");
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch (error) {
    return [];
  }
}

function saveCustomers(customers) {
  ensureDataFile();
  fs.writeFileSync(CUSTOMERS_FILE, `${JSON.stringify(customers, null, 2)}\n`, "utf8");
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let body = "";

    req.on("data", (chunk) => {
      body += chunk;

      if (body.length > 1_000_000) {
        reject(new Error("Payload muito grande."));
      }
    });

    req.on("end", () => {
      if (!body.trim()) {
        resolve({});
        return;
      }

      try {
        resolve(JSON.parse(body));
      } catch (error) {
        reject(new Error("JSON inválido."));
      }
    });

    req.on("error", () => reject(new Error("Erro ao ler requisição.")));
  });
}

function isSafePath(resolvedPath) {
  return resolvedPath.startsWith(ROOT_DIR);
}

function serveStatic(req, res, pathname) {
  const cleanedPath = pathname === "/" ? "/index.html" : pathname;
  const decodedPath = decodeURIComponent(cleanedPath);
  const absolutePath = path.resolve(ROOT_DIR, `.${decodedPath}`);

  if (!isSafePath(absolutePath)) {
    res.writeHead(403);
    res.end("Acesso negado.");
    return;
  }

  fs.stat(absolutePath, (statError, stats) => {
    if (statError || !stats.isFile()) {
      res.writeHead(404);
      res.end("Arquivo não encontrado.");
      return;
    }

    const ext = path.extname(absolutePath).toLowerCase();
    const contentType = MIME_TYPES[ext] || "application/octet-stream";

    res.writeHead(200, { "Content-Type": contentType });
    fs.createReadStream(absolutePath).pipe(res);
  });
}

async function handleRegister(req, res) {
  const body = await readJsonBody(req);
  const name = String(body.name || "").trim();
  const email = String(body.email || "").trim();
  const password = String(body.password || "");

  if (!name || !email || !password) {
    sendJson(res, 400, { message: "Preencha nome, email e senha." });
    return;
  }

  if (!isValidEmail(email)) {
    sendJson(res, 400, { message: "Informe um email válido." });
    return;
  }

  if (!isStrongPassword(password)) {
    sendJson(res, 400, {
      message: "Senha fraca. Use no mínimo 8 caracteres, com letra maiúscula, minúscula e número."
    });
    return;
  }

  const emailNormalized = normalizeText(email);
  const nameNormalized = normalizeText(name);

  const customers = loadCustomers();
  const exists = customers.some((customer) => {
    return normalizeText(customer.email) === emailNormalized || normalizeText(customer.name) === nameNormalized;
  });

  if (exists) {
    sendJson(res, 409, { message: "Nome ou email já cadastrado." });
    return;
  }

  const newCustomer = {
    id: crypto.randomUUID(),
    name,
    email,
    passwordHash: createPasswordHash(password),
    createdAt: new Date().toISOString()
  };

  customers.push(newCustomer);
  saveCustomers(customers);

  sendJson(res, 201, {
    message: "Cadastro realizado com sucesso.",
    customer: sanitizeCustomer(newCustomer)
  });
}

async function handleLogin(req, res) {
  const body = await readJsonBody(req);
  const identifier = normalizeText(body.identifier);
  const password = String(body.password || "");

  if (!identifier || !password) {
    sendJson(res, 400, { message: "Informe nome/email e senha." });
    return;
  }

  const customers = loadCustomers();
  const customer = customers.find((item) => {
    return normalizeText(item.name) === identifier || normalizeText(item.email) === identifier;
  });

  if (!customer || !verifyPassword(password, customer.passwordHash)) {
    sendJson(res, 401, { message: "Nome/email ou senha inválidos." });
    return;
  }

  sendJson(res, 200, {
    message: "Login realizado com sucesso.",
    customer: sanitizeCustomer(customer)
  });
}

function handleListCustomers(req, res) {
  const providedToken = String(req.headers["x-admin-token"] || "").trim();

  if (!providedToken || providedToken !== ADMIN_LIST_TOKEN) {
    sendJson(res, 401, { message: "Não autorizado." });
    return;
  }

  const customers = loadCustomers().map(sanitizeCustomer);
  sendJson(res, 200, { count: customers.length, customers });
}

async function handleAdminLogin(req, res) {
  const body = await readJsonBody(req);
  const identifier = String(body.identifier || "").trim();
  const password = String(body.password || "");

  if (!identifier || !password) {
    sendJson(res, 400, { message: "Informe nome e senha do admin." });
    return;
  }

  const expectedAdminName = String(ADMIN_LOGIN_NAME || "").trim().toUpperCase();
  const providedAdminName = identifier.toUpperCase();

  if (providedAdminName !== expectedAdminName || password !== ADMIN_LOGIN_PASSWORD) {
    sendJson(res, 401, { message: "Credenciais de admin inválidas." });
    return;
  }

  sendJson(res, 200, {
    message: "Login admin realizado com sucesso.",
    token: ADMIN_LIST_TOKEN,
    admin: {
      name: ADMIN_LOGIN_NAME
    }
  });
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || "localhost"}`);
  const pathname = url.pathname;

  if (req.method === "OPTIONS") {
    withCors(res);
    res.writeHead(204);
    res.end();
    return;
  }

  try {
    if (req.method === "POST" && pathname === "/api/customers/register") {
      await handleRegister(req, res);
      return;
    }

    if (req.method === "POST" && pathname === "/api/customers/login") {
      await handleLogin(req, res);
      return;
    }

    if (req.method === "POST" && pathname === "/api/admin/login") {
      await handleAdminLogin(req, res);
      return;
    }

    if (req.method === "GET" && pathname === "/api/health") {
      sendJson(res, 200, { status: "ok" });
      return;
    }

    if (req.method === "GET" && pathname === "/api/customers") {
      handleListCustomers(req, res);
      return;
    }

    if (req.method === "GET") {
      serveStatic(req, res, pathname);
      return;
    }

    sendJson(res, 405, { message: "Método não permitido." });
  } catch (error) {
    sendJson(res, 500, { message: error.message || "Erro interno no servidor." });
  }
});

server.listen(PORT, () => {
  // eslint-disable-next-line no-console
  console.log(`Servidor rodando em http://localhost:${PORT}`);
});

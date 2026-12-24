const http = require("node:http");
const { createHash, randomBytes, scrypt, timingSafeEqual } = require("node:crypto");
const { promisify } = require("node:util");
const fs = require("node:fs");
const fsPromises = require("node:fs/promises");
const path = require("node:path");
const { MongoClient } = require("mongodb");

const envFile = path.join(__dirname, ".env");
if (fs.existsSync(envFile)) process.loadEnvFile(envFile);

const PORT = Number(process.env.PORT || 3000);
const PASSWORD = process.env.WINTER_PASSWORD;
const RECEIVED_MESSAGES_PASSWORD = process.env.RECEIVED_MESSAGES_PASSWORD;
const MONGODB_URI = process.env.MONGODB_URI;
const MONGODB_DATABASE = process.env.MONGODB_DATABASE || "winter_village";
const SESSION_COOKIE = "winter_session";
const RECEIVED_SESSION_COOKIE = "received_session";
const SESSION_LIFETIME_MS = 8 * 60 * 60 * 1000;
const RECEIVED_SESSION_LIFETIME_MS = 60 * 60 * 1000;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_ATTEMPT_LIMIT = 5;
const MAX_BODY_BYTES = 16 * 1024;
const MAX_LETTER_LENGTH = 4000;
const MAX_SENDER_NAME_LENGTH = 80;
const MIN_ACCOUNT_PASSWORD_LENGTH = 8;
const MAX_ACCOUNT_PASSWORD_LENGTH = 128;
const REGISTRATION_ATTEMPT_LIMIT = 10;
const scryptAsync = promisify(scrypt);
const accessPasswordDigest = PASSWORD
  ? createHash("sha256").update(PASSWORD).digest()
  : null;
const hasMongoPlaceholders = Boolean(MONGODB_URI && /<[^>]+>/.test(MONGODB_URI));
const DATA_DIRECTORY = path.join(__dirname, "data");
const LETTER_FILE = path.join(DATA_DIRECTORY, "letter.json");
const MESSAGES_FILE = path.join(DATA_DIRECTORY, "messages.json");
const USERS_FILE = path.join(DATA_DIRECTORY, "users.json");
const sessions = new Map();
const receivedSessions = new Map();
const accessAttempts = new Map();
const authAttempts = new Map();
const registrationAttempts = new Map();
const receivedLoginAttempts = new Map();
const mongoClient = MONGODB_URI && !hasMongoPlaceholders ? new MongoClient(MONGODB_URI) : null;
let lettersCollection;
let usersCollection;
let savedMessages = [];
let savedUsers = [];
let localWriteQueue = Promise.resolve();

function sendJson(response, status, body, headers = {}) {
  response.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    ...headers,
  });
  response.end(JSON.stringify(body));
}

function readJson(request) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let oversized = false;

    request.on("data", (chunk) => {
      if (oversized) return;
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        oversized = true;
        reject(Object.assign(new Error("Request body is too large."), { status: 413 }));
        return;
      }
      chunks.push(chunk);
    });

    request.on("end", () => {
      if (oversized) return;
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch {
        reject(Object.assign(new Error("Request body must be valid JSON."), { status: 400 }));
      }
    });

    request.on("error", reject);
  });
}

function hasJsonContentType(request) {
  return (request.headers["content-type"] || "")
    .split(";", 1)[0]
    .trim()
    .toLowerCase() === "application/json";
}

function getClientAddress(request) {
  return request.socket.remoteAddress || "unknown";
}

function normalizeUserName(name) {
  return name.normalize("NFKC").trim().toLocaleLowerCase("en-US");
}

function makeSlug(name, suffix = "") {
  const base = name.normalize("NFKD")
    .replace(/\p{Diacritic}/gu, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "")
    .slice(0, 40) || "christmas-friend";
  return suffix ? `${base}-${suffix}` : base;
}

async function hashAccountPassword(password, salt = randomBytes(16)) {
  const derivedKey = await scryptAsync(password, salt, 64);
  return { salt: salt.toString("hex"), hash: derivedKey.toString("hex") };
}

async function verifyAccountPassword(password, user) {
  try {
    const salt = Buffer.from(user.passwordSalt, "hex");
    const expected = Buffer.from(user.passwordHash, "hex");
    if (salt.length !== 16 || expected.length !== 64) return false;
    const actual = await scryptAsync(password, salt, expected.length);
    return timingSafeEqual(expected, actual);
  } catch {
    return false;
  }
}

function toPublicUser(user) {
  return {
    id: user._id,
    displayName: user.displayName,
    slug: user.slug,
    createdAt: user.createdAt,
  };
}

async function findUserByName(normalizedName) {
  if (usersCollection) return usersCollection.findOne({ normalizedName });
  return savedUsers.find((user) => user.normalizedName === normalizedName) || null;
}

async function findUserBySlug(slug) {
  if (usersCollection) return usersCollection.findOne({ slug });
  return savedUsers.find((user) => user.slug === slug) || null;
}

async function findUserById(id) {
  if (usersCollection) return usersCollection.findOne({ _id: id });
  return savedUsers.find((user) => user._id === id) || null;
}

async function insertUser(user) {
  if (usersCollection) {
    await usersCollection.insertOne(user);
    return user;
  }

  const writeOperation = localWriteQueue.then(async () => {
    if (savedUsers.some((entry) =>
      entry.normalizedName === user.normalizedName || entry.slug === user.slug
    )) {
      throw Object.assign(new Error("That name or link is already in use."), { code: 11000 });
    }
    const updatedUsers = [...savedUsers, user];
    await fsPromises.mkdir(DATA_DIRECTORY, { recursive: true });
    const temporaryFile = `${USERS_FILE}.${randomBytes(8).toString("hex")}.tmp`;
    await fsPromises.writeFile(temporaryFile, JSON.stringify(updatedUsers), {
      encoding: "utf8",
      flag: "wx",
    });
    try {
      await fsPromises.rename(temporaryFile, USERS_FILE);
      savedUsers = updatedUsers;
    } catch (error) {
      await fsPromises.unlink(temporaryFile).catch(() => {});
      throw error;
    }
    return user;
  });
  localWriteQueue = writeOperation.catch(() => {});
  return writeOperation;
}

async function issueUserSession(request, response, user) {
  const previousToken = getCookieToken(request, SESSION_COOKIE);
  if (previousToken) sessions.delete(previousToken);

  const token = randomBytes(32).toString("hex");
  sessions.set(token, {
    expiresAt: Date.now() + SESSION_LIFETIME_MS,
    userId: user._id,
    accessGranted: true,
    messageSent: true,
  });
  for (const [session, details] of sessions) {
    if (details.expiresAt <= Date.now()) sessions.delete(session);
  }

  sendJson(response, 200, { ok: true, user: toPublicUser(user) }, {
    "Set-Cookie": `${SESSION_COOKIE}=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_LIFETIME_MS / 1000}${process.env.NODE_ENV === "production" ? "; Secure" : ""}`,
  });
}

function issueAccessSession(request, response, name) {
  const previousToken = getCookieToken(request, SESSION_COOKIE);
  if (previousToken) sessions.delete(previousToken);

  const token = randomBytes(32).toString("hex");
  sessions.set(token, {
    expiresAt: Date.now() + SESSION_LIFETIME_MS,
    accessGranted: true,
    messageSent: false,
  });
  sendJson(response, 200, { ok: true, name }, {
    "Set-Cookie": `${SESSION_COOKIE}=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_LIFETIME_MS / 1000}${process.env.NODE_ENV === "production" ? "; Secure" : ""}`,
  });
}

function issueReceivedSession(request, response) {
  const previousToken = getCookieToken(request, RECEIVED_SESSION_COOKIE);
  if (previousToken) receivedSessions.delete(previousToken);

  const token = randomBytes(32).toString("hex");
  receivedSessions.set(token, { expiresAt: Date.now() + RECEIVED_SESSION_LIFETIME_MS });
  for (const [session, details] of receivedSessions) {
    if (details.expiresAt <= Date.now()) receivedSessions.delete(session);
  }
  sendJson(response, 200, { ok: true, redirect: "/received.html" }, {
    "Set-Cookie": `${RECEIVED_SESSION_COOKIE}=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${RECEIVED_SESSION_LIFETIME_MS / 1000}${process.env.NODE_ENV === "production" ? "; Secure" : ""}`,
  });
}

function getLoginAttempt(address, attempts) {
  const now = Date.now();
  let attempt = attempts.get(address);
  if (!attempt || now - attempt.startedAt >= LOGIN_WINDOW_MS) {
    attempt = { startedAt: now, count: 0 };
    attempts.set(address, attempt);
  }
  return attempt;
}

function getCookieToken(request, cookieName) {
  const cookies = (request.headers.cookie || "").split(";");
  for (const cookie of cookies) {
    const separator = cookie.indexOf("=");
    if (separator < 0) continue;
    if (cookie.slice(0, separator).trim() === cookieName) {
      return cookie.slice(separator + 1).trim();
    }
  }
  return null;
}

function getValidSession(request, sessionMap, cookieName) {
  const token = getCookieToken(request, cookieName);
  if (!token) return null;
  const session = sessionMap.get(token);
  if (!session) return null;
  if (session.expiresAt <= Date.now()) {
    sessionMap.delete(token);
    return null;
  }
  return session;
}

function getMessageReadySession(request) {
  const session = getValidSession(request, sessions, SESSION_COOKIE);
  return session && session.accessGranted && session.messageSent ? session : null;
}

function hasValidReceivedSession(request) {
  return Boolean(getValidSession(request, receivedSessions, RECEIVED_SESSION_COOKIE));
}

async function getAllMessages() {
  if (lettersCollection) {
    const documents = await lettersCollection
      .find({ message: { $type: "string" } })
      .sort({ createdAt: 1, updatedAt: 1 })
      .toArray();
    return documents.map((document) => ({
      sender: typeof document.sender === "string" ? document.sender : "Previous sender",
      message: document.message,
      createdAt: document.createdAt || document.updatedAt || null,
    })).reverse();
  }
  return savedMessages.slice().reverse();
}

async function saveMessage(sender, message) {
  const createdAt = new Date();
  const savedMessage = { sender, message, createdAt: createdAt.toISOString() };
  if (lettersCollection) {
    await lettersCollection.insertOne({ sender, message, createdAt });
    return;
  }

  const writeOperation = localWriteQueue.then(async () => {
    const updatedMessages = [...savedMessages, savedMessage];
    await fsPromises.mkdir(DATA_DIRECTORY, { recursive: true });
    const temporaryFile = `${MESSAGES_FILE}.${randomBytes(8).toString("hex")}.tmp`;
    await fsPromises.writeFile(temporaryFile, JSON.stringify(updatedMessages), {
      encoding: "utf8",
      flag: "wx",
    });
    try {
      await fsPromises.rename(temporaryFile, MESSAGES_FILE);
      savedMessages = updatedMessages;
    } catch (error) {
      await fsPromises.unlink(temporaryFile).catch(() => {});
      throw error;
    }
  });
  localWriteQueue = writeOperation.catch(() => {});
  await writeOperation;
}

async function loadLocalMessages() {
  try {
    const content = await fsPromises.readFile(MESSAGES_FILE, "utf8");
    const data = JSON.parse(content);
    if (!Array.isArray(data) || data.some((entry) =>
      !entry ||
      typeof entry.sender !== "string" ||
      typeof entry.message !== "string" ||
      typeof entry.createdAt !== "string"
    )) {
      throw new Error(`${MESSAGES_FILE} must contain an array of saved messages.`);
    }
    savedMessages = data;
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
    try {
      const content = await fsPromises.readFile(LETTER_FILE, "utf8");
      const data = JSON.parse(content);
      if (!data || typeof data.letter !== "string") {
        throw new Error(`${LETTER_FILE} must contain a string "letter" value.`);
      }
      savedMessages = [{
        sender: "Previous sender",
        message: data.letter,
        createdAt: new Date().toISOString(),
      }];
    } catch (legacyError) {
      if (legacyError.code !== "ENOENT") throw legacyError;
    }
  }
}

function validateAuthBody(body, requirePasswordLength = false) {
  if (
    !body ||
    typeof body !== "object" ||
    Array.isArray(body) ||
    typeof body.name !== "string" ||
    !body.name.trim() ||
    body.name.trim().length > MAX_SENDER_NAME_LENGTH ||
    typeof body.password !== "string" ||
    body.password.length > MAX_ACCOUNT_PASSWORD_LENGTH ||
    (requirePasswordLength && body.password.length < MIN_ACCOUNT_PASSWORD_LENGTH)
  ) {
    return false;
  }
  return true;
}

async function handleAccessLogin(request, response) {
  if (!accessPasswordDigest) {
    sendJson(response, 503, { error: "Greeting access is not configured." });
    return;
  }
  if (!hasJsonContentType(request)) {
    sendJson(response, 415, { error: "Content-Type must be application/json." });
    return;
  }

  const address = getClientAddress(request);
  const attempt = getLoginAttempt(address, accessAttempts);
  if (attempt.count >= LOGIN_ATTEMPT_LIMIT) {
    const retryAfter = Math.ceil((attempt.startedAt + LOGIN_WINDOW_MS - Date.now()) / 1000);
    sendJson(response, 429, { error: "Too many attempts. Try again later." }, {
      "Retry-After": String(Math.max(1, retryAfter)),
    });
    return;
  }

  const body = await readJson(request);
  if (!body || typeof body !== "object" || Array.isArray(body) ||
      typeof body.name !== "string" || !body.name.trim() ||
      body.name.trim().length > MAX_SENDER_NAME_LENGTH ||
      typeof body.password !== "string" || body.password.length > MAX_ACCOUNT_PASSWORD_LENGTH) {
    sendJson(response, 400, { error: "Enter your name and password." });
    return;
  }

  const name = body.name.normalize("NFKC").trim();
  const candidateDigest = createHash("sha256").update(body.password).digest();
  if (normalizeUserName(name) === "remy" && RECEIVED_MESSAGES_PASSWORD) {
    const receivedPasswordDigest = createHash("sha256").update(RECEIVED_MESSAGES_PASSWORD).digest();
    if (timingSafeEqual(receivedPasswordDigest, candidateDigest)) {
      accessAttempts.delete(address);
      issueReceivedSession(request, response);
      return;
    }
  }

  if (!timingSafeEqual(accessPasswordDigest, candidateDigest)) {
    attempt.count += 1;
    sendJson(response, 401, { error: "That name and password combination is not correct." });
    return;
  }

  accessAttempts.delete(address);
  issueAccessSession(request, response, name);
}

async function loadLocalUsers() {
  try {
    const content = await fsPromises.readFile(USERS_FILE, "utf8");
    const data = JSON.parse(content);
    if (!Array.isArray(data) || data.some((user) =>
      !user ||
      typeof user._id !== "string" ||
      typeof user.displayName !== "string" ||
      typeof user.normalizedName !== "string" ||
      typeof user.slug !== "string" ||
      typeof user.passwordSalt !== "string" ||
      typeof user.passwordHash !== "string" ||
      typeof user.createdAt !== "string"
    )) {
      throw new Error(`${USERS_FILE} must contain an array of valid users.`);
    }
    savedUsers = data;
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }
}

async function initializeUsers() {
  if (usersCollection) {
    await usersCollection.createIndex({ normalizedName: 1 }, { unique: true });
    await usersCollection.createIndex({ slug: 1 }, { unique: true });
  }
  if (await findUserByName("sego")) return;
  if (!PASSWORD) {
    console.warn("WINTER_PASSWORD is not set; SEGO's public greeting is available, but its account is not seeded.");
    return;
  }

  const password = await hashAccountPassword(PASSWORD);
  const originalCreator = {
    _id: "original-sego",
    displayName: "SEGO",
    normalizedName: "sego",
    slug: "sego",
    passwordSalt: password.salt,
    passwordHash: password.hash,
    createdAt: new Date().toISOString(),
  };
  try {
    await insertUser(originalCreator);
  } catch (error) {
    if (error.code !== 11000) throw error;
    if (!await findUserByName("sego")) throw error;
  }
}

async function handleRegister(request, response) {
  if (!getMessageReadySession(request)) {
    sendJson(response, 403, { error: "Send your Christmas message before creating an account." });
    return;
  }
  if (!hasJsonContentType(request)) {
    sendJson(response, 415, { error: "Content-Type must be application/json." });
    return;
  }

  const address = getClientAddress(request);
  const attempt = getLoginAttempt(address, registrationAttempts);
  if (attempt.count >= REGISTRATION_ATTEMPT_LIMIT) {
    const retryAfter = Math.ceil((attempt.startedAt + LOGIN_WINDOW_MS - Date.now()) / 1000);
    sendJson(response, 429, { error: "Too many attempts. Try again later." }, {
      "Retry-After": String(Math.max(1, retryAfter)),
    });
    return;
  }
  attempt.count += 1;

  const body = await readJson(request);
  if (!validateAuthBody(body, true)) {
    sendJson(response, 400, {
      error: `Enter a name and a password of ${MIN_ACCOUNT_PASSWORD_LENGTH}-${MAX_ACCOUNT_PASSWORD_LENGTH} characters.`,
    });
    return;
  }

  const displayName = body.name.normalize("NFKC").trim();
  const normalizedName = normalizeUserName(displayName);
  if (normalizedName === "sego") {
    sendJson(response, 409, { error: "SEGO is the original creator name and is reserved." });
    return;
  }
  if (await findUserByName(normalizedName)) {
    sendJson(response, 409, { error: "That name is already registered. Choose another or log in." });
    return;
  }

  const password = await hashAccountPassword(body.password);
  const baseSlug = makeSlug(displayName);
  for (let index = 0; index < 5; index += 1) {
    const slug = index === 0 ? baseSlug : makeSlug(displayName, randomBytes(2).toString("hex"));
    if (slug === "sego" || await findUserBySlug(slug)) continue;
    const user = {
      _id: randomBytes(12).toString("hex"),
      displayName,
      normalizedName,
      slug,
      passwordSalt: password.salt,
      passwordHash: password.hash,
      createdAt: new Date().toISOString(),
    };
    try {
      await insertUser(user);
      await issueUserSession(request, response, user);
      return;
    } catch (error) {
      if (error.code !== 11000) throw error;
      if (await findUserByName(normalizedName)) {
        sendJson(response, 409, { error: "That name is already registered. Choose another or log in." });
        return;
      }
    }
  }
  sendJson(response, 503, { error: "Unable to create a unique greeting link. Please try again." });
}

async function handleLogin(request, response) {
  if (!getMessageReadySession(request)) {
    sendJson(response, 403, { error: "Send your Christmas message before signing in." });
    return;
  }
  if (!hasJsonContentType(request)) {
    sendJson(response, 415, { error: "Content-Type must be application/json." });
    return;
  }

  const address = getClientAddress(request);
  const attempt = getLoginAttempt(address, authAttempts);
  if (attempt.count >= LOGIN_ATTEMPT_LIMIT) {
    const retryAfter = Math.ceil((attempt.startedAt + LOGIN_WINDOW_MS - Date.now()) / 1000);
    sendJson(response, 429, { error: "Too many attempts. Try again later." }, {
      "Retry-After": String(Math.max(1, retryAfter)),
    });
    return;
  }

  const body = await readJson(request);
  if (!validateAuthBody(body)) {
    sendJson(response, 400, { error: "Enter your name and password." });
    return;
  }

  const user = await findUserByName(normalizeUserName(body.name));
  if (!user || !await verifyAccountPassword(body.password, user)) {
    attempt.count += 1;
    sendJson(response, 401, { error: "That name and password do not match." });
    return;
  }

  authAttempts.delete(address);
  await issueUserSession(request, response, user);
}

async function handleCurrentUser(request, response) {
  const session = getValidSession(request, sessions, SESSION_COOKIE);
  if (!session) {
    sendJson(response, 200, { user: null });
    return;
  }
  if (session.accessGranted) {
    sendJson(response, 200, { user: null, accessGranted: true });
    return;
  }
  const user = await findUserById(session.userId);
  if (!user) {
    sessions.delete(getCookieToken(request, SESSION_COOKIE));
    sendJson(response, 200, { user: null });
    return;
  }
  sendJson(response, 200, { user: toPublicUser(user) });
}

function handleLogout(request, response) {
  const previousToken = getCookieToken(request, SESSION_COOKIE);
  if (previousToken) sessions.delete(previousToken);
  sendJson(response, 200, { ok: true }, {
    "Set-Cookie": `${SESSION_COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${process.env.NODE_ENV === "production" ? "; Secure" : ""}`,
  });
}

async function handleGetGreeting(request, response, slug) {
  const user = await findUserBySlug(slug);
  if (!user && slug !== "sego") {
    sendJson(response, 404, { error: "That Christmas greeting link was not found." });
    return;
  }
  sendJson(response, 200, {
    creator: user ? toPublicUser(user) : {
      id: "original-sego",
      displayName: "SEGO",
      slug: "sego",
      createdAt: null,
    },
  });
}

async function handleSaveLetter(request, response) {
  const session = getValidSession(request, sessions, SESSION_COOKIE);
  if (!session || (!session.accessGranted && !session.userId)) {
    sendJson(response, 401, { error: "Log in before saving a message." });
    return;
  }
  if (!hasJsonContentType(request)) {
    sendJson(response, 415, { error: "Content-Type must be application/json." });
    return;
  }

  const body = await readJson(request);
  if (
    !body ||
    typeof body !== "object" ||
    Array.isArray(body) ||
    typeof body.sender !== "string" ||
    !body.sender.trim() ||
    body.sender.trim().length > MAX_SENDER_NAME_LENGTH ||
    typeof body.message !== "string" ||
    !body.message.trim() ||
    Array.from(body.message).length > MAX_LETTER_LENGTH
  ) {
    sendJson(response, 400, {
      error: `Enter a sender name and a message of 1-${MAX_LETTER_LENGTH} characters.`,
    });
    return;
  }

  const message = body.message.trim();
  await saveMessage(body.sender.trim(), message);
  session.messageSent = true;
  sendJson(response, 200, { ok: true });
}

async function handleReceivedLogin(request, response) {
  if (!RECEIVED_MESSAGES_PASSWORD) {
    sendJson(response, 503, { error: "Received-messages access is not configured." });
    return;
  }
  if (!hasJsonContentType(request)) {
    sendJson(response, 415, { error: "Content-Type must be application/json." });
    return;
  }

  const address = getClientAddress(request);
  const attempt = getLoginAttempt(address, receivedLoginAttempts);
  if (attempt.count >= LOGIN_ATTEMPT_LIMIT) {
    const retryAfter = Math.ceil((attempt.startedAt + LOGIN_WINDOW_MS - Date.now()) / 1000);
    sendJson(response, 429, { error: "Too many attempts. Try again later." }, {
      "Retry-After": String(Math.max(1, retryAfter)),
    });
    return;
  }

  const body = await readJson(request);
  if (!body || typeof body.password !== "string" || body.password.length > 128) {
    sendJson(response, 400, { error: "A valid password is required." });
    return;
  }

  const candidateDigest = createHash("sha256").update(body.password).digest();
  const expectedDigest = createHash("sha256").update(RECEIVED_MESSAGES_PASSWORD).digest();
  if (!timingSafeEqual(expectedDigest, candidateDigest)) {
    attempt.count += 1;
    sendJson(response, 401, { error: "That password is not correct." });
    return;
  }

  receivedLoginAttempts.delete(address);
  issueReceivedSession(request, response);
}

async function handleGetReceivedMessages(request, response) {
  if (!hasValidReceivedSession(request)) {
    sendJson(response, 401, { error: "Enter the received-messages password first." });
    return;
  }
  sendJson(response, 200, { messages: await getAllMessages() });
}

function serveFile(request, response, filePath, contentType) {
  response.writeHead(200, {
    "Content-Type": contentType,
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": filePath.endsWith(".html") ? "no-cache" : "public, max-age=3600",
  });
  if (request.method === "HEAD") {
    response.end();
    return;
  }

  const stream = fs.createReadStream(filePath);
  stream.on("error", (error) => {
    console.error("Unable to serve static file:", error);
    if (!response.headersSent) sendJson(response, 500, { error: "Unable to serve file." });
    else response.destroy(error);
  });
  stream.pipe(response);
}

async function handleRequest(request, response) {
  let pathname;
  try {
    pathname = new URL(request.url, "http://localhost").pathname;
  } catch {
    sendJson(response, 400, { error: "Invalid request URL." });
    return;
  }

  if (pathname === "/api/login") {
    if (request.method !== "POST") {
      sendJson(response, 405, { error: "Method not allowed." }, { Allow: "POST" });
      return;
    }
    await handleLogin(request, response);
    return;
  }

  if (pathname === "/api/access") {
    if (request.method !== "POST") {
      sendJson(response, 405, { error: "Method not allowed." }, { Allow: "POST" });
      return;
    }
    await handleAccessLogin(request, response);
    return;
  }

  if (pathname === "/api/register") {
    if (request.method !== "POST") {
      sendJson(response, 405, { error: "Method not allowed." }, { Allow: "POST" });
      return;
    }
    await handleRegister(request, response);
    return;
  }

  if (pathname === "/api/me") {
    if (request.method !== "GET") {
      sendJson(response, 405, { error: "Method not allowed." }, { Allow: "GET" });
      return;
    }
    await handleCurrentUser(request, response);
    return;
  }

  if (pathname === "/api/logout") {
    if (request.method !== "POST") {
      sendJson(response, 405, { error: "Method not allowed." }, { Allow: "POST" });
      return;
    }
    handleLogout(request, response);
    return;
  }

  const greetingMatch = pathname.match(/^\/api\/greetings\/([a-z0-9-]{1,60})$/);
  if (greetingMatch) {
    if (request.method !== "GET") {
      sendJson(response, 405, { error: "Method not allowed." }, { Allow: "GET" });
      return;
    }
    await handleGetGreeting(request, response, greetingMatch[1]);
    return;
  }

  if (pathname === "/api/received/login") {
    if (request.method !== "POST") {
      sendJson(response, 405, { error: "Method not allowed." }, { Allow: "POST" });
      return;
    }
    await handleReceivedLogin(request, response);
    return;
  }

  if (pathname === "/api/received/messages") {
    if (request.method !== "GET") {
      sendJson(response, 405, { error: "Method not allowed." }, { Allow: "GET" });
      return;
    }
    await handleGetReceivedMessages(request, response);
    return;
  }

  if (pathname === "/api/letters") {
    if (request.method !== "POST") {
      sendJson(response, 405, { error: "Method not allowed." }, { Allow: "POST" });
      return;
    }
    await handleSaveLetter(request, response);
    return;
  }

  if (request.method !== "GET" && request.method !== "HEAD") {
    sendJson(response, 405, { error: "Method not allowed." }, { Allow: "GET, HEAD" });
    return;
  }

  if (pathname === "/" || pathname === "/Winter.html") {
    serveFile(request, response, path.join(__dirname, "Winter.html"), "text/html; charset=utf-8");
    return;
  }
  if (/^\/christmas\/[a-z0-9-]{1,60}$/.test(pathname)) {
    serveFile(request, response, path.join(__dirname, "Winter.html"), "text/html; charset=utf-8");
    return;
  }
  if (pathname === "/received" || pathname === "/received.html") {
    serveFile(request, response, path.join(__dirname, "received.html"), "text/html; charset=utf-8");
    return;
  }
  if (pathname === "/emotion.mp3") {
    serveFile(request, response, path.join(__dirname, "emotion.mp3"), "audio/mpeg");
    return;
  }
  if (pathname === "/Jinglepiano.mp3") {
    serveFile(request, response, path.join(__dirname, "Jinglepiano.mp3"), "audio/mpeg");
    return;
  }
  if (pathname === "/gift.gif") {
    serveFile(request, response, path.join(__dirname, "gift.gif"), "image/gif");
    return;
  }

  sendJson(response, 404, { error: "Not found." });
}

async function start() {
  if (hasMongoPlaceholders) {
    throw new Error("Replace the placeholder values in .env with your MongoDB Atlas credentials.");
  }
  if (mongoClient) {
    await mongoClient.connect();
    console.log("Connected to MongoDB Atlas successfully.");
    const database = mongoClient.db(MONGODB_DATABASE);
    lettersCollection = database.collection("letters");
    usersCollection = database.collection("users");
  } else {
    await loadLocalMessages();
    await loadLocalUsers();
    console.warn("MONGODB_URI is not set; messages will be stored locally in data/messages.json.");
  }
  await initializeUsers();

  const server = http.createServer((request, response) => {
    handleRequest(request, response).catch((error) => {
      console.error("Request failed:", error);
      if (!response.headersSent) {
        sendJson(response, error.status || 500, {
          error: error.status ? error.message : "The server could not complete the request.",
        });
      } else {
        response.destroy(error);
      }
    });
  });

  server.listen(PORT, () => {
    console.log(`Winter Village is listening on http://localhost:${PORT}`);
  });

  for (const signal of ["SIGINT", "SIGTERM"]) {
    process.once(signal, () => {
      server.close(() => {
        if (!mongoClient) {
          process.exit(0);
          return;
        }
        mongoClient.close().finally(() => process.exit(0));
      });
    });
  }
}

start().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});

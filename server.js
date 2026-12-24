const http = require("node:http");
const { createHash, randomBytes, timingSafeEqual } = require("node:crypto");
const fs = require("node:fs");
const fsPromises = require("node:fs/promises");
const path = require("node:path");
const { MongoClient } = require("mongodb");

const envFile = path.join(__dirname, ".env");
if (fs.existsSync(envFile)) process.loadEnvFile(envFile);

const PORT = Number(process.env.PORT || 3000);
const PASSWORD = process.env.WINTER_PASSWORD || "QUEMY";
const MONGODB_URI = process.env.MONGODB_URI;
const MONGODB_DATABASE = process.env.MONGODB_DATABASE || "winter_village";
const SESSION_COOKIE = "winter_session";
const SESSION_LIFETIME_MS = 8 * 60 * 60 * 1000;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_ATTEMPT_LIMIT = 5;
const MAX_BODY_BYTES = 16 * 1024;
const MAX_LETTER_LENGTH = 4000;
const hasMongoPlaceholders = Boolean(MONGODB_URI && /<[^>]+>/.test(MONGODB_URI));
const DATA_DIRECTORY = path.join(__dirname, "data");
const LETTER_FILE = path.join(DATA_DIRECTORY, "letter.json");
const sessions = new Map();
const loginAttempts = new Map();
const mongoClient = MONGODB_URI && !hasMongoPlaceholders ? new MongoClient(MONGODB_URI) : null;
let lettersCollection;
let localSavedLetter = null;
const passwordDigest = PASSWORD
  ? createHash("sha256").update(PASSWORD).digest()
  : null;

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

function checkPassword(candidate) {
  const candidateDigest = createHash("sha256").update(candidate).digest();
  return timingSafeEqual(passwordDigest, candidateDigest);
}

function getLoginAttempt(address) {
  const now = Date.now();
  let attempt = loginAttempts.get(address);
  if (!attempt || now - attempt.startedAt >= LOGIN_WINDOW_MS) {
    attempt = { startedAt: now, count: 0 };
    loginAttempts.set(address, attempt);
  }
  return attempt;
}

function getSessionToken(request) {
  const cookies = (request.headers.cookie || "").split(";");
  for (const cookie of cookies) {
    const separator = cookie.indexOf("=");
    if (separator < 0) continue;
    if (cookie.slice(0, separator).trim() === SESSION_COOKIE) {
      return cookie.slice(separator + 1).trim();
    }
  }
  return null;
}

function hasValidSession(request) {
  const token = getSessionToken(request);
  if (!token) return false;
  const expiresAt = sessions.get(token);
  if (!expiresAt) return false;
  if (expiresAt <= Date.now()) {
    sessions.delete(token);
    return false;
  }
  return true;
}

async function getCurrentLetter() {
  if (!lettersCollection) return localSavedLetter;
  const savedDocument = await lettersCollection.findOne({ _id: "current" });
  if (savedDocument && typeof savedDocument.message !== "string") {
    throw new Error("The current letter document in MongoDB is invalid.");
  }
  return savedDocument ? savedDocument.message : null;
}

async function saveCurrentLetter(message) {
  if (lettersCollection) {
    await lettersCollection.updateOne(
      { _id: "current" },
      { $set: { message, updatedAt: new Date() } },
      { upsert: true },
    );
    return;
  }

  await fsPromises.mkdir(DATA_DIRECTORY, { recursive: true });
  const temporaryFile = `${LETTER_FILE}.${randomBytes(8).toString("hex")}.tmp`;
  await fsPromises.writeFile(temporaryFile, JSON.stringify({ letter: message }), {
    encoding: "utf8",
    flag: "wx",
  });
  try {
    await fsPromises.rename(temporaryFile, LETTER_FILE);
  } catch (error) {
    await fsPromises.unlink(temporaryFile).catch(() => {});
    throw error;
  }
  localSavedLetter = message;
}

async function loadLocalLetter() {
  try {
    const content = await fsPromises.readFile(LETTER_FILE, "utf8");
    const data = JSON.parse(content);
    if (!data || typeof data.letter !== "string") {
      throw new Error(`${LETTER_FILE} must contain a string "letter" value.`);
    }
    localSavedLetter = data.letter;
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }
}

async function handleLogin(request, response) {
  if (!hasJsonContentType(request)) {
    sendJson(response, 415, { error: "Content-Type must be application/json." });
    return;
  }

  const address = getClientAddress(request);
  const attempt = getLoginAttempt(address);
  if (attempt.count >= LOGIN_ATTEMPT_LIMIT) {
    const retryAfter = Math.ceil((attempt.startedAt + LOGIN_WINDOW_MS - Date.now()) / 1000);
    sendJson(response, 429, { error: "Too many attempts. Try again later." }, {
      "Retry-After": String(Math.max(1, retryAfter)),
    });
    return;
  }

  const body = await readJson(request);
  if (
    !body ||
    typeof body !== "object" ||
    Array.isArray(body) ||
    typeof body.password !== "string" ||
    body.password.length > 128
  ) {
    sendJson(response, 400, { error: "A valid password is required." });
    return;
  }

  if (!checkPassword(body.password)) {
    attempt.count += 1;
    sendJson(response, 401, { error: "That password is not correct." });
    return;
  }

  loginAttempts.delete(address);
  const previousToken = getSessionToken(request);
  if (previousToken) sessions.delete(previousToken);

  const token = randomBytes(32).toString("hex");
  sessions.set(token, Date.now() + SESSION_LIFETIME_MS);
  for (const [session, expiresAt] of sessions) {
    if (expiresAt <= Date.now()) sessions.delete(session);
  }

  const letter = await getCurrentLetter();
  sendJson(response, 200, { ok: true, letter }, {
    "Set-Cookie": `${SESSION_COOKIE}=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_LIFETIME_MS / 1000}${process.env.NODE_ENV === "production" ? "; Secure" : ""}`,
  });
}

async function handleSaveLetter(request, response) {
  if (!hasValidSession(request)) {
    sendJson(response, 401, { error: "Log in before saving a letter." });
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
    typeof body.message !== "string" ||
    !body.message.trim() ||
    Array.from(body.message).length > MAX_LETTER_LENGTH
  ) {
    sendJson(response, 400, {
      error: `Message must contain 1-${MAX_LETTER_LENGTH} characters.`,
    });
    return;
  }

  const message = body.message.trim();
  await saveCurrentLetter(message);
  sendJson(response, 200, { ok: true });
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
  if (pathname === "/emotion.mp3") {
    serveFile(request, response, path.join(__dirname, "emotion.mp3"), "audio/mpeg");
    return;
  }
  if (pathname === "/Jinglepiano.mp3") {
    serveFile(request, response, path.join(__dirname, "Jinglepiano.mp3"), "audio/mpeg");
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
    lettersCollection = mongoClient.db(MONGODB_DATABASE).collection("letters");
  } else {
    await loadLocalLetter();
    console.warn("MONGODB_URI is not set; letters will be stored locally in data/letter.json.");
  }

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

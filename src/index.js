import { createServer } from "node:http";
import { join } from "node:path";
import { hostname } from "node:os";
import wisp from "wisp-server-node";
import Fastify from "fastify";
import fastifyStatic from "@fastify/static";
import { mkdirSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { join as joinPath } from "node:path";

// static paths
import { publicPath } from "ultraviolet-static";
import { uvPath } from "@titaniumnetwork-dev/ultraviolet";
import { epoxyPath } from "@mercuryworkshop/epoxy-transport";
import { baremuxPath } from "@mercuryworkshop/bare-mux/node";

const fastify = Fastify({
	serverFactory: (handler) => {
		return createServer()
			.on("request", (req, res) => {
				res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
				res.setHeader("Cross-Origin-Embedder-Policy", "require-corp");
				handler(req, res);
			})
			.on("upgrade", (req, socket, head) => {
				if (req.url.endsWith("/wisp/")) wisp.routeRequest(req, socket, head);
				else socket.end();
			});
	},
});

fastify.register(fastifyStatic, {
	root: publicPath,
	decorateReply: true,
});

fastify.get("/uv/uv.config.js", (req, res) => {
	return res.sendFile("uv/uv.config.js", publicPath);
});

fastify.register(fastifyStatic, {
	root: uvPath,
	prefix: "/uv/",
	decorateReply: false,
});

fastify.register(fastifyStatic, {
	root: epoxyPath,
	prefix: "/epoxy/",
	decorateReply: false,
});

fastify.register(fastifyStatic, {
	root: baremuxPath,
	prefix: "/baremux/",
	decorateReply: false,
});

// --- new: simple server-backed key store and API ---
const DATA_DIR = joinPath(process.cwd(), "data");
const KEYS_FILE = joinPath(DATA_DIR, "keys.json");
const CODE_VERSION_FILE = joinPath(DATA_DIR, "code_version.txt");
if (!existsSync(DATA_DIR)) mkdirSync(DATA_DIR, { recursive: true });

function loadKeysServer() {
	try {
		if (!existsSync(KEYS_FILE)) return [];
		const json = readFileSync(KEYS_FILE, "utf8");
		return JSON.parse(json || "[]");
	} catch (e) {
		return [];
	}
}
function saveKeysServer(arr) {
	writeFileSync(KEYS_FILE, JSON.stringify(arr, null, 2), "utf8");
	try { notifyClients(arr); } catch (e) {}
}
function loadServerVersion() {
	try {
		if (!existsSync(CODE_VERSION_FILE)) return null;
		return readFileSync(CODE_VERSION_FILE, "utf8").trim();
	} catch (e) { return null; }
}
function saveServerVersion(v) {
	try { writeFileSync(CODE_VERSION_FILE, String(v), "utf8"); } catch(e) {}
}
function genToken(len = 24) {
	const arr = new Uint8Array(len);
	crypto.getRandomValues(arr);
	return Array.from(arr).map(x => x.toString(36).padStart(2, "0")).join("").slice(0, len);
}

// Public: list keys
fastify.get("/keys", async (req, reply) => {
	const keys = loadKeysServer();
	return reply.send(keys);
});

// Create key (requires master)
fastify.post("/keys", async (req, reply) => {
	const { master, name, duration } = req.body || {};
	if (master !== "--n2") return reply.status(403).send({ error: "unauthorized" });
	const now = Date.now();
	let expiresAt = null;
	if (duration === "24h") expiresAt = now + 24 * 60 * 60 * 1000;
	else if (duration === "2m") expiresAt = now + 60 * 24 * 60 * 60 * 1000;
	const token = genToken(24);
	const arr = loadKeysServer();
	const rec = { key: token, name: name || "", expiresAt, assignedTo: null };
	arr.push(rec);
	saveKeysServer(arr);
	return reply.send(rec);
});

// --- Revoke key (requires master) ---
fastify.delete("/keys/:key", async (req, reply) => {
	// accept master via header x-master, body.master, or query.master
	const master = req.headers["x-master"] || (req.body && req.body.master) || req.query && req.query.master;
	if (master !== "--n2") return reply.status(403).send({ error: "unauthorized" });

	// Support both /keys/:key and cases where key may be passed via query
	let rawKey = req.params && req.params.key;
	if (!rawKey && req.query && req.query.key) rawKey = req.query.key;

	if (!rawKey) {
		return reply.status(400).send({ ok: false, reason: "missing_key" });
	}

	// decode in case client used encodeURIComponent / query param
	let key;
	try {
		key = decodeURIComponent(rawKey);
	} catch (e) {
		key = rawKey;
	}

	const arr = loadKeysServer();
	const exists = arr.find(k => k.key === key);
	if (!exists) {
		return reply.status(404).send({ ok: false, reason: "not_found" });
	}
	const filtered = arr.filter(k => k.key !== key);
	saveKeysServer(filtered);
	return reply.send({ ok: true });
});

// Assign key to userid (used by index.html)
fastify.post("/keys/assign", async (req, reply) => {
	const { key, userid } = req.body || {};
	if (!key || !userid) return reply.status(400).send({ ok: false, reason: "missing" });
	const arr = loadKeysServer();
	const idx = arr.findIndex(k => k.key === key);
	if (idx === -1) return reply.status(404).send({ ok: false, reason: "not found" });
	const rec = arr[idx];
	// expired?
	if (rec.expiresAt !== null && Date.now() > rec.expiresAt) return reply.send({ ok: false, reason: "expired" });
	// assigned?
	if (rec.assignedTo && rec.assignedTo !== userid) return reply.send({ ok: false, reason: "assigned" });
	if (!rec.assignedTo) {
		rec.assignedTo = userid;
		arr[idx] = rec;
		saveKeysServer(arr);
	}
	return reply.send({ ok: true, record: rec });
});

// Check/purge based on code version (client sends CODE_VERSION)
fastify.post("/keys/check-version", async (req, reply) => {
	const { version } = req.body || {};
	if (!version) return reply.status(400).send({ ok: false });
	const stored = loadServerVersion();
	if (stored === version) return reply.send({ ok: true, changed: false });
	// purge non-forever keys
	const keys = loadKeysServer();
	const kept = keys.filter(k => k.expiresAt === null);
	saveKeysServer(kept);
	saveServerVersion(version);
	return reply.send({ ok: true, changed: true, keptCount: kept.length });
});
// --- end new API ---

// --- new: SSE clients and notify helper ---
const sseClients = new Set();

function notifyClients(keys) {
	try {
		const payload = JSON.stringify(keys || loadKeysServer());
		for (const res of Array.from(sseClients)) {
			try {
				res.write(`event: keys\n`);
				res.write(`data: ${payload}\n\n`);
			} catch (e) {
				// remove broken client
				try { res.end(); } catch (_) {}
				sseClients.delete(res);
			}
		}
	} catch (e) {
		// ignore
	}
}

// SSE endpoint for live updates
fastify.get("/keys/stream", async (req, reply) => {
	const res = reply.raw;
	res.writeHead(200, {
		"Content-Type": "text/event-stream",
		"Cache-Control": "no-cache",
		Connection: "keep-alive",
		"Access-Control-Allow-Origin": "*"
	});
	// send initial keys
	const keys = loadKeysServer();
	res.write(`event: keys\n`);
	res.write(`data: ${JSON.stringify(keys)}\n\n`);
	// keep open and track
	sseClients.add(res);
	// cleanup when client disconnects
	req.raw.on("close", () => {
		sseClients.delete(res);
		try { res.end(); } catch (_) {}
	});
	// do not call reply.send — connection is kept open
});

fastify.server.on("listening", () => {
	const address = fastify.server.address();

	// by default we are listening on 0.0.0.0 (every interface)
	// we just need to list a few
	console.log("Listening on:");
	console.log(`\thttp://localhost:${address.port}`);
	console.log(`\thttp://${hostname()}:${address.port}`);
	console.log(
		`\thttp://${
			address.family === "IPv6" ? `[${address.address}]` : address.address
		}:${address.port}`
	);
});

process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);

function shutdown() {
	console.log("SIGTERM signal received: closing HTTP server");
	fastify.close();
	process.exit(0);
}

let port = parseInt(process.env.PORT || "");

if (isNaN(port)) port = 8080;

fastify.listen({
	port: port,
	host: "0.0.0.0",
});

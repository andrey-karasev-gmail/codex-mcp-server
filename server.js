// codex-mcp-server — MCP tools that run the Codex CLI (ChatGPT Plus login, no API key)
// for a single trusted agent (Finch).
//
// Safety shape:
// - Binds ONLY to 127.0.0.1:3201. Reachable from the internet only via the
//   Cloudflare Tunnel (codex.karasev.com), which is bearer-token protected.
// - When CODEX_MCP_TOKEN is set, every request needs
//   `Authorization: Bearer <CODEX_MCP_TOKEN>` (constant-time comparison).
//   When it is unset, the bearer check is skipped, the server binds
//   localhost only, and Cloudflare Access OAuth is the auth layer.
// - Runs as the user owning the process — no sudo, no privilege escalation.
// - `codex_exec` runs `codex exec --approve-for-me` with a fixed arg shape;
//   the working directory must stay under the user's home.
// - Every tool call is appended to the audit log (JSONL) on this host.
//   Prompts are logged truncated to 500 chars.
// - On-demand only: no cron, no timers, no autonomous runs.
//
// Transport mirrors host-exec-mcp: stateless Streamable HTTP,
// a fresh server instance per request.

import http from "node:http";
import os from "node:os";
import fs from "node:fs";
import path from "node:path";
import { spawn } from "node:child_process";
import { timingSafeEqual } from "node:crypto";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { z } from "zod";

const TOKEN = process.env.CODEX_MCP_TOKEN?.trim() || undefined;
if (TOKEN !== undefined && !/^[!-~]+$/.test(TOKEN)) {
  console.error("CODEX_MCP_TOKEN must contain a valid, nonempty credential");
  process.exit(1);
}
const BIND = process.env.CODEX_MCP_BIND?.trim() || "127.0.0.1";
const LOOPBACK_HOST = /^(?:localhost|127\.0\.0\.1|\[::1\])(?::[0-9]{1,5})?$/i;
if (TOKEN === undefined && BIND !== "127.0.0.1" && BIND !== "::1") {
  console.error("CODEX_MCP_BIND must be 127.0.0.1 or ::1 when CODEX_MCP_TOKEN is unset");
  process.exit(1);
}
const PORT = Number(process.env.CODEX_MCP_PORT || 3201);
const HOME = os.homedir();
const AUDIT_LOG = path.join(process.cwd(), "audit-log.jsonl");
const CODEX_BIN = path.join(HOME, ".nvm/versions/node/v24.16.0/bin/codex");
const NVM_BIN = path.join(HOME, ".nvm/versions/node/v24.16.0/bin");
const MAX_CAPTURE = 128 * 1024; // bytes kept per stream
const MAX_RETURN = 30000; // chars returned in the tool result

function audit(entry) {
  try {
    fs.appendFileSync(AUDIT_LOG, JSON.stringify(entry) + "\n");
  } catch (err) {
    console.error("audit log write failed:", err.message);
  }
}

function spawnCollect(cmd, args, { timeoutMs, env }) {
  return new Promise((resolve) => {
    const started = Date.now();
    // stdin 'ignore' (/dev/null): codex exec reads additional input from stdin,
    // an open pipe would block it forever waiting for EOF.
    const child = spawn(cmd, args, { env, detached: true, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = Buffer.alloc(0);
    let stderr = Buffer.alloc(0);
    let timedOut = false;
    let settled = false;
    const finish = (exitCode) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({
        exitCode,
        stdout: stdout.toString("utf8"),
        stderr: stderr.toString("utf8"),
        durationMs: Date.now() - started,
        timedOut,
      });
    };
    const timer = setTimeout(() => {
      timedOut = true;
      try {
        process.kill(-child.pid, "SIGTERM");
      } catch {}
      setTimeout(() => {
        try {
          process.kill(-child.pid, "SIGKILL");
        } catch {}
      }, 3000);
      // Hard fallback: resolve even if 'exit'/'close' never fire
      // (a descendant can keep the stdio pipes open, which blocks 'close').
      setTimeout(() => finish(-1), 10000);
    }, timeoutMs);
    child.stdout.on("data", (d) => {
      if (stdout.length < MAX_CAPTURE) stdout = Buffer.concat([stdout, d]);
    });
    child.stderr.on("data", (d) => {
      if (stderr.length < MAX_CAPTURE) stderr = Buffer.concat([stderr, d]);
    });
    child.on("error", (err) => {
      try {
        stderr = Buffer.concat([stderr, Buffer.from(String(err))]);
      } catch {}
      finish(-1);
    });
    // 'exit' fires when the process itself ends even if a descendant keeps
    // the stdio pipes open (which would block 'close' forever).
    child.on("exit", (code) => finish(code ?? -1));
    child.on("close", (code) => finish(code ?? -1));
  });
}

function codexEnv() {
  return { ...process.env, PATH: `${NVM_BIN}:${process.env.PATH || ""}` };
}

function createServer() {
  const server = new McpServer({ name: "codex-mcp-server", version: "0.1.0" });
  server.tool(
    "codex_exec",
    "Run a prompt through the Codex CLI (ChatGPT Plus login on this host, no API key) and return the agent's last message. On-demand only; long-running by design.",
    {
      prompt: z.string().min(1).describe("Prompt passed to `codex exec`"),
      cwd: z
        .string()
        .optional()
        .describe("Working directory for codex; must stay under the user's home (default: home)"),
      timeoutSec: z
        .number()
        .int()
        .min(1)
        .max(600)
        .optional()
        .describe("Timeout in seconds (default 600, max 600)"),
    },
    async ({ prompt, cwd, timeoutSec }) => {
      const workdir = path.resolve(cwd || HOME);
      if (workdir !== HOME && !workdir.startsWith(HOME + path.sep)) {
        return {
          content: [{ type: "text", text: `error: cwd must be under ${HOME}` }],
          isError: true,
        };
      }
      const timeout = timeoutSec || 600;
      const outFile = path.join(os.tmpdir(), `codex-mcp-${Date.now()}-${process.pid}.txt`);
      const args = [
        "exec",
        "--skip-git-repo-check",
        "--approve-for-me",
        "-C",
        workdir,
        "--output-last-message",
        outFile,
        prompt,
      ];
      const result = await spawnCollect(CODEX_BIN, args, {
        timeoutMs: timeout * 1000,
        env: codexEnv(),
      });
      let lastMessage = "";
      try {
        lastMessage = fs.readFileSync(outFile, "utf8");
      } catch {}
      try {
        fs.unlinkSync(outFile);
      } catch {}
      audit({
        ts: new Date().toISOString(),
        tool: "codex_exec",
        prompt: prompt.slice(0, 500),
        cwd: workdir,
        exitCode: result.exitCode,
        durationMs: result.durationMs,
        timedOut: result.timedOut,
      });
      const parts = [`exit code: ${result.exitCode}`, `duration: ${result.durationMs} ms`];
      if (result.timedOut) parts.push("(timed out and was killed)");
      let body = lastMessage;
      let truncated = false;
      if (body.length > MAX_RETURN) {
        const fullPath = path.join(process.cwd(), "last-output.txt");
        try {
          fs.writeFileSync(fullPath, lastMessage, "utf8");
        } catch {}
        body = body.slice(0, MAX_RETURN);
        truncated = true;
        parts.push(`(output truncated to ${MAX_RETURN} chars; full last message saved to ${fullPath})`);
      }
      if (body) parts.push(`--- last message ---\n${body}`);
      if (!body && result.stdout) parts.push(`--- stdout ---\n${result.stdout.slice(-4000)}`);
      if (!body && result.stderr) parts.push(`--- stderr ---\n${result.stderr.slice(-4000)}`);
      if (!body && !result.stdout && !result.stderr) parts.push("(no output captured)");
      return {
        content: [{ type: "text", text: parts.join("\n") }],
        isError: result.exitCode !== 0,
      };
    }
  );
  server.tool(
    "codex_status",
    "Check the Codex CLI on this host: version and whether the ChatGPT login (auth file) is present. Does not read any credential contents.",
    {},
    async () => {
      const ver = await spawnCollect(CODEX_BIN, ["--version"], {
        timeoutMs: 15000,
        env: codexEnv(),
      });
      const authPresent = fs.existsSync(path.join(HOME, ".codex", "auth.json"));
      const text = JSON.stringify(
        {
          codex: ver.stdout.trim() || ver.stderr.trim() || "unknown",
          versionExitCode: ver.exitCode,
          authFilePresent: authPresent,
          home: HOME,
        },
        null,
        2
      );
      audit({ ts: new Date().toISOString(), tool: "codex_status", exitCode: ver.exitCode });
      return {
        content: [{ type: "text", text }],
        isError: ver.exitCode !== 0,
      };
    }
  );
  return server;
}

const expectedAuth = TOKEN === undefined ? undefined : Buffer.from(`Bearer ${TOKEN}`);
const httpServer = http.createServer(async (req, res) => {
  const url = new URL(req.url || "/", `http://${req.headers.host}`);
  if (url.pathname !== "/mcp" || req.method !== "POST") {
    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "not found" }));
    return;
  }
  if (
    expectedAuth === undefined &&
    (req.headers.origin !== undefined || !LOOPBACK_HOST.test(req.headers.host ?? ""))
  ) {
    res.writeHead(403, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "loopback MCP requests require a local host and no Origin header" }));
    return;
  }
  if (expectedAuth !== undefined) {
    const providedAuth = Buffer.from(req.headers.authorization ?? "");
    if (
      providedAuth.length !== expectedAuth.length ||
      !timingSafeEqual(providedAuth, expectedAuth)
    ) {
      console.log("auth failed");
      res.writeHead(401, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "unauthorized" }));
      return;
    }
  }
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  let body;
  try {
    body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    res.writeHead(400, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "invalid json" }));
    return;
  }
  const transport = new StreamableHTTPServerTransport({
    sessionIdGenerator: undefined,
  });
  const server = createServer();
  await server.connect(transport);
  await transport.handleRequest(req, res, body);
});

httpServer.listen(PORT, BIND, () => {
  console.log(`codex-mcp-server listening on http://${BIND}:${PORT}/mcp`);
  console.log(`audit log: ${AUDIT_LOG}`);
});

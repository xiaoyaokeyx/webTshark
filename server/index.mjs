import http from "node:http";
import { createReadStream, createWriteStream } from "node:fs";
import {
  mkdir,
  readFile,
  writeFile,
  rename,
  readdir,
  rm,
  stat,
} from "node:fs/promises";
import { join, resolve, extname, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { randomUUID } from "node:crypto";
import { pipeline } from "node:stream/promises";
import { Transform } from "node:stream";
import { gzipSync } from "node:zlib";
import {
  initEngine,
  engineVersion,
  engineSignature,
  prepare,
  buildIndex,
  getIndex,
  pageFromIndex,
  packetDetail,
  followStream,
  audioFor,
  waveformFor,
  exportCapture,
  suggestFields,
  resolveFilter,
  searchFrameNumbers,
  stopAll,
} from "./engine.mjs";
import { luaScriptNames } from "./lua.mjs";
import { filterSessionStatus } from "./filter-session.mjs";
import { validateConfig, codecs } from "./rtp.mjs";
import { buildDemoPcap } from "./fixtures.mjs";
import { buildCapture } from "../src/compose.js";
import { detectCaptureFormat } from "../src/captureFormat.js";
import {
  diagnose,
  reportHtml,
  compareIndexes,
  indexRecords,
} from "./diagnostics.mjs";
import { frameReader } from "./index-storage.mjs";
const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
function flagValue(name) {
  const args = process.argv.slice(2);
  const index = args.indexOf(name);
  if (index !== -1) return args[index + 1] || "";
  const inline = args.find((arg) => arg.startsWith(`${name}=`));
  return inline ? inline.slice(name.length + 1) : "";
}
const listenHost =
  flagValue("--host") || flagValue("--bind") || process.env.HOST || "0.0.0.0";
const listenPort = Number(flagValue("--port") || process.env.PORT) || 3001;
const dataRoot = resolve(process.env.DATA_DIR || join(root, ".webshark"));
const DEMO_VERSION = 3;
await mkdir(dataRoot, { recursive: true, mode: 0o700 });
const captures = new Map();
const maxUpload = Number(process.env.MAX_UPLOAD_BYTES) || 1024 ** 3;
let engineError = null;
await initEngine().catch((e) => (engineError = e.message));
function snapshot(c) {
  return {
    id: c.id,
    name: c.name,
    size: c.size,
    status: c.status,
    error: c.error,
    processed: c.processed,
    revision: c.revision,
    config: c.config,
    summary: c.status === "ready" ? c.index?.summary : null,
    created: c.created,
    demo: c.demo,
    demoPacketCount: c.demoPacketCount || null,
    demoVersion: c.demoVersion || null,
    logs: c.logs || [],
    segments: c.segments || [],
    firstPageMs: c.firstPageMs ?? null,
  };
}
async function save(c) {
  const data = snapshot(c);
  data.engineSignature = c.engineSignature;
  if (c.index) data.index = { ...c.index, sorted: undefined };
  const tmp = join(c.dir, `.manifest-${randomUUID()}.tmp`);
  await writeFile(tmp, JSON.stringify(data));
  await rename(tmp, join(c.dir, "manifest.json"));
}
for (const name of await readdir(dataRoot)) {
  if (!/^[a-f0-9-]{36}$/.test(name)) continue;
  try {
    const stored = JSON.parse(
      await readFile(join(dataRoot, name, "manifest.json"), "utf8"),
    );
    const c = {
      ...stored,
      dir: join(dataRoot, name),
      queries: new Map(),
      relationQueries: new Map(),
      processes: new Set(),
      cancelled: false,
    };
    if (c.index) {
      await stat(c.index.path);
      delete c.index.sorted;
    }
    if (["indexing", "queued", "paused", "uploading"].includes(c.status)) {
      c.status = "cancelled";
      c.error = "服务重启，任务已停止；可重试。";
    }
    captures.set(c.id, c);
  } catch {
    /* An incomplete upload is not an analysis session. */
  }
}
function requireEngine() {
  if (engineError) throw Object.assign(new Error(engineError), { status: 503 });
}
function getCapture(id, ready = true) {
  const c = captures.get(id);
  if (!c) throw Object.assign(new Error("抓包不存在"), { status: 404 });
  if (ready && c.status !== "ready")
    throw Object.assign(new Error(c.error || "抓包仍在解析，请稍候"), {
      status: 409,
    });
  return c;
}
const pendingJobs = [];
let jobCount = 0;
const jobLimit = Math.max(
  1,
  Math.min(3, Number(process.env.JOB_CONCURRENCY) || 2),
);
function log(c, message) {
  c.logs = [
    ...(c.logs || []),
    { time: new Date().toISOString(), message },
  ].slice(-100);
}
function schedule(c, config = c.config) {
  if (["indexing", "queued", "paused"].includes(c.status) || c.jobRunning)
    throw Object.assign(new Error("任务已在队列中"), { status: 409 });
  c.cancelled = false;
  c.paused = false;
  c.status = "queued";
  c.error = null;
  log(c, "任务排队");
  const token = randomUUID();
  c.jobToken = token;
  pendingJobs.push({ c, config, token });
  void save(c).catch(() => {});
  drainJobs();
}
function drainJobs() {
  while (jobCount < jobLimit && pendingJobs.length) {
    const pos = pendingJobs.findIndex(
      (job) => !job.c.paused || job.c.cancelled,
    );
    if (pos < 0) break;
    const { c, config, token } = pendingJobs.splice(pos, 1)[0];
    if (c.cancelled || c.jobToken !== token) continue;
    jobCount++;
    c.jobRunning = true;
    void analyze(c, config).finally(() => {
      c.jobRunning = false;
      jobCount--;
      drainJobs();
    });
  }
}
async function analyze(c, config = c.config) {
  const previous = { config: c.config, index: c.index, revision: c.revision, engineSignature: c.engineSignature };
  c.status = "indexing";
  log(c, "开始解析：保留完整 TCP/SIP 重组上下文，流式写入分段索引");
  c.error = null;
  c.cancelled = false;
  c.processed = 0;
  c.segments = [];
  c.partialIndex = null;
  c.firstPageMs = null;
  c.config = config;
  c.revision++;
  c.queries.clear();
  c.relationQueries?.clear();
  c.diagnosticsCache?.clear();
  c.sipMediaCache = null;
  try {
    await prepare(c);
    const index = await buildIndex(c, "", true);
    c.index = index;
    c.partialIndex = index;
    log(c, `解析完成：${index.count} 包`);
    await save({ ...c, status: "ready" });
    c.partialIndex = null;
    c.status = "ready";
  } catch (e) {
    let terminalStatus;
    if (previous.index && previous.engineSignature === engineSignature && !c.cancelled) {
      Object.assign(c, previous);
      terminalStatus = "ready";
      c.error = `设置未生效，已恢复上次结果：${e.message}`;
    } else {
      terminalStatus = c.cancelled ? "cancelled" : "error";
      c.error = e.message;
    }
    await save({ ...c, status: terminalStatus }).catch(() => {});
    log(c, `任务停止：${c.error}`);
    c.partialIndex = null;
    c.status = terminalStatus;
  }
}
async function newCapture(name, demo = false) {
  if (captures.size >= 30)
    throw Object.assign(new Error("最多保留 30 个抓包，请先删除不需要的文件"), {
      status: 409,
    });
  if (
    [...captures.values()].filter((c) =>
      ["uploading", "indexing", "queued", "paused"].includes(c.status),
    ).length >= 10
  )
    throw Object.assign(new Error("已有 10 个导入任务，请稍后重试"), {
      status: 429,
    });
  const id = randomUUID(),
    dir = join(dataRoot, id);
  await mkdir(dir, { mode: 0o700 });
  const c = {
    id,
    dir,
    name: name.slice(0, 200),
    demo,
    size: 0,
    created: new Date().toISOString(),
    status: "uploading",
    processed: 0,
    revision: 0,
    demoVersion: demo ? DEMO_VERSION : null,
    config: { ports: [], heuristic: false, mappings: [], decodeAs: [] },
    queries: new Map(),
    relationQueries: new Map(),
    processes: new Set(),
  };
  captures.set(id, c);
  return c;
}
function json(res, value, status = 200, req = null) {
  const payload = Buffer.from(JSON.stringify(value));
  const acceptEncoding = req?.headers?.["accept-encoding"] || "";
  if (payload.length >= 2048 && /\bgzip\b/i.test(acceptEncoding)) {
    const compressed = gzipSync(payload, { level: 4 });
    res.writeHead(status, {
      "Content-Type": "application/json; charset=utf-8",
      "Content-Encoding": "gzip",
      Vary: "Accept-Encoding",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    });
    return res.end(compressed);
  }
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
  });
  res.end(payload);
}
async function readJson(req, maxBytes = 64 * 1024) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > maxBytes)
      throw Object.assign(new Error("请求过大"), { status: 413 });
    chunks.push(buf);
  }
  const text = Buffer.concat(chunks).toString("utf8");
  try {
    return JSON.parse(text || "{}");
  } catch {
    throw new Error("JSON 格式不正确");
  }
}
function requestGuard(req) {
  const host = req.headers.host || "";
  const explicitAllowed = process.env.ALLOWED_HOSTS
    ? process.env.ALLOWED_HOSTS.split(",")
        .map((value) => value.trim())
        .filter(Boolean)
    : null;
  const localHosts = ["127.0.0.1", "localhost", "[::1]"];
  const allowed = explicitAllowed || [
    ...localHosts,
    listenHost,
    ...(listenHost === "0.0.0.0" || listenHost === "::" ? ["*"] : []),
  ];
  const hostname = host.replace(/:\d+$/, "");
  if (!allowed.includes("*") && !allowed.includes(hostname))
    throw Object.assign(
      new Error("不允许的 Host；外部部署需配置 ALLOWED_HOSTS"),
      { status: 403 },
    );
  if (req.headers.origin) {
    let origin;
    try {
      origin = new URL(req.headers.origin);
    } catch {
      throw Object.assign(new Error("不允许的跨站请求"), { status: 403 });
    }
    const same = origin.host === host;
    const originHostname = origin.hostname.includes(":")
      ? `[${origin.hostname}]`
      : origin.hostname;
    const devOriginAllowed =
      localHosts.includes(originHostname) ||
      originHostname === hostname ||
      (explicitAllowed &&
        !explicitAllowed.includes("*") &&
        explicitAllowed.includes(originHostname));
    const development =
      (devOriginAllowed && ["5173", "5174"].includes(origin.port)) ||
      (process.env.WEBSHARK_DEV_ORIGINS || "")
        .split(",")
        .map((v) => v.trim())
        .filter(Boolean)
        .includes(origin.origin);
    if (!same && !development)
      throw Object.assign(new Error("不允许的跨站请求"), { status: 403 });
  }
}
// Rebuild saved results when the TShark version or configured Lua files changed.
for (const c of captures.values())
  if (!engineError && c.status === "ready" && c.engineSignature !== engineSignature)
    schedule(c);
const server = http.createServer(async (req, res) => {
  try {
    requestGuard(req);
    const url = new URL(req.url, "http://localhost");
    const parts = url.pathname.split("/").filter(Boolean);
    const method = req.method;
    if (url.pathname === "/api/health")
      return json(res, {
        ready: !engineError,
        version: engineVersion,
        error: engineError,
        node: process.version,
        maxUpload,
        codecs,
        luaScripts: luaScriptNames(),
        filterSession: filterSessionStatus(),
      });
    if (parts[0] === "api") {
      if (url.pathname === "/api/fields")
        return json(
          res,
          suggestFields((url.searchParams.get("q") || "").slice(0, 100)),
        );
      if (url.pathname === "/api/captures" && method === "GET")
        return json(
          res,
          [...captures.values()]
            .sort((a, b) => b.created.localeCompare(a.created))
            .map(snapshot),
        );
      if (url.pathname === "/api/tasks" && method === "GET")
        return json(res, {
          concurrency: jobLimit,
          active: jobCount,
          tasks: [...captures.values()].map(snapshot),
        });
      if (url.pathname === "/api/compose" && method === "POST") {
        const data = buildCapture(await readJson(req));
        res.writeHead(200, {
          "Content-Type": "application/vnd.tcpdump.pcap",
          "Content-Disposition": 'attachment; filename="synthetic.pcap"',
        });
        return res.end(data);
      }
      if (url.pathname === "/api/compare" && method === "POST") {
        const body = await readJson(req),
          a = getCapture(body.a),
          b = getCapture(body.b);
        return json(res, await compareIndexes(a.index, b.index, body));
      }
      if (url.pathname === "/api/demo" && method === "POST") {
        requireEngine();
        const rawPacketCount = url.searchParams.get("count");
        if (rawPacketCount !== null) {
          const packetCount = Number(rawPacketCount);
          if (
            !Number.isInteger(packetCount) ||
            packetCount < 1 ||
            packetCount > 10000
          )
            throw new Error("count 必须是 1 到 10000 之间的整数");
          const c = await newCapture(
            `webshark-${packetCount}-packet.pcap`,
            true,
          );
          const data = buildCapture({ count: packetCount });
          c.demoPacketCount = packetCount;
          c.size = data.length;
          await writeFile(join(c.dir, "capture.pcap"), data);
          schedule(c);
          return json(res, snapshot(c), 202);
        }
        const existing = [...captures.values()].find(
          (c) => c.demo && c.status === "ready",
        );
        if (existing && existing.demoVersion === DEMO_VERSION)
          return json(res, snapshot(existing));
        if (existing) {
          const data = buildDemoPcap();
          existing.demoVersion = DEMO_VERSION;
          existing.status = "ready";
          existing.error = null;
          existing.processed = 0;
          existing.config = {
            ports: [20000],
            heuristic: false,
            mappings: [],
            decodeAs: [],
          };
          existing.revision = (existing.revision || 0) + 1;
          existing.size = data.length;
          await writeFile(join(existing.dir, "capture.pcap"), data);
          schedule(existing);
          return json(res, snapshot(existing), 202);
        }
        const c = await newCapture("webshark-demo.pcap", true);
        const data = buildDemoPcap();
        c.size = data.length;
        c.config.ports = [20000];
        await writeFile(join(c.dir, "capture.pcap"), data);
        schedule(c);
        return json(res, snapshot(c), 202);
      }
      if (url.pathname === "/api/captures" && method === "POST") {
        requireEngine();
        const name = decodeURIComponent(
          req.headers["x-file-name"] || "capture.pcap",
        );
        if (Number(req.headers["content-length"]) > maxUpload)
          throw Object.assign(new Error(`文件超过上限 ${maxUpload} 字节`), {
            status: 413,
          });
        const c = await newCapture(name);
        try {
          let size = 0;
          let header = Buffer.alloc(0);
          const meter = new Transform({
            transform(chunk, enc, cb) {
              size += chunk.length;
              c.size = size;
              if (header.length < 32)
                header = Buffer.concat([header, chunk]).subarray(0, 32);
              cb(
                size > maxUpload ? new Error("文件超过上传限制") : null,
                chunk,
              );
            },
          });
          await pipeline(
            req,
            meter,
            createWriteStream(join(c.dir, "capture.pcap"), { mode: 0o600 }),
          );
          const format = detectCaptureFormat(header);
          if (!format)
            throw Object.assign(
              new Error("文件头不是受支持的 PCAP 或 PCAPNG 抓包文件"),
              { status: 400 },
            );
          schedule(c);
          return json(res, snapshot(c), 202);
        } catch (e) {
          captures.delete(c.id);
          await rm(c.dir, { recursive: true, force: true });
          throw e;
        }
      }
      if (parts[1] === "captures" && parts[2]) {
        const c = getCapture(parts[2], false);
        const action = parts[3];
        if (!action && method === "GET") return json(res, snapshot(c));
        if (action === "retry" && method === "POST") {
          requireEngine();
          schedule(c);
          return json(res, snapshot(c), 202);
        }
        if (["pause", "resume"].includes(action) && method === "POST") {
          if (process.platform === "win32")
            throw new Error("此系统不支持暂停解析进程，可取消后重试");
          if (action === "pause") {
            if (!["queued", "indexing"].includes(c.status))
              throw new Error("当前任务不能暂停");
            c.paused = true;
            c.status = "paused";
            for (const proc of c.processes) proc.kill("SIGSTOP");
            log(c, "用户暂停任务");
          } else {
            if (c.status !== "paused") throw new Error("当前任务未暂停");
            c.paused = false;
            c.status = c.jobRunning ? "indexing" : "queued";
            for (const proc of c.processes) proc.kill("SIGCONT");
            log(c, "用户继续任务");
            drainJobs();
          }
          await save(c);
          return json(res, snapshot(c));
        }
        if (action === "progress-packets" && method === "GET") {
          const partial = c.status === "ready" ? c.index : c.partialIndex;
          if (!partial)
            return json(res, { packets: [], total: 0, partial: true });
          const page = Math.max(0, Math.floor(Number(url.searchParams.get("page")) || 0));
          const size = Math.min(1000, Math.max(1, Math.floor(Number(url.searchParams.get("size")) || 100)));
          return json(res, {
            packets: await pageFromIndex(partial, page, size),
            total: partial.count,
            partial: c.status !== "ready",
            revision: c.revision,
            bytes: partial.summary?.bytes || 0,
          });
        }
        if (!action && method === "DELETE") {
          c.cancelled = true;
          for (const p of c.processes) p.kill("SIGKILL");
          captures.delete(c.id);
          await rm(c.dir, { recursive: true, force: true });
          return json(res, { ok: true });
        }
        if (action === "cancel" && method === "POST") {
          c.cancelled = true;
          for (const p of c.processes) p.kill("SIGKILL");
          c.status = "cancelled";
          log(c, "用户取消任务");
          await save(c);
          return json(res, snapshot(c));
        }
        getCapture(c.id, true);
        requireEngine();
        if (action === "report" || action === "diagnostics") {
          const filter = url.searchParams.get("filter") || "";
          c.diagnosticsCache ||= new Map();
          let reportPromise = c.diagnosticsCache.get(filter);
          if (!reportPromise) {
            while (c.diagnosticsCache.size >= 4) {
              const oldest = c.diagnosticsCache.keys().next().value;
              c.diagnosticsCache.delete(oldest);
            }
            reportPromise = resolveFilter(c, filter)
              .then((resolved) => diagnose(resolved.index))
              .catch((error) => {
                if (c.diagnosticsCache?.get(filter) === reportPromise)
                  c.diagnosticsCache.delete(filter);
                throw error;
              });
            c.diagnosticsCache.set(filter, reportPromise);
          }
          const report = await reportPromise;
          if (url.searchParams.get("format") === "html") {
            const html = Buffer.from(reportHtml(report, c.name));
            const acceptEncoding = req.headers["accept-encoding"] || "";
            if (html.length >= 2048 && /\bgzip\b/i.test(acceptEncoding)) {
              res.writeHead(200, {
                "Content-Type": "text/html; charset=utf-8",
                "Content-Encoding": "gzip",
                Vary: "Accept-Encoding",
                "Content-Disposition":
                  'attachment; filename="webtshark-report.html"',
              });
              return res.end(gzipSync(html, { level: 4 }));
            }
            res.writeHead(200, {
              "Content-Type": "text/html; charset=utf-8",
              "Content-Disposition":
                'attachment; filename="webtshark-report.html"',
            });
            return res.end(html);
          }
          return json(res, report, 200, req);
        }
        if (action === "traffic" && method === "GET") {
          const filter = url.searchParams.get("filter") || "";
          const { index } = await resolveFilter(c, filter);
          return json(
            res,
            {
              filter,
              count: index.count,
              interval: index.summary.interval,
              activity: index.summary.activity,
            },
            200,
            req,
          );
        }
        if (action === "sip-media" && method === "GET") {
          if (!c.sipMediaCache) {
            c.sipMediaCache = (async () => {
              const calls = new Map();
              for await (const packet of indexRecords(c.index)) {
                const id = packet.fields?.["sip.Call-ID"];
                const raw = packet.fields?.["sip.msg_body"] || "";
                if (!id || !raw) continue;
                const body = /^(?:[0-9a-f]{2}:?)+$/i.test(raw)
                  ? Buffer.from(raw.replaceAll(":", ""), "hex").toString("utf8")
                  : raw;
                const address = body.match(/^c=IN IP[46]\s+([^\s]+)/m)?.[1];
                const ports = [...body.matchAll(/^m=(?:audio|video)\s+(\d+)\b/gm)]
                  .map((match) => Number(match[1]))
                  .filter((port) => port > 0);
                if (!ports.length || !address) continue;
                if (!calls.has(id) && calls.size >= 2000) continue;
                const call = calls.get(id) || { id, media: [] };
                for (const port of ports)
                  if (
                    !call.media.some(
                      (item) => item.address === address && item.port === port,
                    )
                  )
                    call.media.push({ address, port });
                calls.set(id, call);
              }
              return { calls: [...calls.values()] };
            })().catch((error) => {
              c.sipMediaCache = null;
              throw error;
            });
          }
          return json(res, await c.sipMediaCache, 200, req);
        }
        if (action === "locate" && method === "GET") {
          const requestedFilter = url.searchParams.get("filter") || "";
          const resolved = await resolveFilter(c, requestedFilter);
          const idx = resolved.index;
          const target = Number(url.searchParams.get("no")) || 0,
            time = Number(url.searchParams.get("time"));
          const mode = url.searchParams.get("mode") || "number",
            size = Math.min(
              1000,
              Math.max(1, Number(url.searchParams.get("size")) || 100),
            );
          const rawText = url.searchParams.get("text") || "";
          const text = rawText.toLowerCase();
          const searchType = url.searchParams.get("searchType") || "text";
          const direction = url.searchParams.get("direction") === "prev" ? "prev" : "next";
          const wrap = url.searchParams.get("wrap") !== "0";
          if (idx === c.index && idx.kind !== "selection") {
            if (mode === "number") {
              if (Number.isInteger(target) && target >= 1 && target <= idx.count)
                return json(res, {
                  no: target,
                  page: Math.floor((target - 1) / size),
                });
              throw Object.assign(new Error("未找到匹配数据包"), { status: 404 });
            }
            if (mode === "time" && Number.isFinite(time) && idx.count > 0) {
              const blocks = Math.ceil(idx.count / 100);
              let lo = 0,
                hi = blocks - 1,
                candidateBlock = blocks;
              while (lo <= hi) {
                const mid = (lo + hi) >>> 1;
                const blockPackets = await pageFromIndex(idx, mid, 100);
                if (blockPackets.length && blockPackets.at(-1).time >= time) {
                  candidateBlock = mid;
                  hi = mid - 1;
                } else {
                  lo = mid + 1;
                }
              }
              if (candidateBlock < blocks) {
                const blockPackets = await pageFromIndex(idx, candidateBlock, 100);
                for (let i = 0; i < blockPackets.length; i++) {
                  if (blockPackets[i].time >= time) {
                    const row = candidateBlock * 100 + i;
                    return json(res, {
                      no: blockPackets[i].no,
                      page: Math.floor(row / size),
                    });
                  }
                }
              }
              throw Object.assign(new Error("未找到匹配数据包"), { status: 404 });
            }
          }
          if (mode === "search") {
            if (!rawText.trim())
              throw Object.assign(new Error("请输入查找内容"), { status: 400 });
            if (searchType === "hex" || searchType === "filter") {
              let searchExpr = rawText.trim();
              if (searchType === "hex") {
                const cleaned = rawText
                  .trim()
                  .replace(/0x/gi, "")
                  .replace(/[\s:-]+/g, "");
                if (!/^[0-9a-f]{2,}$/i.test(cleaned) || cleaned.length % 2 !== 0) {
                  throw Object.assign(
                    new Error(
                      "十六进制格式无效（请输入偶数位 0-9/A-F 字节序列，如 49 4e 56）",
                    ),
                    { status: 400 },
                  );
                }
                const bytes = cleaned.match(/.{2}/g).join(":");
                searchExpr = `frame contains ${bytes}`;
              }
              const combined = resolved.filter
                ? `(${resolved.filter}) && (${searchExpr})`
                : searchExpr;
              const matches = await searchFrameNumbers(c, combined);
              if (!matches.length)
                throw Object.assign(new Error("未找到匹配数据包"), {
                  status: 404,
                });
              let matchedNo = null;
              let wrapped = false;
              if (direction === "prev") {
                for (let i = matches.length - 1; i >= 0; i--) {
                  if (matches[i] < target) {
                    matchedNo = matches[i];
                    break;
                  }
                }
                if (matchedNo === null && wrap) {
                  matchedNo = matches[matches.length - 1];
                  wrapped = true;
                }
              } else {
                for (let i = 0; i < matches.length; i++) {
                  if (matches[i] > target) {
                    matchedNo = matches[i];
                    break;
                  }
                }
                if (matchedNo === null && wrap) {
                  matchedNo = matches[0];
                  wrapped = true;
                }
              }
              if (matchedNo === null)
                throw Object.assign(new Error("未找到匹配数据包"), {
                  status: 404,
                });
              let page = 0;
              if (idx === c.index && idx.kind !== "selection") {
                page = Math.floor((matchedNo - 1) / size);
              } else {
                let row = 0;
                for await (const p of indexRecords(idx)) {
                  if (p.no === matchedNo) {
                    page = Math.floor(row / size);
                    break;
                  }
                  row++;
                }
              }
              return json(res, {
                no: matchedNo,
                page,
                wrapped,
                totalMatches: matches.length,
              });
            }
            let row = 0;
            let firstMatch = null;
            let lastMatch = null;
            let firstAfter = null;
            let lastBefore = null;
            let totalMatches = 0;
            for await (const p of indexRecords(idx)) {
              let matched =
                String(p.info || "").toLowerCase().includes(text) ||
                String(p.protocol || "").toLowerCase().includes(text) ||
                String(p.source || "").toLowerCase().includes(text) ||
                String(p.destination || "").toLowerCase().includes(text);
              if (!matched && p.fields) {
                for (const key in p.fields) {
                  if (
                    key.toLowerCase().includes(text) ||
                    String(p.fields[key]).toLowerCase().includes(text)
                  ) {
                    matched = true;
                    break;
                  }
                }
              }
              if (matched) {
                totalMatches++;
                const hit = { no: p.no, page: Math.floor(row / size) };
                if (!firstMatch) firstMatch = hit;
                lastMatch = hit;
                if (p.no > target && !firstAfter) firstAfter = hit;
                if (p.no < target) lastBefore = hit;
              }
              row++;
            }
            if (!totalMatches)
              throw Object.assign(new Error("未找到匹配数据包"), {
                status: 404,
              });
            if (direction === "prev") {
              if (lastBefore)
                return json(res, { ...lastBefore, wrapped: false, totalMatches });
              if (wrap && lastMatch)
                return json(res, { ...lastMatch, wrapped: true, totalMatches });
            } else {
              if (firstAfter)
                return json(res, { ...firstAfter, wrapped: false, totalMatches });
              if (wrap && firstMatch)
                return json(res, { ...firstMatch, wrapped: true, totalMatches });
            }
            throw Object.assign(new Error("未找到匹配数据包"), { status: 404 });
          }
          let row = 0;
          for await (const p of indexRecords(idx)) {
            let matched = false;
            if (mode === "number") matched = p.no === target;
            else if (mode === "time") matched = p.time >= time;
            else if (mode === "issue")
              matched = p.no > target && Boolean(p.issue || p.expert);
            if (matched)
              return json(res, { no: p.no, page: Math.floor(row / size) });
            row++;
          }
          throw Object.assign(new Error("未找到匹配数据包"), { status: 404 });
        }
        if (action === "config" && method === "PUT") {
          const config = validateConfig(await readJson(req));
          schedule(c, config);
          return json(res, snapshot(c), 202);
        }
        if (action === "packets" && !parts[4] && method === "GET") {
          const requestedFilter = url.searchParams.get("filter") || "";
          const requestedFields = url.searchParams
            .getAll("field")
            .flatMap((value) => value.split(","))
            .map((value) => value.trim())
            .filter(Boolean);
          const resolved = await resolveFilter(
            c,
            requestedFilter,
            requestedFields,
          );
          const index = resolved.index;
          const page = Math.max(0, Number(url.searchParams.get("page")) || 0);
          const rawSize = url.searchParams.get("size");
          const requestedSize = rawSize?.trim() ? Number(rawSize) : NaN;
          const pageSize = Number.isFinite(requestedSize)
            ? Math.min(1000, Math.max(1, Math.floor(requestedSize)))
            : 100;
          const sortField = url.searchParams.get("sort") || "";
          const sortDirection =
            url.searchParams.get("direction") === "desc" ? "desc" : "asc";
          const sort =
            sortField &&
            !(sortField === "frame.number" && sortDirection === "asc")
              ? { field: sortField, direction: sortDirection }
              : null;
          const packets = await pageFromIndex(index, page, pageSize, sort);
          const previous = page > 0
            ? (await pageFromIndex(index, page * pageSize - 1, 1, sort))[0]
            : null;
          let previousTime = previous?.time;
          for (const packet of packets) {
            packet.deltaDisplayed = Number.isFinite(previousTime)
              ? packet.time - previousTime
              : null;
            previousTime = packet.time;
          }
          if (url.searchParams.get("capturedDelta") === "1" && packets.length) {
            const reader = await frameReader(c.index);
            try {
              for (const packet of [...packets].sort((a, b) => a.no - b.no))
                packet.deltaCaptured = packet.no > 1
                  ? packet.time - (await reader.get(packet.no - 1)).record.time
                  : null;
            } finally { await reader.close(); }
          }
          return json(
            res,
            {
              packets,
              total: index.count,
              bytes: index.summary.bytes,
              page,
              pageSize,
              relation: resolved.relation,
            },
            200,
            req,
          );
        }
        if (action === "packets" && parts[4])
          return json(res, await packetDetail(c, Number(parts[4])), 200, req);
        if (action === "stream")
          return json(
            res,
            await followStream(
              c,
              url.searchParams.get("transport"),
              Number(url.searchParams.get("index")),
            ),
            200,
            req,
          );
        if (action === "audio") {
          const streamIndex = Number(url.searchParams.get("stream"));
          if (!Number.isInteger(streamIndex) || streamIndex < 0)
            throw new Error("RTP 媒体流参数无效");
          const wave = await audioFor(c, streamIndex);
          res.writeHead(200, {
            "Content-Type": "audio/wav",
            "Content-Length": wave.length,
            "Content-Disposition": `inline; filename="rtp-stream-${streamIndex}.wav"`,
            "Cache-Control": "no-store",
          });
          return res.end(wave);
        }
        if (action === "waveform" && method === "GET")
          return json(
            res,
            await waveformFor(c, Number(url.searchParams.get("stream"))),
            200,
            req,
          );
        if (action === "export" && (method === "GET" || method === "POST")) {
          const filter =
            method === "POST"
              ? String((await readJson(req, 256 * 1024)).filter || "")
              : url.searchParams.get("filter") || "";
          const maxFilterLen = method === "POST" ? 128 * 1024 : 4096;
          if (filter.length > maxFilterLen) throw new Error("过滤表达式过长");
          const resolved =
            filter.length <= 4096
              ? await resolveFilter(c, filter)
              : { relation: null };
          const path = join(c.dir, `${randomUUID()}.pcapng`);
          try {
            await exportCapture(
              c,
              resolved.relation ? resolved.relation.expandedFilter : filter,
              path,
              resolved.relation?.decodeAs || [],
            );
            res.writeHead(200, {
              "Content-Type": "application/vnd.tcpdump.pcap",
              "Content-Disposition":
                'attachment; filename="webshark-filtered.pcapng"',
            });
            await pipeline(createReadStream(path), res);
          } finally {
            await rm(path, { force: true });
          }
          return;
        }
      }
      return json(res, { error: "接口不存在" }, 404);
    }
    const dist = join(root, "dist");
    const path = resolve(dist, "." + decodeURIComponent(url.pathname));
    if (path !== dist && !path.startsWith(dist + "/"))
      throw Object.assign(new Error("路径无效"), { status: 403 });
    let target = path;
    try {
      if ((await stat(target)).isDirectory())
        target = join(target, "index.html");
    } catch {
      target = join(dist, "index.html");
    }
    const types = {
      ".html": "text/html; charset=utf-8",
      ".js": "text/javascript",
      ".css": "text/css",
      ".svg": "image/svg+xml",
      ".woff2": "font/woff2",
      ".png": "image/png",
    };
    const isHashedAsset = target.startsWith(join(dist, "assets") + "/");
    res.writeHead(200, {
      "Content-Type": types[extname(target)] || "application/octet-stream",
      "Cache-Control": isHashedAsset
        ? "public, max-age=31536000, immutable"
        : "no-cache",
      "X-Content-Type-Options": "nosniff",
    });
    await pipeline(createReadStream(target), res);
  } catch (e) {
    if (!res.headersSent) json(res, { error: e.message }, e.status || 400);
    else res.destroy();
  }
});
server.requestTimeout = 15 * 60 * 1000;
server.headersTimeout = 30000;
server.listen(listenPort, listenHost, () => {
  const address = server.address();
  const port =
    typeof address === "object" && address ? address.port : listenPort;
  console.log(
    `WebShark API: http://${listenHost}:${port} · ${engineError || engineVersion}`,
  );
  if (listenHost === "0.0.0.0" || listenHost === "::")
    console.warn(
      "WebShark API is reachable on all network interfaces; set ALLOWED_HOSTS or use --host to restrict access.",
    );
});
for (const signal of ["SIGINT", "SIGTERM"])
  process.on(signal, () => {
    stopAll();
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 1000).unref();
  });

"use strict";

/**
 * Pi Vision — 让模型直接看到本地图片。
 * 图片数据通过 Agent 工具结果的 images 内容块返回；不解码像素。
 */

const fsp = require("node:fs/promises");
const path = require("node:path");

const MAX_BYTES = 8 * 1024 * 1024;
const MAX_MB_LIMIT = 32;
const MAX_SCAN_ENTRIES = 5000;

const MIME = {
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".webp": "image/webp",
  ".gif": "image/gif",
  ".bmp": "image/bmp",
  ".avif": "image/avif",
};

const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

function denyReason(file) {
  const normalized = String(file).replace(/\\/g, "/");
  const segments = normalized.split("/").filter(Boolean).map((segment) => segment.toLowerCase());
  if (segments.some((segment) => segment === ".ssh" || segment === ".aws" || segment === ".git" || segment.startsWith(".env"))) {
    return "凭据类路径不允许读取";
  }
  if (segments.some((segment) => /\.(pem|key|p12)$/i.test(segment))) {
    return "凭据类路径不允许读取";
  }
  return null;
}

function mimeOf(file) {
  return MIME[path.extname(String(file)).toLowerCase()] || null;
}

function fmtBytes(n) {
  if (n < 1024) return n + " B";
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KiB";
  return (n / (1024 * 1024)).toFixed(2) + " MiB";
}

function isValidImageHeader(buffer, ext) {
  if (ext === ".png") return buffer.length >= 8 && buffer.subarray(0, 8).equals(PNG_SIGNATURE);
  if (ext === ".jpg" || ext === ".jpeg") return buffer.length >= 3 && buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff;
  if (ext === ".gif") return buffer.length >= 6 && (buffer.toString("ascii", 0, 6) === "GIF87a" || buffer.toString("ascii", 0, 6) === "GIF89a");
  if (ext === ".bmp") return buffer.length >= 2 && buffer.toString("ascii", 0, 2) === "BM";
  if (ext === ".webp") return buffer.length >= 12 && buffer.toString("ascii", 0, 4) === "RIFF" && buffer.toString("ascii", 8, 12) === "WEBP";
  if (ext === ".avif") {
    if (buffer.length < 16 || buffer.toString("ascii", 4, 8) !== "ftyp") return false;
    const boxSize = buffer.readUInt32BE(0);
    const end = Math.min(buffer.length, boxSize >= 16 ? boxSize : buffer.length, 128);
    for (let i = 8; i + 4 <= end; i += 4) {
      const brand = buffer.toString("ascii", i, i + 4);
      if (brand === "avif" || brand === "avis") return true;
    }
    return false;
  }
  return false;
}

/** 只解析文件头拿宽高，不解码像素。 */
function sizeOf(buffer, ext) {
  try {
    if (ext === ".png" && buffer.length >= 24 && isValidImageHeader(buffer, ext)) {
      return { w: buffer.readUInt32BE(16), h: buffer.readUInt32BE(20) };
    }
    if (ext === ".gif" && buffer.length >= 10 && isValidImageHeader(buffer, ext)) {
      return { w: buffer.readUInt16LE(6), h: buffer.readUInt16LE(8) };
    }
    if (ext === ".bmp" && buffer.length >= 26 && isValidImageHeader(buffer, ext)) {
      return { w: Math.abs(buffer.readInt32LE(18)), h: Math.abs(buffer.readInt32LE(22)) };
    }
    if ((ext === ".jpg" || ext === ".jpeg") && isValidImageHeader(buffer, ext)) {
      const startOfFrame = new Set([0xc0, 0xc1, 0xc2, 0xc3, 0xc5, 0xc6, 0xc7, 0xc9, 0xca, 0xcb, 0xcd, 0xce, 0xcf]);
      let i = 2;
      while (i < buffer.length - 3) {
        if (buffer[i] !== 0xff) { i += 1; continue; }
        while (i < buffer.length && buffer[i] === 0xff) i += 1;
        if (i >= buffer.length) break;
        const marker = buffer[i++];
        if (marker === 0xd9 || marker === 0xda) break;
        if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) continue;
        if (i + 2 > buffer.length) break;
        const length = buffer.readUInt16BE(i);
        if (length < 2 || i + length > buffer.length) break;
        if (startOfFrame.has(marker) && length >= 7) {
          return { h: buffer.readUInt16BE(i + 3), w: buffer.readUInt16BE(i + 5) };
        }
        i += length;
      }
    }
    if (ext === ".webp" && buffer.length >= 30 && isValidImageHeader(buffer, ext)) {
      const kind = buffer.toString("ascii", 12, 16);
      if (kind === "VP8X") return { w: 1 + buffer.readUIntLE(24, 3), h: 1 + buffer.readUIntLE(27, 3) };
      if (kind === "VP8 ") return { w: buffer.readUInt16LE(26) & 0x3fff, h: buffer.readUInt16LE(28) & 0x3fff };
      if (kind === "VP8L") {
        const packed = buffer.readUInt32LE(21);
        return { w: (packed & 0x3fff) + 1, h: ((packed >> 14) & 0x3fff) + 1 };
      }
    }
  } catch {
    /* 头解析失败时尺寸未知；格式头仍会单独校验。 */
  }
  return null;
}

function stripQuotes(value) {
  const text = value.trim();
  if (text.length >= 2 && ((text[0] === '"' && text.at(-1) === '"') || (text[0] === "'" && text.at(-1) === "'"))) {
    return text.slice(1, -1).trim();
  }
  return text;
}

async function workspaceRoot() {
  try {
    const workspace = await pi.workspace.get();
    if (typeof workspace?.path === "string" && workspace.path.trim()) return path.resolve(workspace.path.trim());
  } catch {
    /* 没有活动工作区时使用进程当前目录。 */
  }
  return process.cwd();
}

async function resolveInput(raw, { allowRelative = true } = {}) {
  if (typeof raw !== "string") throw new Error("路径必须是文本");
  const input = stripQuotes(raw);
  if (!input) throw new Error("需要图片路径");

  if (path.isAbsolute(input)) return path.normalize(input);
  if (!allowRelative) throw new Error("请提供绝对路径");

  const root = await workspaceRoot();
  const candidate = path.resolve(root, input);
  const relative = path.relative(root, candidate);
  if (relative === ".." || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) {
    throw new Error("相对路径必须位于当前工作区内");
  }
  return candidate;
}

function sameFile(a, b) {
  if (a.ino !== 0 || b.ino !== 0) return a.dev === b.dev && a.ino === b.ino;
  return a.size === b.size && a.mtimeMs === b.mtimeMs;
}

/** 解析真实路径、复核符号链接目标，并将实际读取量硬限制在 limit + 1 字节内。 */
async function readBounded(file, limit) {
  let canonical;
  try {
    canonical = await fsp.realpath(file);
  } catch {
    throw new Error("文件不存在或不可读: " + file);
  }

  const denied = denyReason(canonical);
  if (denied) throw new Error(denied);

  let before;
  try {
    before = await fsp.lstat(canonical);
  } catch {
    throw new Error("文件不存在或不可读: " + canonical);
  }
  if (before.isSymbolicLink()) throw new Error("不读取符号链接目标");

  let handle;
  try {
    handle = await fsp.open(canonical, "r");
    const opened = await handle.stat();
    if (!opened.isFile()) throw new Error("不是普通文件: " + canonical);
    if (!sameFile(before, opened)) throw new Error("文件在打开时发生变化，请重试");
    if (opened.size > limit) {
      throw new Error(`图片 ${fmtBytes(opened.size)} 超过上限 ${fmtBytes(limit)}；可通过 maxMb 放宽（最多 ${MAX_MB_LIMIT} MiB）`);
    }

    const confirmedPath = await fsp.realpath(canonical);
    if (confirmedPath !== canonical) throw new Error("文件路径在打开时发生变化，请重试");
    const buffer = Buffer.alloc(limit + 1);
    let total = 0;
    while (total < buffer.length) {
      const { bytesRead } = await handle.read(buffer, total, buffer.length - total, total);
      if (bytesRead === 0) break;
      total += bytesRead;
    }
    if (total > limit) throw new Error(`图片读取量超过上限 ${fmtBytes(limit)}`);
    return { buffer: buffer.subarray(0, total), canonical };
  } catch (error) {
    if (error?.code === "ENOENT" || error?.code === "EACCES" || error?.code === "EPERM") {
      throw new Error("文件不存在或不可读: " + canonical);
    }
    throw error;
  } finally {
    await handle?.close().catch(() => {});
  }
}

async function readImage(args) {
  const requestedMb = args?.maxMb === undefined ? NaN : Number(args.maxMb);
  const requestedBytes = Number.isFinite(requestedMb) && requestedMb > 0
    ? Math.floor(Math.min(requestedMb, MAX_MB_LIMIT) * 1024 * 1024)
    : MAX_BYTES;
  const limit = Math.max(1, requestedBytes);
  const file = await resolveInput(args?.path);
  const ext = path.extname(file).toLowerCase();
  const mimeType = mimeOf(file);
  if (!mimeType) {
    throw new Error(`不支持的图片类型: ${ext || "(无扩展名)"}；支持 ${Object.keys(MIME).join(" ")}`);
  }

  const { buffer, canonical } = await readBounded(file, limit);
  if (!isValidImageHeader(buffer, ext)) throw new Error(`文件内容与 ${ext} 图片格式不匹配`);
  const size = sizeOf(buffer, ext);
  const dims = size ? `${size.w}×${size.h}` : "尺寸未知";
  const largeImageNote = size && size.w * size.h > 4_000_000 ? `注意: 这张图 ${dims}，可能占用较多上下文。` : "";

  return {
    text: [
      `已载入图片: ${path.basename(canonical)}`,
      `路径: ${canonical}`,
      `尺寸: ${dims}`,
      `类型: ${mimeType}`,
      `大小: ${fmtBytes(buffer.length)}`,
      "",
      "画面已作为图像内容块附加，直接看即可。",
      "如果你读不到图像内容，说明当前会话的模型不支持视觉输入 —— 改用文字描述或 OCR 结果。",
      largeImageNote,
    ].filter(Boolean).join("\n"),
    images: [{ mimeType, data: buffer.toString("base64") }],
  };
}

async function listRecentImages(args) {
  let rawDir = args?.dir;
  if (rawDir === undefined || rawDir === null || rawDir === "") {
    rawDir = await workspaceRoot();
  }
  const requestedDir = await resolveInput(rawDir);

  let dir;
  try {
    dir = await fsp.realpath(requestedDir);
  } catch {
    throw new Error("目录不可读: " + requestedDir);
  }
  const denied = denyReason(dir);
  if (denied) throw new Error(denied);

  const wanted = Number(args?.limit);
  const limit = Math.trunc(Math.min(Math.max(Number.isFinite(wanted) ? wanted : 20, 1), 100));
  const files = [];
  let scanned = 0;
  let truncated = false;
  let directory;

  try {
    directory = await fsp.opendir(dir);
    for await (const entry of directory) {
      if (scanned >= MAX_SCAN_ENTRIES) {
        truncated = true;
        break;
      }
      scanned += 1;
      if (!entry.isFile() || !mimeOf(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (denyReason(full)) continue;
      try {
        const stat = await fsp.stat(full);
        if (stat.isFile()) files.push({ path: full, name: entry.name, bytes: stat.size, mtime: stat.mtimeMs });
      } catch {
        /* 文件可能在扫描期间被移动，跳过即可。 */
      }
    }
  } catch {
    throw new Error("目录不可读: " + dir);
  } finally {
    await directory?.close().catch(() => {});
  }

  files.sort((a, b) => b.mtime - a.mtime);
  const top = files.slice(0, limit);
  if (top.length === 0) {
    return { text: truncated ? `已扫描前 ${MAX_SCAN_ENTRIES} 项，未发现图片: ${dir}` : `目录里没有图片: ${dir}` };
  }

  return {
    text: [
      `最近 ${top.length} 张图片（${dir}）:`,
      ...top.map((file, index) => {
        const when = new Date(file.mtime).toISOString().replace("T", " ").slice(0, 19);
        return `${index + 1}. ${file.name} — ${fmtBytes(file.bytes)} — ${when}\n   ${file.path}`;
      }),
      truncated ? `已限制扫描前 ${MAX_SCAN_ENTRIES} 项，结果可能不包含目录中更晚的图片。` : "",
      "",
      "用 read_image 传上面对应的路径即可看到画面。",
    ].filter(Boolean).join("\n"),
  };
}

const READ_IMAGE_DESCRIPTION = "读取本地图片并让模型直接看到画面内容（png/jpg/jpeg/webp/gif/bmp/avif）。用于查看用户粘贴的截图、UI 截图、设计稿、报错弹窗等任何以图给出的信息。支持绝对路径或当前工作区内的相对路径。";
const LIST_IMAGES_DESCRIPTION = "列出指定目录（默认当前工作区）中最近修改的图片；仅扫描该目录的直接子项，最多检查 5000 项并返回最多 100 条。";

async function onLoad() {
  const registered = [];
  try {
    await pi.agent.registerTool({
      name: "read_image",
      description: READ_IMAGE_DESCRIPTION,
      risk: "medium",
      schema: {
        type: "object",
        additionalProperties: false,
        properties: {
          path: { type: "string", minLength: 1, maxLength: 4096, description: "图片路径。支持绝对路径或当前工作区内的相对路径。" },
          maxMb: { type: "number", minimum: 0.1, maximum: MAX_MB_LIMIT, description: "可选，覆盖默认 8 MiB 上限，最大 32 MiB。" },
        },
        required: ["path"],
      },
      execute: async (args) => readImage(args),
    });
    registered.push("read_image");

    await pi.agent.registerTool({
      name: "list_recent_images",
      description: LIST_IMAGES_DESCRIPTION,
      risk: "medium",
      schema: {
        type: "object",
        additionalProperties: false,
        properties: {
          dir: { type: "string", maxLength: 4096, description: "要扫描的目录；留空则使用当前工作区根目录。相对路径必须位于工作区内。" },
          limit: { type: "integer", minimum: 1, maximum: 100, description: "最多返回多少条，默认 20，上限 100。" },
        },
        required: [],
      },
      execute: async (args) => listRecentImages(args),
    });
    registered.push("list_recent_images");
  } catch (error) {
    await Promise.all(registered.map((name) => pi.agent.unregisterTool(name).catch(() => {})));
    throw error;
  }
}

async function onUnload() {
  await Promise.all([
    pi.agent.unregisterTool("read_image").catch(() => {}),
    pi.agent.unregisterTool("list_recent_images").catch(() => {}),
  ]);
}

module.exports = { onLoad, onUnload, readImage, listRecentImages, sizeOf, denyReason, isValidImageHeader, resolveInput };

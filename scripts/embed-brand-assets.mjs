import { createHash } from "node:crypto";
import {
  closeSync, constants, fstatSync, mkdtempSync, openSync, readFileSync, readSync, renameSync,
  rmSync, writeFileSync
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { Resvg } from "@resvg/resvg-js";
import { SaxesParser } from "saxes";

const SVG_NAMESPACE = "http://www.w3.org/2000/svg";
const MAX_SVG_BYTES = 64 * 1024;
const MAX_SVG_DIMENSION = 4096;
const MAX_PNG_BYTES = 160 * 1024;
const MAX_ICO_BYTES = 20 * 1024;
const PNG_SIZE = 180;
const ICO_SIZES = [16, 32, 48];
const SHAPES = new Set(["path", "rect", "circle", "ellipse", "line", "polygon", "polyline"]);
const GRADIENTS = new Set(["linearGradient", "radialGradient"]);
const LABELS = new Set(["title", "desc"]);
const OTHER_ELEMENTS = new Set(["g", "defs", "stop", ...SHAPES, ...GRADIENTS, ...LABELS]);
const ATTRIBUTES = new Set([
  "id", "role", "aria-label", "aria-labelledby", "aria-describedby", "aria-hidden",
  "x", "y", "width", "height", "viewBox", "preserveAspectRatio",
  "x1", "y1", "x2", "y2", "cx", "cy", "r", "rx", "ry", "fx", "fy", "fr", "d", "points",
  "fill", "fill-opacity", "fill-rule", "stroke", "stroke-opacity", "stroke-width",
  "stroke-linecap", "stroke-linejoin", "stroke-miterlimit", "opacity", "transform",
  "color", "display", "visibility", "gradientUnits", "gradientTransform", "spreadMethod",
  "offset", "stop-color", "stop-opacity"
]);
const PAINT_ATTRIBUTES = new Set(["fill", "stroke", "color", "stop-color"]);
const ID = /^[A-Za-z_][\w.-]*$/;
const LOCAL_PAINT = /^url\(\s*(["']?)#([A-Za-z_][\w.-]*)\1\s*\)$/i;
const COLOR = /^(?:[a-z]+|#(?:[0-9a-f]{3,4}|[0-9a-f]{6}|[0-9a-f]{8})|(?:rgba?|hsla?)\([-+0-9.,%/\s]+\))$/i;
const SVG_NUMBER = "[+-]?(?:\\d+(?:\\.\\d*)?|\\.\\d+)(?:e[+-]?\\d+)?";
const SVG_LENGTH = new RegExp("^(" + SVG_NUMBER + ")(?:px)?$", "i");
const VIEW_BOX = new RegExp("^" + SVG_NUMBER + "(?:(?:\\s*,\\s*|\\s+)" + SVG_NUMBER + "){3}$", "i");

function readSvg(path) {
  const file = openSync(path, constants.O_RDONLY | constants.O_NONBLOCK);
  try {
    const stat = fstatSync(file);
    if (!stat.isFile() || stat.size > MAX_SVG_BYTES) {
      throw new Error("SVG must be a regular file of at most 64 KiB");
    }
    const bytes = Buffer.alloc(MAX_SVG_BYTES + 1);
    let offset = 0;
    while (offset < bytes.length) {
      const count = readSync(file, bytes, offset, bytes.length - offset, null);
      if (count === 0) break;
      offset += count;
    }
    if (offset > MAX_SVG_BYTES) throw new Error("SVG exceeds 64 KiB");
    return bytes.subarray(0, offset);
  } finally {
    closeSync(file);
  }
}

function viewport(attributes) {
  const viewBoxValue = attributes.viewBox?.value.trim();
  if (viewBoxValue !== undefined && !VIEW_BOX.test(viewBoxValue)) throw new Error("Malformed SVG viewBox");
  const viewBox = viewBoxValue?.split(/[\s,]+/).map(Number);
  if (viewBox && (viewBox.some(value => !Number.isFinite(value) || Math.abs(value) > MAX_SVG_DIMENSION)
    || viewBox[2] <= 0 || viewBox[3] <= 0)) {
    throw new Error("SVG viewBox must have finite coordinates within ±4096 and positive dimensions");
  }
  return ["width", "height"].map((name, axis) => {
    const value = attributes[name]?.value.trim();
    const size = value === undefined ? viewBox?.[axis + 2] : Number(SVG_LENGTH.exec(value)?.[1]);
    if (!Number.isFinite(size) || size <= 0 || size > MAX_SVG_DIMENSION) {
      throw new Error("SVG width and height must be positive and at most 4096 px");
    }
    return size;
  });
}

function validateSvg(source) {
  const parser = new SaxesParser({ xmlns: true });
  const stack = [];
  const ids = new Map();
  const paintReferences = new Set();
  let size;
  let elements = 0;
  let artwork = false;

  parser.on("xmldecl", ({ version, encoding }) => {
    if (version !== "1.0" || (encoding && encoding.toLowerCase() !== "utf-8")) {
      throw new Error("SVG must use UTF-8 and XML 1.0");
    }
  });
  parser.on("doctype", () => { throw new Error("SVG DOCTYPE is forbidden"); });
  parser.on("processinginstruction", () => { throw new Error("SVG processing instructions are forbidden"); });
  parser.on("error", error => { throw error; });
  parser.on("opentag", ({ name, uri, attributes }) => {
    const parent = stack.at(-1);
    const root = stack.length === 0;
    if (uri !== SVG_NAMESPACE || (root ? name !== "svg" || size !== undefined : !OTHER_ELEMENTS.has(name))) {
      throw new Error("Unsupported SVG element <" + name + ">");
    }
    if (LABELS.has(parent) || ++elements > 1024 || stack.length >= 32) {
      throw new Error("SVG nesting or element limit exceeded");
    }
    if (root) size = viewport(attributes);
    artwork ||= SHAPES.has(name) && !stack.includes("defs");

    for (const { name: attribute, value } of Object.values(attributes)) {
      if (root && attribute === "xmlns" && value === SVG_NAMESPACE) continue;
      if (!ATTRIBUTES.has(attribute)) throw new Error("Unsupported SVG attribute " + attribute);
      if (attribute === "id") {
        if (!ID.test(value) || ids.has(value)) throw new Error("SVG IDs must be unique and use simple names");
        ids.set(value, name);
      }
      if (PAINT_ATTRIBUTES.has(attribute)) {
        const paint = value.trim();
        const local = (attribute === "fill" || attribute === "stroke") && LOCAL_PAINT.exec(paint);
        if (local) paintReferences.add(local[2]);
        else if (!COLOR.test(paint)) throw new Error("Unsupported SVG paint in " + attribute);
      }
    }
    stack.push(name);
  });
  parser.on("closetag", () => { stack.pop(); });
  const text = value => {
    if (value.trim() && !LABELS.has(stack.at(-1))) throw new Error("Convert SVG text to paths");
  };
  parser.on("text", text);
  parser.on("cdata", text);
  parser.write(source).close();
  if (!artwork) throw new Error("SVG must contain vector artwork");
  for (const id of paintReferences) {
    if (!GRADIENTS.has(ids.get(id))) throw new Error("SVG paint must reference a local gradient: #" + id);
  }
  return size;
}

function renderPng(svg, [width, height], size) {
  // A square viewport centers non-square designs without stretching them.
  const square = `<svg xmlns="${SVG_NAMESPACE}" width="${size}" height="${size}" viewBox="0 0 ${width} ${height}">${svg}</svg>`;
  // The validated SVG cannot refer to image files, fonts or any other resource.
  const renderer = new Resvg(square, { font: { loadSystemFonts: false, fontFiles: [], fontDirs: [] } });
  if (renderer.imagesToResolve().length > 0) throw new Error("SVG image resources are forbidden");
  const rendered = renderer.render();
  if (rendered.width !== size || rendered.height !== size) throw new Error("Unexpected PNG dimensions");
  if (size === PNG_SIZE && !rendered.pixels.some((pixel, index) => index % 4 === 3 && pixel > 0)) {
    throw new Error("SVG has no visible artwork");
  }
  const png = rendered.asPng();
  if (png.length > MAX_PNG_BYTES) throw new Error("Generated PNG exceeds 160 KiB");
  return png;
}

function renderIco(source, viewportSize) {
  // ICO directory entries point to the PNG payload for each size.
  const directory = Buffer.alloc(6 + 16 * ICO_SIZES.length);
  directory.writeUInt16LE(1, 2);
  directory.writeUInt16LE(ICO_SIZES.length, 4);
  let offset = directory.length;
  const frames = ICO_SIZES.map((size, index) => {
    const png = renderPng(source, viewportSize, size);
    const entry = 6 + 16 * index;
    directory[entry] = size;
    directory[entry + 1] = size;
    directory.writeUInt16LE(1, entry + 4);
    directory.writeUInt16LE(32, entry + 6);
    directory.writeUInt32LE(png.length, entry + 8);
    directory.writeUInt32LE(offset, entry + 12);
    offset += png.length;
    return png;
  });
  if (offset > MAX_ICO_BYTES) throw new Error("Generated ICO exceeds 20 KiB");
  return Buffer.concat([directory, ...frames]);
}

function embed(name, bytes) {
  const lines = bytes.toString("base64").match(/.{1,96}/g).map(line => '  "' + line + '"');
  return "export const " + name + " =\n" + lines.join(" +\n") + ";";
}

function matches(path, expected) {
  try {
    return readFileSync(path).equals(expected);
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
    return false;
  }
}

export function generateBrandAssets(root, check = false) {
  const svg = readSvg(join(root, "public/xeno.svg"));
  const source = new TextDecoder("utf-8", { fatal: true }).decode(svg);
  const viewportSize = validateSvg(source);
  const artwork = source.replace(/^<\?xml\s[^?]*\?>/, "");
  const png = renderPng(artwork, viewportSize, PNG_SIZE);
  const ico = renderIco(artwork, viewportSize);
  const revision = createHash("sha256").update(svg).update(png).update(ico).digest("hex").slice(0, 20);
  const module = [
    "// Generated by scripts/embed-brand-assets.mjs from public/xeno.svg.",
    'export const brandIconRevision = "' + revision + '";',
    embed("faviconSvgBase64", svg),
    embed("faviconIcoBase64", ico),
    embed("appleTouchIconBase64", png)
  ].join("\n\n") + "\n";
  const outputs = [
    ["public/favicon.svg", svg],
    ["public/apple-touch-icon.png", png],
    ["public/favicon.ico", ico],
    ["src/server/brand-assets.generated.ts", Buffer.from(module)]
  ];

  const changed = outputs.filter(([path, bytes]) => !matches(join(root, path), bytes));
  if (check && changed.length > 0) {
    throw new Error("Brand asset drift. Run npm run branding:generate.\n" + changed.map(([path]) => path).join("\n"));
  }
  const staged = [];
  try {
    for (const [path, bytes] of changed) {
      const target = join(root, path);
      const directory = mkdtempSync(join(dirname(target), ".brand-assets-"));
      const temporary = join(directory, "asset");
      staged.push({ target, directory, temporary });
      writeFileSync(temporary, bytes);
    }
    for (const { target, temporary } of staged) renameSync(temporary, target);
  } finally {
    for (const { directory } of staged) rmSync(directory, { recursive: true, force: true });
  }
}

const script = fileURLToPath(import.meta.url);
if (process.argv[1] && resolve(process.argv[1]) === script) {
  try {
    const args = process.argv.slice(2);
    if (args.length && (args.length !== 1 || args[0] !== "--check")) {
      throw new Error("Usage: node scripts/embed-brand-assets.mjs [--check]");
    }
    generateBrandAssets(resolve(dirname(script), ".."), args.includes("--check"));
  } catch (error) {
    console.error("public/xeno.svg — " + error.message);
    process.exitCode = 1;
  }
}

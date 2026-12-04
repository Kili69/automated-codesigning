import { readFile, stat } from "node:fs/promises";
import { join } from "node:path";

export async function readBrandingImage(directory: string | undefined, name: "logo" | "background") {
  if (!directory) return undefined;
  const path = join(directory, name);
  let bytes: Buffer;
  try {
    const info = await stat(path);
    if (!info.isFile() || info.size < 12 || info.size > 5 * 1024 * 1024) throw new Error("Branding image must be a file between 12 bytes and 5 MiB.");
    bytes = await readFile(path);
  } catch (error) {
    if (error instanceof Error && "code" in error && error.code === "ENOENT") return undefined;
    throw error;
  }
  const contentType = bytes.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10])) ? "image/png"
    : bytes[0] === 255 && bytes[1] === 216 && bytes[2] === 255 ? "image/jpeg"
    : bytes.toString("ascii", 0, 4) === "RIFF" && bytes.toString("ascii", 8, 12) === "WEBP" ? "image/webp" : undefined;
  if (!contentType) throw new Error("Branding image must be PNG, JPEG or WebP; SVG and HTML are not supported.");
  return { bytes, contentType };
}

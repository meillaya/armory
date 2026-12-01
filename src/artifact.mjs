// The armory artifact: one self-contained file holding a frozen Linux machine.
//
//   ARMORY1\n
//   {"format":"armory/1", ...header}\n
//   <gzip of the unkernel snapshot bytes>
//
// The snapshot is the guest's memory plus the host values unkernel parks with
// it; the header says which kernel it came from and checks the payload, so a
// restore can fail loudly instead of booting half a machine.
import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { gunzipSync, gzipSync } from "node:zlib";

export const FORMAT = "armory/1";
const MAGIC = Buffer.from("ARMORY1\n");

const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

/** Write a snapshot (the bytes of unkernel's encodeSnapshot) as an artifact. */
export async function writeArtifact(path, snapshot, meta = {}) {
  const bytes = Buffer.from(snapshot);
  const packed = gzipSync(bytes, { level: 6 });
  const header = {
    format: FORMAT,
    created: new Date().toISOString(),
    snapshotBytes: bytes.length,
    packedBytes: packed.length,
    sha256: sha256(bytes),
    ...meta,
  };
  const head = Buffer.from(JSON.stringify(header) + "\n", "utf8");
  await writeFile(path, Buffer.concat([MAGIC, head, packed]));
  return header;
}

/** Read an artifact back, verifying the format and the snapshot checksum. */
export async function readArtifact(path) {
  const file = await readFile(path);
  if (file.length < MAGIC.length || !file.subarray(0, MAGIC.length).equals(MAGIC)) {
    throw new Error(`${path}: not an armory artifact`);
  }
  const newline = file.indexOf(0x0a, MAGIC.length);
  if (newline < 0) throw new Error(`${path}: truncated header`);
  let header;
  try {
    header = JSON.parse(file.subarray(MAGIC.length, newline).toString("utf8"));
  } catch {
    throw new Error(`${path}: unreadable header`);
  }
  if (header.format !== FORMAT) throw new Error(`${path}: unsupported format ${header.format}`);
  let snapshot;
  try {
    snapshot = gunzipSync(file.subarray(newline + 1));
  } catch (error) {
    throw new Error(`${path}: corrupt snapshot payload (${error?.code ?? error?.message ?? error})`);
  }
  if (snapshot.length !== header.snapshotBytes) throw new Error(`${path}: truncated snapshot`);
  if (sha256(snapshot) !== header.sha256) throw new Error(`${path}: snapshot checksum mismatch`);
  return { header, snapshot };
}

import { createHash, verify, type KeyObject } from "node:crypto";

/**
 * Central registry of signature algorithms. A later switch (e.g. to ML-DSA once Azure Key Vault offers it)
 * adds an entry here and changes `activeSignatureAlgorithmId`; existing signatures stay verifiable as long
 * as their entry remains registered. scripts/verify-detached.mjs keeps a standalone copy of `verify`.
 */
export interface SignatureAlgorithm {
  /** Key Vault `alg` value; also stored in detached signature files. */
  readonly id: SignatureAlgorithmId;
  /** Key Vault key types (`kty`) that may produce this signature. */
  readonly keyVaultKeyTypes: readonly string[];
  /** Key type requested for new non-exportable Key Vault certificates. */
  readonly keyVaultCreateKeyType: string;
  /** Hash algorithm for embedded Authenticode signatures; undefined when Authenticode does not support the algorithm. */
  readonly authenticodeHash: "SHA256" | undefined;
  /** Human-readable requirement for error messages. */
  readonly requirement: string;
  acceptsPublicKey(key: KeyObject): boolean;
  /** Value sent to Key Vault keys/sign. */
  keyVaultSignInput(original: Buffer): Buffer;
  verify(original: Buffer, key: KeyObject, signature: Buffer): boolean;
}

export const signatureAlgorithmIds = ["RS256"] as const;
export type SignatureAlgorithmId = typeof signatureAlgorithmIds[number];

const rs256: SignatureAlgorithm = {
  id: "RS256",
  keyVaultKeyTypes: ["RSA", "RSA-HSM"],
  keyVaultCreateKeyType: "RSA",
  authenticodeHash: "SHA256",
  requirement: "RSA mindestens 2048 Bit",
  acceptsPublicKey: key => key.asymmetricKeyType === "rsa" && (key.asymmetricKeyDetails?.modulusLength ?? 0) >= 2048,
  keyVaultSignInput: original => createHash("sha256").update(original).digest(),
  verify: (original, key, signature) => key.asymmetricKeyType === "rsa" && verify("RSA-SHA256", original, key, signature),
};

export const signatureAlgorithms: Readonly<Record<SignatureAlgorithmId, SignatureAlgorithm>> = { RS256: rs256 };
export const activeSignatureAlgorithmId: SignatureAlgorithmId = "RS256";
export const activeSignatureAlgorithm = signatureAlgorithms[activeSignatureAlgorithmId];

export function signatureAlgorithmForKeyType(kty: string): SignatureAlgorithm | undefined {
  return Object.values(signatureAlgorithms).find(algorithm => algorithm.keyVaultKeyTypes.includes(kty));
}
export function signatureAlgorithmForPublicKey(key: KeyObject): SignatureAlgorithm | undefined {
  return Object.values(signatureAlgorithms).find(algorithm => algorithm.acceptsPublicKey(key));
}
export function isProtectedSigningKey(keyProperties: { exportable: boolean; kty: string } | undefined): boolean {
  return keyProperties?.exportable === false && signatureAlgorithmForKeyType(keyProperties.kty) !== undefined;
}
export function supportedSigningKeyRequirements(): string {
  return Object.values(signatureAlgorithms).map(algorithm => algorithm.requirement).join(" oder ");
}

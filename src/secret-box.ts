import { Buffer } from "node:buffer";
import {
  createCipheriv,
  createDecipheriv,
  hkdfSync,
  randomBytes,
} from "node:crypto";

export const SECRET_BOX_ALGORITHM = "aes-256-gcm";
export const SECRET_BOX_DEFAULT_INFO = "zts:user-secrets:v1";
export const SECRET_BOX_IV_BYTES = 12;
export const SECRET_BOX_AUTH_TAG_BYTES = 16;
export const SECRET_BOX_KEY_BYTES = 32;
export const SECRET_BOX_VERSION = "v1";

const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/u;
const STRICT_BASE64_KEY_PATTERN =
  /^(?:[A-Za-z0-9+/]+={0,2}|[A-Za-z0-9_-]+={0,2})$/u;
const HEX_64_PATTERN = /^[\da-f]{64}$/iu;

export type SecretBoxErrorCode = "AUTHENTICATION" | "CONFIG" | "FORMAT";

export class SecretBoxError extends Error {
  readonly code: SecretBoxErrorCode;

  constructor(
    code: SecretBoxErrorCode,
    message: string,
    options?: ErrorOptions
  ) {
    super(message, options);
    this.code = code;
    this.name = "SecretBoxError";
  }
}

export const isSecretBoxError = (error: unknown): error is SecretBoxError =>
  error instanceof SecretBoxError;

export interface SecretBox {
  /** Returns true when `sealed` can be authenticated and decrypted by this box. */
  canDecrypt: (sealed: string, aad?: string | Uint8Array) => boolean;
  /** Decrypts a `v1.<iv>.<tag>.<ciphertext>` envelope back to UTF-8 plaintext. */
  decrypt: (sealed: string, aad?: string | Uint8Array) => string;
  /** Encrypts UTF-8 plaintext into `v1.<iv>.<tag>.<ciphertext>` (base64url, unpadded). */
  encrypt: (plain: string, aad?: string | Uint8Array) => string;
}

export interface SecretBoxDecryptMetadata {
  /** Index of the key that decrypted the payload (`0` = primary, `>0` = fallback). */
  keyIndex: number;
  /** True when the ciphertext was decrypted by a fallback key and should be re-encrypted. */
  needsRotation: boolean;
  /** Decrypted UTF-8 plaintext. */
  plaintext: string;
}

export interface SecretBoxRotateResult {
  /** True when ciphertext was re-encrypted with the primary key. */
  rotated: boolean;
  /** Resulting sealed ciphertext under the primary key. */
  sealed: string;
}

export interface RotatingSecretBox extends SecretBox {
  /** Decrypts with primary or any fallback key and reports which key matched. */
  decryptWithMetadata: (
    sealed: string,
    aad?: string | Uint8Array
  ) => SecretBoxDecryptMetadata;
  /**
   * Re-encrypts `sealed` under the primary key if it was encrypted with a fallback key
   * (or always when `options.force` is true).
   */
  rotate: (
    sealed: string,
    options?: { aad?: string | Uint8Array; force?: boolean }
  ) => SecretBoxRotateResult;
}

export type KeyMaterial = Buffer | Uint8Array | string;

export interface DeriveKeyOptions {
  /** HKDF info context string or bytes (defaults to `"zts:user-secrets:v1"`). */
  info?: string | Uint8Array;
  /** Optional HKDF salt (defaults to empty bytes for ZTS / `laravel-rust-user-secrets` compat). */
  salt?: string | Uint8Array;
}

export interface ResolveSecretBoxKeyOptions extends DeriveKeyOptions {
  /** Primary 32-byte key as 64-char hex, base64, base64url, `base64:<value>`, or `hkdf:<secret>`. */
  encryptionKey?: string | undefined;
  /** Fallback secret derived with HKDF-SHA256 when `encryptionKey` is unset. */
  fallbackSecret?: string | undefined;
}

export interface EnvLike {
  APP_KEY?: string | undefined;
  APP_PREVIOUS_KEYS?: string | undefined;
  BETTER_AUTH_SECRET?: string | undefined;
  SECRETS_ENCRYPTION_KEY?: string | undefined;
  SECRETS_PREVIOUS_KEYS?: string | undefined;
}

/**
 * Generates a cryptographically random 32-byte encryption key.
 */
export const generateSecretBoxKey = (): Buffer =>
  randomBytes(SECRET_BOX_KEY_BYTES);

/**
 * Derives a 32-byte AES-256 key from an arbitrary secret using HKDF-SHA256.
 * Byte-compatible with ZTS `secret-box.ts` and `laravel-rust-user-secrets`.
 */
export const deriveKeyFromSecret = (
  secret: string | Uint8Array,
  options: DeriveKeyOptions = {}
): Buffer => {
  if (
    (typeof secret === "string" && secret.length === 0) ||
    (secret instanceof Uint8Array && secret.byteLength === 0)
  ) {
    throw new SecretBoxError("CONFIG", "HKDF input secret must not be empty");
  }

  const salt = options.salt ?? Buffer.alloc(0);
  const info = options.info ?? SECRET_BOX_DEFAULT_INFO;

  return Buffer.from(
    hkdfSync("sha256", secret, salt, info, SECRET_BOX_KEY_BYTES)
  );
};

/**
 * Decodes a configured 32-byte key string.
 * Supports:
 * - 64-character hex string
 * - `hkdf:<secret>` (derived via HKDF-SHA256 with `zts:user-secrets:v1`)
 * - `base64:<value>` (Laravel `APP_KEY` style)
 * - standard base64 or base64url encoding of 32 bytes
 */
export const decodeSecretBoxKey = (
  configuredKey: string,
  options: DeriveKeyOptions = {}
): Buffer => {
  const trimmed = configuredKey.trim();
  if (!trimmed) {
    throw new SecretBoxError("CONFIG", "Secret-box key must not be empty");
  }

  if (trimmed.startsWith("hkdf:")) {
    return deriveKeyFromSecret(trimmed.slice("hkdf:".length), options);
  }

  if (HEX_64_PATTERN.test(trimmed)) {
    return Buffer.from(trimmed, "hex");
  }

  const rawBase64 = trimmed.startsWith("base64:")
    ? trimmed.slice("base64:".length)
    : trimmed;

  if (
    !rawBase64 ||
    !STRICT_BASE64_KEY_PATTERN.test(rawBase64) ||
    rawBase64.length % 4 === 1 ||
    (rawBase64.includes("=") && rawBase64.length % 4 !== 0)
  ) {
    throw new SecretBoxError(
      "CONFIG",
      "Secret-box key must be valid 64-char hex, base64, base64url, or hkdf:<secret>"
    );
  }

  const normalized = rawBase64.replaceAll("-", "+").replaceAll("_", "/");
  const key = Buffer.from(normalized, "base64");
  if (
    key.byteLength !== SECRET_BOX_KEY_BYTES ||
    normalized.replace(/=+$/u, "") !==
      key.toString("base64").replace(/=+$/u, "")
  ) {
    throw new SecretBoxError(
      "CONFIG",
      "Secret-box key must decode to exactly 32 bytes"
    );
  }

  return key;
};

/**
 * Resolves a 32-byte key from explicit key or HKDF fallback secret.
 */
export const resolveSecretBoxKey = ({
  encryptionKey,
  fallbackSecret,
  info,
  salt,
}: ResolveSecretBoxKeyOptions): Buffer => {
  if (encryptionKey && encryptionKey.trim().length > 0) {
    return decodeSecretBoxKey(encryptionKey, { info, salt });
  }
  if (fallbackSecret && fallbackSecret.trim().length > 0) {
    return deriveKeyFromSecret(fallbackSecret, { info, salt });
  }
  throw new SecretBoxError(
    "CONFIG",
    "Either encryptionKey or fallbackSecret is required"
  );
};

const toKeyBuffer = (
  material: KeyMaterial,
  options?: DeriveKeyOptions
): Buffer => {
  if (typeof material === "string") {
    return decodeSecretBoxKey(material, options);
  }
  const buf = Buffer.isBuffer(material)
    ? material
    : Buffer.from(material.buffer, material.byteOffset, material.byteLength);
  if (buf.byteLength !== SECRET_BOX_KEY_BYTES) {
    throw new SecretBoxError("CONFIG", "Secret-box key must be 32 bytes");
  }
  return buf;
};

const parseSealedEnvelope = (
  sealed: string
): { ciphertext: Buffer; iv: Buffer; tag: Buffer } => {
  const parts = sealed.split(".");
  if (parts.length !== 4) {
    throw new SecretBoxError("FORMAT", "Invalid sealed secret format");
  }

  const [version, ivPart, tagPart, ciphertextPart] = parts;
  if (
    version !== SECRET_BOX_VERSION ||
    !ivPart ||
    !tagPart ||
    ciphertextPart === undefined ||
    !BASE64URL_PATTERN.test(ivPart) ||
    !BASE64URL_PATTERN.test(tagPart) ||
    (ciphertextPart.length > 0 && !BASE64URL_PATTERN.test(ciphertextPart))
  ) {
    throw new SecretBoxError("FORMAT", "Invalid sealed secret format");
  }

  const iv = Buffer.from(ivPart, "base64url");
  const tag = Buffer.from(tagPart, "base64url");
  if (
    iv.byteLength !== SECRET_BOX_IV_BYTES ||
    tag.byteLength !== SECRET_BOX_AUTH_TAG_BYTES
  ) {
    throw new SecretBoxError(
      "FORMAT",
      "Invalid sealed secret IV or authentication tag length"
    );
  }

  const ciphertext =
    ciphertextPart.length === 0
      ? Buffer.alloc(0)
      : Buffer.from(ciphertextPart, "base64url");

  return { ciphertext, iv, tag };
};

/**
 * Checks whether a string conforms to the `v1.<iv>.<tag>.<ciphertext>` envelope structure.
 * Does not authenticate the ciphertext.
 */
export const isSealedSecret = (value: string): boolean => {
  try {
    parseSealedEnvelope(value);
    return true;
  } catch {
    return false;
  }
};

const toAadBuffer = (aad?: string | Uint8Array): Buffer | undefined => {
  if (aad === undefined) {
    return undefined;
  }
  return typeof aad === "string" ? Buffer.from(aad, "utf-8") : Buffer.from(aad);
};

/**
 * Creates a single-key AES-256-GCM secret box emitting `v1.<iv>.<tag>.<ciphertext>`.
 */
export const createSecretBox = (
  keyMaterial: KeyMaterial,
  options?: DeriveKeyOptions
): SecretBox => {
  const key = Buffer.from(toKeyBuffer(keyMaterial, options));

  const encrypt = (plain: string, aad?: string | Uint8Array): string => {
    const iv = randomBytes(SECRET_BOX_IV_BYTES);
    const cipher = createCipheriv(SECRET_BOX_ALGORITHM, key, iv);
    const aadBuf = toAadBuffer(aad);
    if (aadBuf) {
      cipher.setAAD(aadBuf);
    }
    const ciphertext = Buffer.concat([
      cipher.update(plain, "utf-8"),
      cipher.final(),
    ]);
    return [
      SECRET_BOX_VERSION,
      iv.toString("base64url"),
      cipher.getAuthTag().toString("base64url"),
      ciphertext.toString("base64url"),
    ].join(".");
  };

  const decrypt = (sealed: string, aad?: string | Uint8Array): string => {
    const { ciphertext, iv, tag } = parseSealedEnvelope(sealed);

    try {
      const decipher = createDecipheriv(SECRET_BOX_ALGORITHM, key, iv);
      const aadBuf = toAadBuffer(aad);
      if (aadBuf) {
        decipher.setAAD(aadBuf);
      }
      decipher.setAuthTag(tag);
      return Buffer.concat([
        decipher.update(ciphertext),
        decipher.final(),
      ]).toString("utf-8");
    } catch (error) {
      throw new SecretBoxError(
        "AUTHENTICATION",
        "Secret authentication failed",
        { cause: error }
      );
    }
  };

  const canDecrypt = (sealed: string, aad?: string | Uint8Array): boolean => {
    try {
      decrypt(sealed, aad);
      return true;
    } catch {
      return false;
    }
  };

  return { canDecrypt, decrypt, encrypt };
};

const isSecretBoxInstance = (
  value: SecretBox | KeyMaterial
): value is SecretBox =>
  typeof value === "object" &&
  value !== null &&
  "encrypt" in value &&
  "decrypt" in value &&
  typeof value.encrypt === "function" &&
  typeof value.decrypt === "function";

export const isRotatingSecretBox = (
  box: SecretBox | RotatingSecretBox
): box is RotatingSecretBox =>
  "decryptWithMetadata" in box &&
  typeof box.decryptWithMetadata === "function" &&
  "rotate" in box &&
  typeof box.rotate === "function";

const asSecretBox = (
  value: SecretBox | KeyMaterial,
  options?: DeriveKeyOptions
): SecretBox =>
  isSecretBoxInstance(value) ? value : createSecretBox(value, options);

export interface RotatingSecretBoxOptions extends DeriveKeyOptions {
  /** Ordered list of previous keys accepted for decryption during rotation. */
  fallbacks?: Array<SecretBox | KeyMaterial>;
  /** Active key used for all new encryptions (and tried first on decrypt). */
  primary: SecretBox | KeyMaterial;
}

/**
 * Creates a zero-downtime key-rotating secret box.
 * Encrypts with `primary`, decrypts trying `primary` then each key in `fallbacks`,
 * and exposes `rotate()` to re-seal old ciphertexts under `primary`.
 */
export const createRotatingSecretBox = ({
  fallbacks = [],
  info,
  primary,
  salt,
}: RotatingSecretBoxOptions): RotatingSecretBox => {
  const deriveOpts = { info, salt };
  const primaryBox = asSecretBox(primary, deriveOpts);
  const allBoxes = [
    primaryBox,
    ...fallbacks.map((entry) => asSecretBox(entry, deriveOpts)),
  ];

  const decryptWithMetadata = (
    sealed: string,
    aad?: string | Uint8Array
  ): SecretBoxDecryptMetadata => {
    // Validate envelope format upfront before iterating fallback keys.
    parseSealedEnvelope(sealed);

    let lastError: unknown;
    for (let index = 0; index < allBoxes.length; index += 1) {
      const candidate = allBoxes[index];
      if (!candidate) {
        continue;
      }
      try {
        if (isRotatingSecretBox(candidate)) {
          const metadata = candidate.decryptWithMetadata(sealed, aad);
          return {
            keyIndex: index,
            needsRotation: index > 0 || metadata.needsRotation,
            plaintext: metadata.plaintext,
          };
        }
        const plaintext = candidate.decrypt(sealed, aad);
        return {
          keyIndex: index,
          needsRotation: index > 0,
          plaintext,
        };
      } catch (error) {
        if (!isSecretBoxError(error) || error.code !== "AUTHENTICATION") {
          throw error;
        }
        lastError = error;
      }
    }

    throw new SecretBoxError(
      "AUTHENTICATION",
      "Secret authentication failed across all configured keys",
      { cause: lastError }
    );
  };

  const decrypt = (sealed: string, aad?: string | Uint8Array): string =>
    decryptWithMetadata(sealed, aad).plaintext;

  const canDecrypt = (sealed: string, aad?: string | Uint8Array): boolean => {
    try {
      decrypt(sealed, aad);
      return true;
    } catch {
      return false;
    }
  };

  const rotate = (
    sealed: string,
    options: { aad?: string | Uint8Array; force?: boolean } = {}
  ): SecretBoxRotateResult => {
    const result = decryptWithMetadata(sealed, options.aad);
    if (!result.needsRotation && !options.force) {
      return { rotated: false, sealed };
    }
    return {
      rotated: true,
      sealed: primaryBox.encrypt(result.plaintext, options.aad),
    };
  };

  return {
    canDecrypt,
    decrypt,
    decryptWithMetadata,
    encrypt: (plain, aad) => primaryBox.encrypt(plain, aad),
    rotate,
  };
};

/**
 * Re-encrypts a single sealed ciphertext from one SecretBox to another.
 */
export const rotateSealedSecret = (
  sealed: string,
  fromBox: SecretBox,
  toBox: SecretBox,
  aad?: string | Uint8Array
): string => toBox.encrypt(fromBox.decrypt(sealed, aad), aad);

const splitKeyList = (raw: string | undefined): string[] =>
  (raw ?? "")
    .split(",")
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);

/**
 * Builds a `RotatingSecretBox` from environment variables matching both ZTS and
 * `laravel-rust-user-secrets`:
 * 1. Primary key: `SECRETS_ENCRYPTION_KEY`, else HKDF(`BETTER_AUTH_SECRET`), else HKDF(`APP_KEY`).
 * 2. Fallbacks: `SECRETS_PREVIOUS_KEYS`, `APP_PREVIOUS_KEYS` (HKDF), plus any secondary
 *    `BETTER_AUTH_SECRET` / `APP_KEY` not already chosen as primary.
 */
export const createSecretBoxFromEnv = (
  env:
    | EnvLike
    | Readonly<Record<string, string | undefined>> = process.env,
  options: DeriveKeyOptions = {}
): RotatingSecretBox => {
  const fallbacks: Buffer[] = [];
  let primary: Buffer | undefined;

  const pushUnique = (key: Buffer) => {
    if (primary && primary.equals(key)) {
      return;
    }
    if (!fallbacks.some((existing) => existing.equals(key))) {
      fallbacks.push(key);
    }
  };

  if (env.SECRETS_ENCRYPTION_KEY?.trim()) {
    primary = decodeSecretBoxKey(env.SECRETS_ENCRYPTION_KEY, options);
  } else if (env.BETTER_AUTH_SECRET?.trim()) {
    primary = deriveKeyFromSecret(env.BETTER_AUTH_SECRET, options);
  } else if (env.APP_KEY?.trim()) {
    primary = deriveKeyFromSecret(env.APP_KEY, options);
  }

  if (!primary) {
    throw new SecretBoxError(
      "CONFIG",
      "SECRETS_ENCRYPTION_KEY, BETTER_AUTH_SECRET, or APP_KEY is required"
    );
  }

  for (const entry of splitKeyList(env.SECRETS_PREVIOUS_KEYS)) {
    pushUnique(decodeSecretBoxKey(entry, options));
  }

  if (env.BETTER_AUTH_SECRET?.trim()) {
    pushUnique(deriveKeyFromSecret(env.BETTER_AUTH_SECRET, options));
  }

  if (env.APP_KEY?.trim()) {
    pushUnique(deriveKeyFromSecret(env.APP_KEY, options));
  }

  for (const entry of splitKeyList(env.APP_PREVIOUS_KEYS)) {
    pushUnique(deriveKeyFromSecret(entry, options));
  }

  return createRotatingSecretBox({ fallbacks, primary });
};

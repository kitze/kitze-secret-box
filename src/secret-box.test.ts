import { Buffer } from "node:buffer";
import { createCipheriv } from "node:crypto";

import { describe, expect, it } from "vitest";

import {
  createRotatingSecretBox,
  createSecretBox,
  createSecretBoxFromEnv,
  decodeSecretBoxKey,
  deriveKeyFromSecret,
  generateSecretBoxKey,
  isSealedSecret,
  isSecretBoxError,
  resolveSecretBoxKey,
  rotateSealedSecret,
  SECRET_BOX_DEFAULT_INFO,
  SecretBoxError,
} from "./secret-box";

const key = Buffer.alloc(32, 7);
const key2 = Buffer.alloc(32, 8);
const key3 = Buffer.alloc(32, 9);

describe("secret box", () => {
  it("roundtrips a secret including unicode and empty strings", () => {
    const box = createSecretBox(key);
    expect(box.decrypt(box.encrypt("sk-test-secret"))).toBe("sk-test-secret");
    expect(box.decrypt(box.encrypt("🔐 super secret 🚀"))).toBe(
      "🔐 super secret 🚀"
    );
    expect(box.decrypt(box.encrypt(""))).toBe("");
  });

  it("emits v1.<iv>.<tag>.<ciphertext> unpadded base64url envelope", () => {
    const box = createSecretBox(key);
    const sealed = box.encrypt("sk-live-123456");
    const parts = sealed.split(".");
    expect(parts).toHaveLength(4);
    expect(parts[0]).toBe("v1");
    expect(sealed).not.toContain("=");
    expect(sealed).not.toContain("+");
    expect(sealed).not.toContain("/");
    expect(Buffer.from(parts[1] ?? "", "base64url").byteLength).toBe(12);
    expect(Buffer.from(parts[2] ?? "", "base64url").byteLength).toBe(16);
    expect(isSealedSecret(sealed)).toBe(true);
  });

  it("uses a different IV for every encryption", () => {
    const box = createSecretBox(key);
    expect(box.encrypt("same value")).not.toBe(box.encrypt("same value"));
  });

  it("supports optional AAD binding", () => {
    const box = createSecretBox(key);
    const sealed = box.encrypt("api-key-value", "user_1:openai");
    expect(box.decrypt(sealed, "user_1:openai")).toBe("api-key-value");
    expect(() => box.decrypt(sealed, "user_2:openai")).toThrow(SecretBoxError);
    expect(() => box.decrypt(sealed)).toThrow(SecretBoxError);
  });

  it("rejects tampered ciphertext with AUTHENTICATION error", () => {
    const box = createSecretBox(key);
    const sealed = box.encrypt("sk-test-secret");
    const parts = sealed.split(".");
    const ciphertext = parts[3] ?? "";
    parts[3] = `${ciphertext.startsWith("A") ? "B" : "A"}${ciphertext.slice(1)}`;

    try {
      box.decrypt(parts.join("."));
      expect.unreachable("should have thrown");
    } catch (error) {
      expect(isSecretBoxError(error)).toBe(true);
      expect(isSecretBoxError(error) ? error.code : null).toBe(
        "AUTHENTICATION"
      );
    }
  });

  it("rejects the wrong key", () => {
    const sealed = createSecretBox(key).encrypt("sk-test-secret");
    const other = createSecretBox(key2);
    expect(other.canDecrypt(sealed)).toBe(false);
    expect(() => other.decrypt(sealed)).toThrow(SecretBoxError);
  });

  it("rejects malformed envelopes with FORMAT error", () => {
    const box = createSecretBox(key);
    for (const invalid of [
      "",
      "v2.abc.def.ghi",
      "v1.short.short.abc",
      "v1.a.b.c.d",
      "not-a-secret",
    ]) {
      expect(isSealedSecret(invalid)).toBe(false);
      try {
        box.decrypt(invalid);
        expect.unreachable(`expected FORMAT error for ${invalid}`);
      } catch (error) {
        expect(isSecretBoxError(error) ? error.code : null).toBe("FORMAT");
      }
    }
  });

  it("decodes hex, base64, base64:, and hkdf: keys and rejects bad lengths", () => {
    const hex = key.toString("hex");
    const b64 = key.toString("base64");
    const b64url = key.toString("base64url");

    expect(decodeSecretBoxKey(hex).equals(key)).toBe(true);
    expect(decodeSecretBoxKey(b64).equals(key)).toBe(true);
    expect(decodeSecretBoxKey(b64url).equals(key)).toBe(true);
    expect(decodeSecretBoxKey(`base64:${b64}`).equals(key)).toBe(true);
    expect(
      decodeSecretBoxKey("hkdf:my-better-auth-secret").equals(
        deriveKeyFromSecret("my-better-auth-secret")
      )
    ).toBe(true);

    expect(() => decodeSecretBoxKey("too-short")).toThrow(SecretBoxError);
    expect(() => decodeSecretBoxKey(`${b64}!`)).toThrow(SecretBoxError);
    expect(() => decodeSecretBoxKey(`${b64.slice(0, 20)} ${b64.slice(20)}`)).toThrow(
      SecretBoxError
    );
    expect(() => decodeSecretBoxKey(`"${b64}"`)).toThrow(SecretBoxError);
    expect(() => decodeSecretBoxKey(`base64:${b64}$`)).toThrow(SecretBoxError);
    expect(() => decodeSecretBoxKey(`${b64url}==`)).toThrow(SecretBoxError);
    expect(() => createSecretBox(Buffer.alloc(16, 1))).toThrow(SecretBoxError);
    expect(generateSecretBoxKey().byteLength).toBe(32);
  });

  it("matches deterministic HKDF-SHA256 & AES-256-GCM cross-language wire vectors with laravel-rust-user-secrets", () => {
    // Exact cross-compat vector shared with ZTS secret-box.ts and laravel-rust-user-secrets
    const secret = "better-auth-test-secret-do-not-use-in-prod";
    const expectedDerivedHex =
      "45404c509315d3b641c1b21712b9f3fe6a2b38a1ca8530cd7db0fdba3f912325";
    const rustSealedHkdf =
      "v1.AAECAwQFBgcICQoL._-r71AtyhHhPsQaLI-ea2g.z0RjE_3kDG6t7zb2pgF5VnG7NYTOL5W2d5FVJ0Phid1N3A";

    const derived = deriveKeyFromSecret(secret, {
      info: SECRET_BOX_DEFAULT_INFO,
      salt: Buffer.alloc(0),
    });
    expect(derived.toString("hex")).toBe(expectedDerivedHex);

    const hkdfBox = createSecretBox(
      resolveSecretBoxKey({ fallbackSecret: secret })
    );
    expect(hkdfBox.decrypt(rustSealedHkdf)).toBe(
      "sk-proj-zts-cross-compat-test-1234"
    );

    // Exact raw 32-byte key vector from laravel-rust-user-secrets
    const rawKeyHex =
      "0707070707070707070707070707070707070707070707070707070707070707";
    const rustSealedRaw =
      "v1.AAECAwQFBgcICQoL.yfmnH5JxgZUT9stnzplZlw.a-rEBHh6rWQE14buhyw";
    expect(createSecretBox(rawKeyHex).decrypt(rustSealedRaw)).toBe(
      "sk-test-secret"
    );

    // Verify our deterministic AES-256-GCM seal matches Rust byte-for-byte
    const iv = Buffer.from([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
    const cipher = createCipheriv("aes-256-gcm", derived, iv);
    const ct = Buffer.concat([
      cipher.update("sk-proj-zts-cross-compat-test-1234", "utf-8"),
      cipher.final(),
    ]);
    const sealed = [
      "v1",
      iv.toString("base64url"),
      cipher.getAuthTag().toString("base64url"),
      ct.toString("base64url"),
    ].join(".");
    expect(sealed).toBe(rustSealedHkdf);
  });
});

describe("key rotation", () => {
  it("decrypts with primary or fallback keys and rotates old ciphertexts", () => {
    const oldBox = createSecretBox(key);
    const oldSealed = oldBox.encrypt("sk-openai-legacy");

    const rotating = createRotatingSecretBox({
      fallbacks: [key, key3],
      primary: key2,
    });

    const meta = rotating.decryptWithMetadata(oldSealed);
    expect(meta).toEqual({
      keyIndex: 1,
      needsRotation: true,
      plaintext: "sk-openai-legacy",
    });

    const rotated = rotating.rotate(oldSealed);
    expect(rotated.rotated).toBe(true);
    expect(rotated.sealed).not.toBe(oldSealed);
    expect(createSecretBox(key2).decrypt(rotated.sealed)).toBe(
      "sk-openai-legacy"
    );

    const noop = rotating.rotate(rotated.sealed);
    expect(noop.rotated).toBe(false);
    expect(noop.sealed).toBe(rotated.sealed);

    const forced = rotating.rotate(rotated.sealed, { force: true });
    expect(forced.rotated).toBe(true);
    expect(forced.sealed).not.toBe(rotated.sealed);
    expect(rotating.decrypt(forced.sealed)).toBe("sk-openai-legacy");
  });

  it("supports standalone rotateSealedSecret helper", () => {
    const fromBox = createSecretBox(key);
    const toBox = createSecretBox(key2);
    const sealed = fromBox.encrypt("token-123");
    const reencrypted = rotateSealedSecret(sealed, fromBox, toBox);
    expect(toBox.decrypt(reencrypted)).toBe("token-123");
    expect(fromBox.canDecrypt(reencrypted)).toBe(false);
  });

  it("resolves primary and previous keys from env (ZTS + Laravel compat)", () => {
    const oldSecret = createSecretBox(
      deriveKeyFromSecret("legacy-better-auth-secret")
    ).encrypt("sk-legacy");

    const envBox = createSecretBoxFromEnv({
      APP_KEY: "base64:app-key-secret",
      BETTER_AUTH_SECRET: "legacy-better-auth-secret",
      SECRETS_ENCRYPTION_KEY: key2.toString("hex"),
      SECRETS_PREVIOUS_KEYS: `${key.toString("base64")}, hkdf:older-secret`,
    });

    expect(envBox.decrypt(oldSecret)).toBe("sk-legacy");
    expect(envBox.decryptWithMetadata(oldSecret).needsRotation).toBe(true);

    const fresh = envBox.encrypt("sk-new");
    expect(createSecretBox(key2).decrypt(fresh)).toBe("sk-new");
    expect(envBox.decryptWithMetadata(fresh).needsRotation).toBe(false);
  });

  it("preserves method receiver when wrapping a class-based SecretBox", () => {
    class ClassSecretBox {
      #delegate;

      constructor(material: Buffer) {
        this.#delegate = createSecretBox(material);
      }

      canDecrypt(sealed: string, aad?: string | Uint8Array): boolean {
        return this.#delegate.canDecrypt(sealed, aad);
      }

      decrypt(sealed: string, aad?: string | Uint8Array): string {
        return this.#delegate.decrypt(sealed, aad);
      }

      encrypt(plain: string, aad?: string | Uint8Array): string {
        return this.#delegate.encrypt(plain, aad);
      }
    }

    const rotating = createRotatingSecretBox({
      fallbacks: [new ClassSecretBox(key)],
      primary: new ClassSecretBox(key2),
    });

    const sealed = rotating.encrypt("class-secret", "aad-1");
    expect(rotating.decrypt(sealed, "aad-1")).toBe("class-secret");

    const forced = rotating.rotate(sealed, { aad: "aad-1", force: true });
    expect(forced.rotated).toBe(true);
    expect(rotating.decrypt(forced.sealed, "aad-1")).toBe("class-secret");
  });

  it("propagates CONFIG and non-authentication errors without trying fallback keys", () => {
    const sealed = createSecretBox(key).encrypt("secret-value");

    let fallbackCalls = 0;
    const trackingFallback = {
      canDecrypt: () => false,
      decrypt: () => {
        fallbackCalls += 1;
        return "should-not-run";
      },
      encrypt: () => sealed,
    };

    const configError = new SecretBoxError("CONFIG", "misconfigured KMS");
    const configFailingBox = createRotatingSecretBox({
      fallbacks: [trackingFallback],
      primary: {
        canDecrypt: () => false,
        decrypt: () => {
          throw configError;
        },
        encrypt: () => sealed,
      },
    });

    expect(() => configFailingBox.decryptWithMetadata(sealed)).toThrow(
      configError
    );
    expect(fallbackCalls).toBe(0);

    const typeError = new TypeError("unexpected runtime failure");
    const runtimeFailingBox = createRotatingSecretBox({
      fallbacks: [trackingFallback],
      primary: {
        canDecrypt: () => false,
        decrypt: () => {
          throw typeError;
        },
        encrypt: () => sealed,
      },
    });

    expect(() => runtimeFailingBox.decryptWithMetadata(sealed)).toThrow(
      typeError
    );
    expect(fallbackCalls).toBe(0);
  });

  it("preserves rotation metadata when wrapping a nested RotatingSecretBox", () => {
    const inner = createRotatingSecretBox({
      fallbacks: [key],
      primary: key2,
    });
    const outer = createRotatingSecretBox({
      fallbacks: [key3],
      primary: inner,
    });

    const sealedWithInnerFallback = createSecretBox(key).encrypt(
      "nested-secret"
    );
    const meta = outer.decryptWithMetadata(sealedWithInnerFallback);
    expect(meta).toEqual({
      keyIndex: 0,
      needsRotation: true,
      plaintext: "nested-secret",
    });

    const rotated = outer.rotate(sealedWithInnerFallback);
    expect(rotated.rotated).toBe(true);
    expect(createSecretBox(key2).decrypt(rotated.sealed)).toBe("nested-secret");
    expect(outer.decryptWithMetadata(rotated.sealed).needsRotation).toBe(false);
  });

  it("accepts NodeJS.ProcessEnv and indexed env interfaces with unrelated named properties", () => {
    interface CustomProcessEnv {
      TZ?: string;
      [key: string]: string | undefined;
    }

    const customEnv: CustomProcessEnv = {
      SECRETS_ENCRYPTION_KEY: key.toString("hex"),
      TZ: "UTC",
    };

    const fromCustom = createSecretBoxFromEnv(customEnv);
    expect(fromCustom.decrypt(fromCustom.encrypt("env-ok"))).toBe("env-ok");

    const fromRecord: Readonly<Record<string, string | undefined>> = {
      APP_KEY: "app-secret-value",
    };
    const fromRecordBox = createSecretBoxFromEnv(fromRecord);
    expect(fromRecordBox.decrypt(fromRecordBox.encrypt("rec-ok"))).toBe(
      "rec-ok"
    );

    // Compile-time check for process.env compatibility
    const acceptProcessEnv = () => createSecretBoxFromEnv(process.env);
    expect(typeof acceptProcessEnv).toBe("function");
  });
});

import { Buffer } from "node:buffer";

import { describe, expect, it, vi } from "vitest";

import {
  createRotatingSecretBox,
  createSecretBox,
  isSealedSecret,
} from "./secret-box";
import {
  computeSecretLast4,
  createInMemoryUserSecretsStore,
  createPrismaUserSecretsStore,
  createUserSecretsManager,
  type PrismaUserSecretsClient,
  type UserSecretRecord,
} from "./user-secrets";

const keyV1 = Buffer.alloc(32, 11);
const keyV2 = Buffer.alloc(32, 22);

describe("UserSecretsManager", () => {
  it("encrypts on set, returns only safe summary, and decrypts on get", async () => {
    const fixedDate = new Date("2026-09-04T12:00:00.000Z");
    const store = createInMemoryUserSecretsStore(() => fixedDate);
    const manager = createUserSecretsManager({
      box: createSecretBox(keyV1),
      store,
    });

    const summary = await manager.set({
      kind: "ai:openai",
      userId: "user_1",
      value: "sk-proj-secret-9876",
    });

    expect(summary).toEqual({
      kind: "ai:openai",
      last4: "9876",
      updatedAt: fixedDate,
    });

    // Verify stored row never contains plaintext
    const stored = await store.findUnique({
      kind: "ai:openai",
      userId: "user_1",
    });
    expect(stored).not.toBeNull();
    expect(stored?.ciphertext).not.toContain("sk-proj-secret-9876");
    expect(isSealedSecret(stored?.ciphertext ?? "")).toBe(true);

    // Decrypt back
    expect(
      await manager.get({ kind: "ai:openai", userId: "user_1" })
    ).toBe("sk-proj-secret-9876");
    expect(
      await manager.get({ kind: "ai:anthropic", userId: "user_1" })
    ).toBeNull();
  });

  it("lists summaries sorted by kind and filtered by kindPrefix without leaking secrets", async () => {
    const store = createInMemoryUserSecretsStore();
    const manager = createUserSecretsManager({
      box: createSecretBox(keyV1),
      store,
    });

    await manager.set({ kind: "ai:openai", userId: "u1", value: "sk-live-1111" });
    await manager.set({
      kind: "ai:anthropic",
      userId: "u1",
      value: "sk-ant-2222",
    });
    await manager.set({
      kind: "billing:polar",
      userId: "u1",
      value: "polar_oat_3333",
    });
    await manager.set({ kind: "ai:openai", userId: "u2", value: "sk-live-9999" });

    const aiSummaries = await manager.listSummaries("u1", "ai:");
    expect(aiSummaries.map((s) => [s.kind, s.last4])).toEqual([
      ["ai:anthropic", "2222"],
      ["ai:openai", "1111"],
    ]);
    for (const item of aiSummaries) {
      expect("ciphertext" in item).toBe(false);
    }

    const allU1 = await manager.listSummaries("u1");
    expect(allU1).toHaveLength(3);

    expect(await manager.delete({ kind: "ai:openai", userId: "u1" })).toBe(
      true
    );
    expect(await manager.delete({ kind: "ai:openai", userId: "u1" })).toBe(
      false
    );
    expect(await manager.get({ kind: "ai:openai", userId: "u1" })).toBeNull();
  });

  it("transparently rotates secrets on read when rotateOnRead is enabled", async () => {
    const store = createInMemoryUserSecretsStore();
    const oldManager = createUserSecretsManager({
      box: createSecretBox(keyV1),
      store,
    });
    await oldManager.set({
      kind: "ai:gemini",
      userId: "u1",
      value: "AIza-secret-4321",
    });

    const beforeCiphertext = (
      await store.findUnique({ kind: "ai:gemini", userId: "u1" })
    )?.ciphertext;

    const rotatingManager = createUserSecretsManager({
      box: createRotatingSecretBox({ fallbacks: [keyV1], primary: keyV2 }),
      rotateOnRead: true,
      store,
    });

    const decrypted = await rotatingManager.get({
      kind: "ai:gemini",
      userId: "u1",
    });
    expect(decrypted).toBe("AIza-secret-4321");

    const afterCiphertext = (
      await store.findUnique({ kind: "ai:gemini", userId: "u1" })
    )?.ciphertext;
    expect(afterCiphertext).not.toBe(beforeCiphertext);
    // Now readable strictly by keyV2 alone
    expect(createSecretBox(keyV2).decrypt(afterCiphertext ?? "")).toBe(
      "AIza-secret-4321"
    );
  });

  it("supports explicit rotateSecret()", async () => {
    const store = createInMemoryUserSecretsStore();
    const v1Manager = createUserSecretsManager({
      box: createSecretBox(keyV1),
      store,
    });
    await v1Manager.set({ kind: "ai:groq", userId: "u1", value: "gsk_7777" });

    const rotatingManager = createUserSecretsManager({
      box: createRotatingSecretBox({ fallbacks: [keyV1], primary: keyV2 }),
      store,
    });

    expect(
      await rotatingManager.rotateSecret({ kind: "ai:missing", userId: "u1" })
    ).toEqual({ found: false, rotated: false });

    expect(
      await rotatingManager.rotateSecret({ kind: "ai:groq", userId: "u1" })
    ).toEqual({ found: true, rotated: true });

    // Second rotation is a no-op unless forced
    expect(
      await rotatingManager.rotateSecret({ kind: "ai:groq", userId: "u1" })
    ).toEqual({ found: true, rotated: false });
  });

  it("adapts Prisma-shaped db.userSecret cleanly", async () => {
    const rows = new Map<string, UserSecretRecord>();
    const prismaMock: PrismaUserSecretsClient = {
      userSecret: {
        deleteMany: vi.fn(async ({ where }) => ({
          count: rows.delete(`${where.userId}:${where.kind}`) ? 1 : 0,
        })),
        findMany: vi.fn(async ({ where }) => {
          const out: UserSecretRecord[] = [];
          for (const [k, v] of rows.entries()) {
            if (!k.startsWith(`${where.userId}:`)) {
              continue;
            }
            if (
              where.kind?.startsWith &&
              !v.kind.startsWith(where.kind.startsWith)
            ) {
              continue;
            }
            out.push(v);
          }
          return out.map(({ kind, last4, updatedAt }) => ({
            kind,
            last4,
            updatedAt,
          }));
        }),
        findUnique: vi.fn(
          async ({ where }) =>
            rows.get(`${where.userId_kind.userId}:${where.userId_kind.kind}`) ??
            null
        ),
        upsert: vi.fn(async ({ create, where }) => {
          const record: UserSecretRecord = {
            ciphertext: create.ciphertext,
            kind: create.kind,
            last4: create.last4,
            updatedAt: new Date("2026-09-04T00:00:00.000Z"),
          };
          rows.set(
            `${where.userId_kind.userId}:${where.userId_kind.kind}`,
            record
          );
          return record;
        }),
      },
    };

    const manager = createUserSecretsManager({
      box: createSecretBox(keyV1),
      store: createPrismaUserSecretsStore(prismaMock),
    });

    const saved = await manager.set({
      kind: "ai:mistral",
      userId: "u9",
      value: "ms-key-abcd",
    });
    expect(saved.last4).toBe(computeSecretLast4("ms-key-abcd"));
    expect(await manager.get({ kind: "ai:mistral", userId: "u9" })).toBe(
      "ms-key-abcd"
    );
    expect(await manager.listSummaries("u9", "ai:")).toHaveLength(1);
    expect(await manager.delete({ kind: "ai:mistral", userId: "u9" })).toBe(
      true
    );
  });

  it("guards computeSecretLast4 on short secrets (< 8 chars) to avoid leaking them", async () => {
    expect(computeSecretLast4("")).toBe("");
    expect(computeSecretLast4("a")).toBe("");
    expect(computeSecretLast4("1234")).toBe("");
    expect(computeSecretLast4("sk-1111")).toBe("");
    expect(computeSecretLast4("gsk_7777")).toBe("7777");
    expect(computeSecretLast4("sk-proj-secret-9876")).toBe("9876");

    const store = createInMemoryUserSecretsStore();
    const manager = createUserSecretsManager({
      box: createSecretBox(keyV1),
      store,
    });
    const summary = await manager.set({
      kind: "pin:short",
      userId: "u1",
      value: "123456",
    });
    expect(summary.last4).toBe("");
    expect(await manager.get({ kind: "pin:short", userId: "u1" })).toBe(
      "123456"
    );
  });
});

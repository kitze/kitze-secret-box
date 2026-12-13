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
  type UserSecretsStore,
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

  it("handles supplementary Unicode characters safely in computeSecretLast4", () => {
    expect(computeSecretLast4("abcdefgh🔑abc")).toBe("🔑abc");
    expect(computeSecretLast4("🔑🔑🔑🔑")).toBe("");
    expect(computeSecretLast4("🔑🔑🔑🔑abcd")).toBe("abcd");
    expect(computeSecretLast4("abcd🔑🔑🔑🔑")).toBe("🔑🔑🔑🔑");
  });

  it("does not overwrite a newer concurrent set() during rotateOnRead or rotateSecret()", async () => {
    const baseStore = createInMemoryUserSecretsStore();
    const v1Manager = createUserSecretsManager({
      box: createSecretBox(keyV1),
      store: baseStore,
    });
    await v1Manager.set({
      kind: "ai:openai",
      userId: "u1",
      value: "sk-old-secret-1111",
    });

    const rotatingBox = createRotatingSecretBox({
      fallbacks: [keyV1],
      primary: keyV2,
    });

    // Pause right after findUnique() during get() with rotateOnRead
    let releaseRead!: () => void;
    let reachedPause!: () => void;
    const paused = new Promise<void>((resolve) => {
      reachedPause = resolve;
    });
    const gate = new Promise<void>((resolve) => {
      releaseRead = resolve;
    });

    let pauseNextFind = true;
    const racingStore: UserSecretsStore = {
      ...baseStore,
      findUnique: async (input) => {
        const record = await baseStore.findUnique(input);
        if (pauseNextFind) {
          pauseNextFind = false;
          reachedPause();
          await gate;
        }
        return record;
      },
    };

    const manager = createUserSecretsManager({
      box: rotatingBox,
      rotateOnRead: true,
      store: racingStore,
    });

    const readPromise = manager.get({ kind: "ai:openai", userId: "u1" });
    await paused;

    // Concurrent set() updates to a brand-new secret under keyV2
    await manager.set({
      kind: "ai:openai",
      userId: "u1",
      value: "sk-new-secret-2222",
    });

    releaseRead();
    // The in-flight get returns the value it read, but MUST NOT overwrite the newer secret
    expect(await readPromise).toBe("sk-old-secret-1111");
    expect(await manager.get({ kind: "ai:openai", userId: "u1" })).toBe(
      "sk-new-secret-2222"
    );

    // Same concurrency protection for explicit rotateSecret()
    await v1Manager.set({
      kind: "ai:anthropic",
      userId: "u1",
      value: "sk-ant-old-1111",
    });

    let releaseRotate!: () => void;
    let reachedRotatePause!: () => void;
    const rotatePaused = new Promise<void>((resolve) => {
      reachedRotatePause = resolve;
    });
    const rotateGate = new Promise<void>((resolve) => {
      releaseRotate = resolve;
    });

    let pauseNextRotateFind = true;
    const rotateRacingStore: UserSecretsStore = {
      ...baseStore,
      findUnique: async (input) => {
        const record = await baseStore.findUnique(input);
        if (pauseNextRotateFind) {
          pauseNextRotateFind = false;
          reachedRotatePause();
          await rotateGate;
        }
        return record;
      },
    };

    const rotateManager = createUserSecretsManager({
      box: rotatingBox,
      store: rotateRacingStore,
    });

    const rotatePromise = rotateManager.rotateSecret({
      kind: "ai:anthropic",
      userId: "u1",
    });
    await rotatePaused;

    await rotateManager.set({
      kind: "ai:anthropic",
      userId: "u1",
      value: "sk-ant-new-2222",
    });

    releaseRotate();
    expect(await rotatePromise).toEqual({ found: true, rotated: false });
    expect(
      await rotateManager.get({ kind: "ai:anthropic", userId: "u1" })
    ).toBe("sk-ant-new-2222");

    // And forced rotation with a single-key SecretBox
    let releaseForced!: () => void;
    let reachedForcedPause!: () => void;
    const forcedPaused = new Promise<void>((resolve) => {
      reachedForcedPause = resolve;
    });
    const forcedGate = new Promise<void>((resolve) => {
      releaseForced = resolve;
    });

    let pauseNextForcedFind = true;
    const forcedRacingStore: UserSecretsStore = {
      ...baseStore,
      findUnique: async (input) => {
        const record = await baseStore.findUnique(input);
        if (pauseNextForcedFind) {
          pauseNextForcedFind = false;
          reachedForcedPause();
          await forcedGate;
        }
        return record;
      },
    };

    const forcedManager = createUserSecretsManager({
      box: createSecretBox(keyV2),
      store: forcedRacingStore,
    });

    const forcedPromise = forcedManager.rotateSecret({
      force: true,
      kind: "ai:anthropic",
      userId: "u1",
    });
    await forcedPaused;

    await forcedManager.set({
      kind: "ai:anthropic",
      userId: "u1",
      value: "sk-ant-newest-3333",
    });

    releaseForced();
    expect(await forcedPromise).toEqual({ found: true, rotated: false });
    expect(
      await forcedManager.get({ kind: "ai:anthropic", userId: "u1" })
    ).toBe("sk-ant-newest-3333");
  });

  it("uses atomic updateMany in Prisma store to prevent rotation from clobbering concurrent writes", async () => {
    const rows = new Map<string, UserSecretRecord>();
    const prismaMock: PrismaUserSecretsClient = {
      userSecret: {
        deleteMany: vi.fn(async ({ where }) => ({
          count: rows.delete(`${where.userId}:${where.kind}`) ? 1 : 0,
        })),
        findMany: vi.fn(async () => []),
        findUnique: vi.fn(
          async ({ where }) =>
            rows.get(`${where.userId_kind.userId}:${where.userId_kind.kind}`) ??
            null
        ),
        updateMany: vi.fn(async ({ data, where }) => {
          const key = `${where.userId}:${where.kind}`;
          const existing = rows.get(key);
          if (!existing || existing.ciphertext !== where.ciphertext) {
            return { count: 0 };
          }
          rows.set(key, {
            ...existing,
            ciphertext: data.ciphertext,
            updatedAt: new Date("2026-09-05T00:00:00.000Z"),
          });
          return { count: 1 };
        }),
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

    const store = createPrismaUserSecretsStore(prismaMock);
    const v1Cipher = createSecretBox(keyV1).encrypt("old-secret-1111");
    await store.upsert({
      ciphertext: v1Cipher,
      kind: "ai:openai",
      last4: "1111",
      userId: "u1",
    });

    const v2Cipher = createSecretBox(keyV2).encrypt("new-secret-2222");
    expect(
      await store.updateIfUnchanged?.({
        ciphertext: v2Cipher,
        expectedCiphertext: "wrong-ciphertext",
        kind: "ai:openai",
        userId: "u1",
      })
    ).toBe(false);

    expect(
      await store.updateIfUnchanged?.({
        ciphertext: v2Cipher,
        expectedCiphertext: v1Cipher,
        kind: "ai:openai",
        userId: "u1",
      })
    ).toBe(true);
    expect(prismaMock.userSecret.updateMany).toHaveBeenCalledTimes(2);
  });

  it("requires explicit boolean return from store.delete()", async () => {
    const store = createInMemoryUserSecretsStore();
    const manager = createUserSecretsManager({
      box: createSecretBox(keyV1),
      store,
    });
    await manager.set({ kind: "k", userId: "u1", value: "long-secret-value" });
    expect(await manager.delete({ kind: "k", userId: "u1" })).toBe(true);
    expect(await manager.delete({ kind: "k", userId: "u1" })).toBe(false);

    // Compile-time check: adapters returning Promise<void> from delete() are rejected
    const invalidStore: UserSecretsStore = {
      // @ts-expect-error delete must return Promise<boolean>, not Promise<void>
      delete: async () => {},
      findUnique: async () => null,
      listSummaries: async () => [],
      upsert: async ({ kind, last4 }) => ({
        kind,
        last4,
        updatedAt: new Date(),
      }),
    };
    expect(invalidStore).toBeDefined();
  });

  it("returns defensive copies from in-memory store so mutations cannot corrupt persisted state", async () => {
    const fixedDate = new Date("2026-09-04T12:00:00.000Z");
    const store = createInMemoryUserSecretsStore(() => fixedDate);

    const summary = await store.upsert({
      ciphertext: "v1.a.b.c",
      kind: "ai:openai",
      last4: "1234",
      userId: "u1",
    });
    summary.updatedAt.setTime(0);
    fixedDate.setTime(12345);

    const fetched = await store.findUnique({ kind: "ai:openai", userId: "u1" });
    expect(fetched).not.toBeNull();
    expect(fetched?.updatedAt.toISOString()).toBe("2026-09-04T12:00:00.000Z");

    if (fetched) {
      fetched.ciphertext = "mutated";
      fetched.last4 = "9999";
      fetched.updatedAt.setTime(0);
    }

    const listed = await store.listSummaries({ userId: "u1" });
    expect(listed[0]?.last4).toBe("1234");
    expect(listed[0]?.updatedAt.toISOString()).toBe("2026-09-04T12:00:00.000Z");
    listed[0]?.updatedAt.setTime(0);

    const fetchedAgain = await store.findUnique({
      kind: "ai:openai",
      userId: "u1",
    });
    expect(fetchedAgain?.ciphertext).toBe("v1.a.b.c");
    expect(fetchedAgain?.last4).toBe("1234");
    expect(fetchedAgain?.updatedAt.toISOString()).toBe(
      "2026-09-04T12:00:00.000Z"
    );
  });
});

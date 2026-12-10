import type { RotatingSecretBox, SecretBox } from "./secret-box";

export interface UserSecretSummary {
  kind: string;
  last4: string;
  updatedAt: Date;
}

export interface UserSecretRecord extends UserSecretSummary {
  ciphertext: string;
}

export interface UserSecretIdentifier {
  kind: string;
  userId: string;
}

export interface SetUserSecretInput extends UserSecretIdentifier {
  value: string;
}

export interface UpsertUserSecretRecordInput extends UserSecretIdentifier {
  ciphertext: string;
  last4: string;
}

/**
 * Storage-agnostic persistence interface for per-user encrypted secrets.
 * Unique key is `(userId, kind)`.
 */
export interface UserSecretsStore {
  delete: (input: UserSecretIdentifier) => Promise<boolean | void>;
  findUnique: (
    input: UserSecretIdentifier
  ) => Promise<UserSecretRecord | null>;
  listSummaries: (input: {
    kindPrefix?: string;
    userId: string;
  }) => Promise<UserSecretSummary[]>;
  upsert: (input: UpsertUserSecretRecordInput) => Promise<UserSecretSummary>;
}

/**
 * Structural subset of a Prisma client (`db.userSecret`) for zero-dependency
 * drop-in compatibility with ZTS / Better Auth Prisma schemas.
 */
export interface PrismaUserSecretsClient {
  userSecret: {
    deleteMany: (args: {
      where: { kind: string; userId: string };
    }) => Promise<{ count: number }>;
    findMany: (args: {
      orderBy: { kind: "asc" };
      select: { kind: true; last4: true; updatedAt: true };
      where: { kind?: { startsWith: string }; userId: string };
    }) => Promise<UserSecretSummary[]>;
    findUnique: (args: {
      where: { userId_kind: { kind: string; userId: string } };
    }) => Promise<UserSecretRecord | null>;
    upsert: (args: {
      create: {
        ciphertext: string;
        kind: string;
        last4: string;
        userId: string;
      };
      update: { ciphertext: string; last4: string };
      where: { userId_kind: { kind: string; userId: string } };
    }) => Promise<UserSecretRecord>;
  };
}

export const SECRET_LAST4_MIN_LENGTH = 8;

/**
 * Extracts a safe masked tail (`last4`) suitable for UI display without leaking full secrets.
 * Returns an empty string when the secret is shorter than 8 characters so half or more of a
 * short secret is never exposed in metadata summaries.
 */
export const computeSecretLast4 = (value: string): string =>
  value.length < SECRET_LAST4_MIN_LENGTH ? "" : value.slice(-4);

const isRotatingSecretBox = (
  box: SecretBox | RotatingSecretBox
): box is RotatingSecretBox =>
  "decryptWithMetadata" in box &&
  typeof box.decryptWithMetadata === "function" &&
  "rotate" in box &&
  typeof box.rotate === "function";

export interface UserSecretsManagerOptions {
  /** SecretBox or RotatingSecretBox used for encryption/decryption. */
  box: SecretBox | RotatingSecretBox;
  /**
   * When `true` and `box` is a `RotatingSecretBox`, secrets decrypted via a
   * fallback key are transparently re-encrypted and saved under the primary key.
   */
  rotateOnRead?: boolean;
  /** Storage adapter backing `(userId, kind)` secret rows. */
  store: UserSecretsStore;
}

export interface UserSecretsManager {
  /** Deletes a stored secret for `(userId, kind)`. Returns true if removed. */
  delete: (input: UserSecretIdentifier) => Promise<boolean>;
  /** Reads and decrypts a secret for `(userId, kind)`, or null if missing. */
  get: (input: UserSecretIdentifier) => Promise<string | null>;
  /** Lists non-secret summaries (`{ kind, last4, updatedAt }`) for a user. */
  listSummaries: (
    userId: string,
    kindPrefix?: string
  ) => Promise<UserSecretSummary[]>;
  /**
   * Re-encrypts a single stored secret with the primary key if it currently uses
   * a fallback key (or always when `force` is true).
   */
  rotateSecret: (
    input: UserSecretIdentifier & { force?: boolean }
  ) => Promise<{ found: boolean; rotated: boolean }>;
  /** Encrypts and upserts a secret for `(userId, kind)`, returning its masked summary. */
  set: (input: SetUserSecretInput) => Promise<UserSecretSummary>;
}

/**
 * Creates a storage-agnostic manager for encrypted per-user BYOK secrets
 * keyed by `(userId, kind)` with safe `last4` display summaries.
 */
export const createUserSecretsManager = ({
  box,
  rotateOnRead = false,
  store,
}: UserSecretsManagerOptions): UserSecretsManager => {
  const set = async (input: SetUserSecretInput): Promise<UserSecretSummary> => {
    const ciphertext = box.encrypt(input.value);
    const last4 = computeSecretLast4(input.value);
    const saved = await store.upsert({
      ciphertext,
      kind: input.kind,
      last4,
      userId: input.userId,
    });
    return {
      kind: saved.kind,
      last4: saved.last4,
      updatedAt: saved.updatedAt,
    };
  };

  const get = async (input: UserSecretIdentifier): Promise<string | null> => {
    const record = await store.findUnique(input);
    if (!record) {
      return null;
    }

    if (isRotatingSecretBox(box)) {
      const result = box.decryptWithMetadata(record.ciphertext);
      if (rotateOnRead && result.needsRotation) {
        const rotatedCiphertext = box.encrypt(result.plaintext);
        await store.upsert({
          ciphertext: rotatedCiphertext,
          kind: input.kind,
          last4: record.last4,
          userId: input.userId,
        });
      }
      return result.plaintext;
    }

    return box.decrypt(record.ciphertext);
  };

  const del = async (input: UserSecretIdentifier): Promise<boolean> => {
    const result = await store.delete(input);
    return result ?? true;
  };

  const listSummaries = async (
    userId: string,
    kindPrefix?: string
  ): Promise<UserSecretSummary[]> => {
    const summaries = await store.listSummaries({
      ...(kindPrefix !== undefined ? { kindPrefix } : {}),
      userId,
    });
    return summaries.map(({ kind, last4, updatedAt }) => ({
      kind,
      last4,
      updatedAt,
    }));
  };

  const rotateSecret = async ({
    force = false,
    kind,
    userId,
  }: UserSecretIdentifier & { force?: boolean }): Promise<{
    found: boolean;
    rotated: boolean;
  }> => {
    const record = await store.findUnique({ kind, userId });
    if (!record) {
      return { found: false, rotated: false };
    }

    if (isRotatingSecretBox(box)) {
      const { rotated, sealed } = box.rotate(record.ciphertext, { force });
      if (rotated) {
        await store.upsert({
          ciphertext: sealed,
          kind,
          last4: record.last4,
          userId,
        });
      }
      return { found: true, rotated };
    }

    if (!force) {
      return { found: true, rotated: false };
    }

    const plaintext = box.decrypt(record.ciphertext);
    await store.upsert({
      ciphertext: box.encrypt(plaintext),
      kind,
      last4: record.last4,
      userId,
    });
    return { found: true, rotated: true };
  };

  return {
    delete: del,
    get,
    listSummaries,
    rotateSecret,
    set,
  };
};

/**
 * Adapts a Prisma client (`db.userSecret`) into a `UserSecretsStore`.
 */
export const createPrismaUserSecretsStore = (
  db: PrismaUserSecretsClient
): UserSecretsStore => ({
  delete: async ({ kind, userId }) => {
    const result = await db.userSecret.deleteMany({ where: { kind, userId } });
    return result.count > 0;
  },
  findUnique: ({ kind, userId }) =>
    db.userSecret.findUnique({ where: { userId_kind: { kind, userId } } }),
  listSummaries: ({ kindPrefix, userId }) =>
    db.userSecret.findMany({
      orderBy: { kind: "asc" },
      select: { kind: true, last4: true, updatedAt: true },
      where: {
        ...(kindPrefix ? { kind: { startsWith: kindPrefix } } : {}),
        userId,
      },
    }),
  upsert: async ({ ciphertext, kind, last4, userId }) => {
    const record = await db.userSecret.upsert({
      create: { ciphertext, kind, last4, userId },
      update: { ciphertext, last4 },
      where: { userId_kind: { kind, userId } },
    });
    return {
      kind: record.kind,
      last4: record.last4,
      updatedAt: record.updatedAt,
    };
  },
});

/**
 * In-memory `UserSecretsStore` implementation for tests and local prototyping.
 */
export const createInMemoryUserSecretsStore = (
  now: () => Date = () => new Date()
): UserSecretsStore & { entries: () => Map<string, UserSecretRecord> } => {
  const rows = new Map<string, UserSecretRecord>();
  const rowKey = (userId: string, kind: string) => `${userId}\0${kind}`;

  return {
    delete: ({ kind, userId }) =>
      Promise.resolve(rows.delete(rowKey(userId, kind))),
    entries: () => rows,
    findUnique: ({ kind, userId }) =>
      Promise.resolve(rows.get(rowKey(userId, kind)) ?? null),
    listSummaries: ({ kindPrefix, userId }) => {
      const prefix = `${userId}\0`;
      const results: UserSecretSummary[] = [];
      for (const [key, value] of rows.entries()) {
        if (!key.startsWith(prefix)) {
          continue;
        }
        if (kindPrefix && !value.kind.startsWith(kindPrefix)) {
          continue;
        }
        results.push({
          kind: value.kind,
          last4: value.last4,
          updatedAt: value.updatedAt,
        });
      }
      results.sort((a, b) => a.kind.localeCompare(b.kind));
      return Promise.resolve(results);
    },
    upsert: ({ ciphertext, kind, last4, userId }) => {
      const updatedAt = now();
      const record: UserSecretRecord = { ciphertext, kind, last4, updatedAt };
      rows.set(rowKey(userId, kind), record);
      return Promise.resolve({ kind, last4, updatedAt });
    },
  };
};

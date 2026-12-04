export {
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
  SECRET_BOX_ALGORITHM,
  SECRET_BOX_AUTH_TAG_BYTES,
  SECRET_BOX_DEFAULT_INFO,
  SECRET_BOX_IV_BYTES,
  SECRET_BOX_KEY_BYTES,
  SECRET_BOX_VERSION,
  SecretBoxError,
} from "./secret-box";

export type {
  DeriveKeyOptions,
  EnvLike,
  KeyMaterial,
  ResolveSecretBoxKeyOptions,
  RotatingSecretBox,
  RotatingSecretBoxOptions,
  SecretBox,
  SecretBoxDecryptMetadata,
  SecretBoxErrorCode,
  SecretBoxRotateResult,
} from "./secret-box";

export {
  computeSecretLast4,
  createInMemoryUserSecretsStore,
  createPrismaUserSecretsStore,
  createUserSecretsManager,
} from "./user-secrets";

export type {
  PrismaUserSecretsClient,
  SetUserSecretInput,
  UpsertUserSecretRecordInput,
  UserSecretIdentifier,
  UserSecretRecord,
  UserSecretsManager,
  UserSecretsManagerOptions,
  UserSecretsStore,
  UserSecretSummary,
} from "./user-secrets";

import path from "node:path";
import { fileURLToPath } from "node:url";
import dotenv from "dotenv";
import { z } from "zod";

const ROOT_ENV_PATH = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../../../../.env",
);

// Load root monorepo .env first (documented quickstart), then local fallback without overriding exported env vars.
dotenv.config({ path: ROOT_ENV_PATH });
dotenv.config();

const DEV_JWT_FALLBACK = "prodvet-dev-jwt-secret-change-in-production";
const DEV_ENCRYPTION_FALLBACK = "prodvet-dev-encryption-key-change-in-production";

const envSchema = z
  .object({
    NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
    API_PORT: z.coerce.number().int().positive().default(4000),
    CORS_ORIGIN: z.string().default("http://localhost:3000"),
    APP_WEB_URL: z.string().url().default("http://localhost:3000"),
    DATABASE_URL: z
      .string()
      .min(1)
      .default("postgresql://prodvet:prodvet@localhost:5432/prodvet"),
    REDIS_URL: z.string().min(1).default("redis://localhost:6379"),
    SCANNER_SERVICE_URL: z.string().url().default("http://localhost:8001"),
    JWT_SECRET: z.string().min(16).optional(),
    TOKEN_ENCRYPTION_KEY: z.string().min(16).optional(),
    GITHUB_CLIENT_ID: z.string().optional().default(""),
    GITHUB_CLIENT_SECRET: z.string().optional().default(""),
    GITHUB_CALLBACK_URL: z
      .string()
      .url()
      .default("http://localhost:4000/api/auth/github/callback"),
    GITHUB_WEBHOOK_SECRET: z.string().optional().default(""),
  })
  .transform((data, ctx) => {
    if (data.NODE_ENV === "production") {
      if (!data.JWT_SECRET) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ["JWT_SECRET"],
          message: "JWT_SECRET is required in production",
        });
      }
      if (!data.TOKEN_ENCRYPTION_KEY) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ["TOKEN_ENCRYPTION_KEY"],
          message: "TOKEN_ENCRYPTION_KEY is required in production",
        });
      }
    }

    return {
      ...data,
      JWT_SECRET: data.JWT_SECRET ?? DEV_JWT_FALLBACK,
      TOKEN_ENCRYPTION_KEY: data.TOKEN_ENCRYPTION_KEY ?? DEV_ENCRYPTION_FALLBACK,
    };
  });

export type Env = z.infer<typeof envSchema>;

/**
 * Validate and load environment variables using Zod.
 */
export function loadEnv(raw: NodeJS.ProcessEnv = process.env): Env {
  return envSchema.parse(raw);
}

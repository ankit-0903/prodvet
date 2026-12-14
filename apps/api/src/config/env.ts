import "dotenv/config";
import { z } from "zod";

const envSchema = z.object({
  NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
  API_PORT: z.coerce.number().int().positive().default(4000),
  CORS_ORIGIN: z.string().default("http://localhost:3000"),
  DATABASE_URL: z
    .string()
    .min(1)
    .default("postgresql://prodvet:prodvet@localhost:5432/prodvet"),
  SCANNER_SERVICE_URL: z.string().url().default("http://localhost:8001"),
});

export type Env = z.infer<typeof envSchema>;

/**
 * Validate and load environment variables using Zod.
 */
export function loadEnv(raw: NodeJS.ProcessEnv = process.env): Env {
  return envSchema.parse(raw);
}

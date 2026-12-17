import { describe, expect, it } from "vitest";
import { decryptSecret, encryptSecret, safeEqual } from "../src/utils/crypto.js";
import { signSessionToken, verifySessionToken } from "../src/utils/jwt.js";

describe("crypto helpers", () => {
  const secret = "super-secret-encryption-key-32-chars";

  it("encrypts and decrypts secrets using AES-256-GCM", () => {
    const token = "gho_example_secret_token_12345";
    const encrypted = encryptSecret(token, secret);

    expect(encrypted).not.toContain(token);
    expect(encrypted.split(":")).toHaveLength(3);
    expect(decryptSecret(encrypted, secret)).toBe(token);
  });

  it("rejects tampered ciphertext and wrong decryption keys", () => {
    const encrypted = encryptSecret("gho_secret", secret);
    const [iv, tag, cipher] = encrypted.split(":");
    const tampered = `${iv}:${tag}:AAAA${cipher.slice(4)}`;

    expect(() => decryptSecret(tampered, secret)).toThrow();
    expect(() => decryptSecret(encrypted, "wrong-secret-key-value-here")).toThrow();
  });

  it("performs constant-time equality checks", () => {
    expect(safeEqual("abc123", "abc123")).toBe(true);
    expect(safeEqual("abc123", "abc124")).toBe(false);
    expect(safeEqual("short", "much-longer")).toBe(false);
  });
});

describe("jwt helpers", () => {
  const jwtSecret = "jwt-signing-secret-at-least-16-chars";

  it("signs and verifies valid session tokens", () => {
    const token = signSessionToken(
      { id: "u-1", githubId: 42, username: "ankit-0903" },
      jwtSecret,
    );

    expect(verifySessionToken(token, jwtSecret)).toEqual({
      id: "u-1",
      githubId: 42,
      username: "ankit-0903",
    });
  });

  it("returns null for invalid or wrong-secret JWTs", () => {
    const token = signSessionToken(
      { id: "u-1", githubId: 42, username: "ankit-0903" },
      jwtSecret,
    );

    expect(verifySessionToken(token, "wrong-signing-secret-1234")).toBeNull();
    expect(verifySessionToken("not-a-jwt", jwtSecret)).toBeNull();
  });
});

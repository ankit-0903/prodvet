import { describe, expect, it } from "vitest";
import {
  isValidGitBranchName,
  parseGitHubRepoUrl,
  registerRepositoryBodySchema,
} from "../src/utils/githubUrl.js";

describe("parseGitHubRepoUrl", () => {
  it("parses canonical HTTPS GitHub repo URLs, lowercases identity, and strips .git", () => {
    expect(parseGitHubRepoUrl("https://github.com/Ankit-0903/ProdVet")).toEqual({
      owner: "ankit-0903",
      name: "prodvet",
      canonicalUrl: "https://github.com/ankit-0903/prodvet",
    });

    expect(parseGitHubRepoUrl("  https://github.com/ankit-0903/prodvet.git/  ")).toEqual({
      owner: "ankit-0903",
      name: "prodvet",
      canonicalUrl: "https://github.com/ankit-0903/prodvet",
    });
  });

  it("rejects non-GitHub hosts, HTTP, traversal segments before normalization, and credentials", () => {
    expect(parseGitHubRepoUrl("http://github.com/ankit-0903/prodvet")).toBeNull();
    expect(parseGitHubRepoUrl("https://gitlab.com/ankit-0903/prodvet")).toBeNull();
    expect(parseGitHubRepoUrl("https://github.com/ankit-0903/prodvet/issues")).toBeNull();
    expect(
      parseGitHubRepoUrl("https://github.com/ankit-0903/prodvet/../other"),
    ).toBeNull();
    expect(parseGitHubRepoUrl("https://github.com/ankit-0903/%2e%2e/other")).toBeNull();
    expect(
      parseGitHubRepoUrl("https://user:pass@github.com/ankit-0903/prodvet"),
    ).toBeNull();
    expect(parseGitHubRepoUrl("https://github.com/ankit-0903/..")).toBeNull();
    expect(parseGitHubRepoUrl("not-a-url")).toBeNull();
  });
});

describe("registerRepositoryBodySchema", () => {
  it("validates URL presence and Git refname branch rules", () => {
    expect(isValidGitBranchName("release/v1.0")).toBe(true);
    expect(isValidGitBranchName("release//v1")).toBe(false);
    expect(isValidGitBranchName("branch.lock")).toBe(false);
    expect(isValidGitBranchName("-main")).toBe(false);
    expect(isValidGitBranchName("foo/.hidden")).toBe(false);

    expect(
      registerRepositoryBodySchema.safeParse({
        githubRepoUrl: "https://github.com/ankit-0903/prodvet",
        defaultBranch: "release/v1.0",
      }).success,
    ).toBe(true);

    for (const badBranch of ["../escape", "release//v1", "branch.lock", "-main"]) {
      expect(
        registerRepositoryBodySchema.safeParse({
          githubRepoUrl: "https://github.com/ankit-0903/prodvet",
          defaultBranch: badBranch,
        }).success,
      ).toBe(false);
    }
  });
});

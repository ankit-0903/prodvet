import { describe, expect, it } from "vitest";
import {
  parseGitHubRepoUrl,
  registerRepositoryBodySchema,
} from "../src/utils/githubUrl.js";

describe("parseGitHubRepoUrl", () => {
  it("parses canonical HTTPS GitHub repo URLs and strips .git and trailing slash", () => {
    expect(parseGitHubRepoUrl("https://github.com/ankit-0903/prodvet")).toEqual({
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

  it("rejects non-GitHub hosts, HTTP, extra path segments, and embedded credentials", () => {
    expect(parseGitHubRepoUrl("http://github.com/ankit-0903/prodvet")).toBeNull();
    expect(parseGitHubRepoUrl("https://gitlab.com/ankit-0903/prodvet")).toBeNull();
    expect(parseGitHubRepoUrl("https://github.com/ankit-0903/prodvet/issues")).toBeNull();
    expect(
      parseGitHubRepoUrl("https://user:pass@github.com/ankit-0903/prodvet"),
    ).toBeNull();
    expect(parseGitHubRepoUrl("https://github.com/ankit-0903/..")).toBeNull();
    expect(parseGitHubRepoUrl("not-a-url")).toBeNull();
  });
});

describe("registerRepositoryBodySchema", () => {
  it("validates URL presence and branch safety", () => {
    expect(
      registerRepositoryBodySchema.safeParse({
        githubRepoUrl: "https://github.com/ankit-0903/prodvet",
        defaultBranch: "release/v1.0",
      }).success,
    ).toBe(true);

    expect(
      registerRepositoryBodySchema.safeParse({
        githubRepoUrl: "https://github.com/ankit-0903/prodvet",
        defaultBranch: "../escape",
      }).success,
    ).toBe(false);
  });
});

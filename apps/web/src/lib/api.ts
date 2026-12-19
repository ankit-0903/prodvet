export interface UserProfile {
  id: string;
  githubId: number | null;
  username: string;
  email: string | null;
  avatarUrl: string | null;
  createdAt: string;
}

export interface RepositoryItem {
  id: string;
  userId: string;
  githubRepoUrl: string;
  owner: string;
  name: string;
  defaultBranch: string;
  createdAt: string;
}

export class ApiError extends Error {
  public readonly status: number;
  public readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

const API_BASE_URL = (process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:4000").replace(
  /\/+$/,
  "",
);

/**
 * Return the full URL to initiate GitHub OAuth sign-in.
 */
export function getGitHubLoginUrl(): string {
  return `${API_BASE_URL}/api/auth/github`;
}

async function parseError(response: Response): Promise<ApiError> {
  try {
    const payload = (await response.json()) as { error?: string; message?: string };
    return new ApiError(
      response.status,
      payload.error ?? "request_failed",
      payload.message ?? `Request failed with status ${response.status}`,
    );
  } catch {
    return new ApiError(
      response.status,
      "request_failed",
      `Request failed with status ${response.status}`,
    );
  }
}

async function fetchCsrfToken(): Promise<string> {
  const response = await fetch(`${API_BASE_URL}/api/auth/csrf`, {
    method: "GET",
    credentials: "include",
  });
  if (!response.ok) {
    throw await parseError(response);
  }
  const data = (await response.json()) as { csrfToken: string };
  return data.csrfToken;
}

/**
 * Fetch the currently authenticated user, or null when not signed in.
 */
export async function fetchCurrentUser(): Promise<UserProfile | null> {
  const response = await fetch(`${API_BASE_URL}/api/auth/me`, {
    method: "GET",
    credentials: "include",
  });

  if (response.status === 401) {
    return null;
  }
  if (!response.ok) {
    throw await parseError(response);
  }

  const data = (await response.json()) as { user: UserProfile };
  return data.user;
}

/**
 * Clear the active session cookie and notify the auth audit log.
 */
export async function logoutUser(): Promise<void> {
  const csrfToken = await fetchCsrfToken();
  const response = await fetch(`${API_BASE_URL}/api/auth/logout`, {
    method: "POST",
    credentials: "include",
    headers: {
      "x-csrf-token": csrfToken,
    },
  });
  if (!response.ok) {
    throw await parseError(response);
  }
}

/**
 * List repositories registered by the signed-in user.
 */
export async function listRepositories(): Promise<RepositoryItem[]> {
  const response = await fetch(`${API_BASE_URL}/api/repositories`, {
    method: "GET",
    credentials: "include",
  });
  if (!response.ok) {
    throw await parseError(response);
  }

  const data = (await response.json()) as { repositories: RepositoryItem[] };
  return data.repositories;
}

/**
 * Register a GitHub repository URL for future security audits.
 */
export async function registerRepository(input: {
  githubRepoUrl: string;
  defaultBranch?: string;
}): Promise<RepositoryItem> {
  const csrfToken = await fetchCsrfToken();
  const response = await fetch(`${API_BASE_URL}/api/repositories`, {
    method: "POST",
    credentials: "include",
    headers: {
      "Content-Type": "application/json",
      "x-csrf-token": csrfToken,
    },
    body: JSON.stringify(input),
  });
  if (!response.ok) {
    throw await parseError(response);
  }

  const data = (await response.json()) as { repository: RepositoryItem };
  return data.repository;
}

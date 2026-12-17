export default function HomePage() {
  const checks = [
    {
      title: "Secrets & Env Leaks",
      detail:
        "Detects committed .env files, hardcoded keys, and NEXT_PUBLIC_ secret leaks.",
    },
    {
      title: "Auth & RBAC Gaps",
      detail: "Flags unprotected API routes, permissive CORS, and missing role guards.",
    },
    {
      title: "Fix-or-Rebuild Score",
      detail: "Ranks findings by severity and outputs actionable remediation patches.",
    },
  ];

  return (
    <main className="mx-auto flex max-w-5xl flex-col gap-10 px-6 py-16">
      <header className="space-y-4">
        <span className="inline-flex items-center rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-xs font-medium text-emerald-300">
          Milestone 0 · Foundation Ready
        </span>
        <h1 className="text-4xl font-semibold tracking-tight sm:text-5xl">
          Audit AI-built apps before real users find the gaps.
        </h1>
        <p className="max-w-2xl text-base text-slate-400">
          Connect a GitHub repository to run deterministic static security checks and
          LLM-assisted architecture reviews across your frontend, API, and database layer.
        </p>
      </header>

      <section className="grid gap-4 sm:grid-cols-3">
        {checks.map((item) => (
          <div
            key={item.title}
            className="rounded-xl border border-slate-800 bg-slate-900/60 p-5"
          >
            <h2 className="text-sm font-semibold text-slate-100">{item.title}</h2>
            <p className="mt-2 text-sm text-slate-400">{item.detail}</p>
          </div>
        ))}
      </section>
    </main>
  );
}

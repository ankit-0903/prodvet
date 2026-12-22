from pathlib import Path

from app.analyzers import scan_js_routes
from app.walker import walk_source_files


def test_scan_js_routes_detects_express_missing_auth_and_mass_assignment(tmp_path: Path) -> None:
    (tmp_path / "routes.ts").write_text(
        "\n".join(
            [
                'import { Router } from "express";',
                "const router = Router();",
                "// Commented out: router.post('/ignored', async (req, res) => {});",
                'router.post("/early-unguarded", async (req, res) => {',
                "  await prisma.user.create({ data: req.body });",
                "  res.status(201).json({ ok: true });",
                "});",
                "router.use(requireAuth);",
                'router.post("/guarded-unvalidated", async (req, res) => {',
                "  const { name } = req.body;",
                "  res.json({ name });",
                "});",
                'router.post("/guarded-validated", async (req, res) => {',
                "  const parsed = bodySchema.safeParse(req.body);",
                "  res.json({ ok: parsed.success });",
                "});",
                'router.post("/api/auth/login", async (req, res) => {',
                "  const parsed = loginSchema.safeParse(req.body);",
                "  res.json({ ok: parsed.success });",
                "});",
                'router.post("/admin/webhooks", async (_req, res) => {',
                "  res.json({ ok: true });",
                "});",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    findings = scan_js_routes(walk_source_files(tmp_path))
    by_line = {(item.line_number, item.rule_id) for item in findings}

    assert (4, "ROUTE_EXPRESS_MISSING_AUTH") in by_line
    assert (4, "DB_ORM_MASS_ASSIGNMENT") in by_line
    assert (9, "ROUTE_UNVALIDATED_BODY") in by_line
    assert (9, "ROUTE_EXPRESS_MISSING_AUTH") not in by_line
    assert all(item.line_number != 13 for item in findings)
    assert all(item.line_number != 17 for item in findings)
    # /admin/webhooks sits behind router.use(requireAuth) at line 8, so it is protected here.
    assert len(findings) == 3


def test_scan_js_routes_respects_middleware_order_and_public_routes(tmp_path: Path) -> None:
    (tmp_path / "app.ts").write_text(
        "\n".join(
            [
                'import express from "express";',
                "const app = express();",
                'app.post("/api/webhooks/stripe", async (_req, res) => {',
                "  res.json({ received: true });",
                "});",
                'app.post("/admin/webhooks", async (_req, res) => {',
                "  res.json({ updated: true });",
                "});",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    findings = scan_js_routes(walk_source_files(tmp_path))
    assert len(findings) == 1
    assert findings[0].rule_id == "ROUTE_EXPRESS_MISSING_AUTH"
    assert findings[0].line_number == 6


def test_scan_js_routes_detects_nextjs_app_router_and_pages_api_issues(tmp_path: Path) -> None:
    vuln_app_route = tmp_path / "src" / "app" / "api" / "orders" / "route.ts"
    vuln_app_route.parent.mkdir(parents=True)
    vuln_app_route.write_text(
        "\n".join(
            [
                "export async function POST(request: Request) {",
                "  const payload = await request.json();",
                "  await prisma.order.create({ data: payload });",
                "  return Response.json({ ok: true });",
                "}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    safe_app_route = tmp_path / "src" / "app" / "api" / "projects" / "route.ts"
    safe_app_route.parent.mkdir(parents=True)
    safe_app_route.write_text(
        "\n".join(
            [
                "export const POST = withAuth(async (req: Request) => {",
                "  const body = await req.json();",
                "  const parsed = projectSchema.safeParse(body);",
                "  return Response.json({ ok: parsed.success });",
                "});",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    vuln_pages_route = tmp_path / "src" / "pages" / "api" / "billing.ts"
    vuln_pages_route.parent.mkdir(parents=True)
    vuln_pages_route.write_text(
        "\n".join(
            [
                "export default async function handler(req, res) {",
                "  const amount = req.body.amount;",
                "  res.status(200).json({ amount });",
                "}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    safe_pages_route = tmp_path / "src" / "pages" / "api" / "profile.ts"
    safe_pages_route.write_text(
        "\n".join(
            [
                "export default async function handler(req, res) {",
                "  const session = await getServerSession(req, res, authOptions);",
                "  if (!session) return res.status(401).end();",
                "  const parsed = z.object({ name: z.string() }).safeParse(req.body);",
                "  res.status(200).json({ ok: parsed.success });",
                "}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    findings = scan_js_routes(walk_source_files(tmp_path))
    by_file = {(item.file_path, item.rule_id) for item in findings}

    assert ("src/app/api/orders/route.ts", "ROUTE_NEXTJS_MISSING_AUTH") in by_file
    assert ("src/app/api/orders/route.ts", "DB_ORM_MASS_ASSIGNMENT") in by_file
    assert ("src/pages/api/billing.ts", "ROUTE_NEXTJS_MISSING_AUTH") in by_file
    assert ("src/pages/api/billing.ts", "ROUTE_UNVALIDATED_BODY") in by_file
    assert all(item.file_path != "src/app/api/projects/route.ts" for item in findings)
    assert all(item.file_path != "src/pages/api/profile.ts" for item in findings)


def test_scan_js_routes_regression_pr30_edge_cases(tmp_path: Path) -> None:
    # 1. App Router outside /api/ + destructured { params } signature + export const arrow body
    orders_route = tmp_path / "src" / "app" / "orders" / "route.ts"
    orders_route.parent.mkdir(parents=True)
    orders_route.write_text(
        "\n".join(
            [
                "export async function POST(",
                "  req: Request,",
                "  { params }: { params: Promise<{ id: string }> },",
                ") {",
                "  await prisma.order.create({ data: await req.json() });",
                "  return Response.json({ id: (await params).id });",
                "}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    arrow_route = tmp_path / "src" / "app" / "protected" / "route.ts"
    arrow_route.parent.mkdir(parents=True)
    arrow_route.write_text(
        "\n".join(
            [
                'import { z } from "zod";',
                "const input = z.object({ title: z.string() });",
                "export const POST = async (req: Request) => {",
                "  const session = await getServerSession();",
                "  if (!session) return Response.json({ error: 'unauth' }, { status: 401 });",
                "  const body = await req.json();",
                "  const parsed = input.parse(body);",
                "  return Response.json({ parsed });",
                "};",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    # 2. Pages default handler ident, public filename, look-alike, public body audit
    deferred_page = tmp_path / "pages" / "api" / "invoices.ts"
    deferred_page.parent.mkdir(parents=True)
    deferred_page.write_text(
        "\n".join(
            [
                "const handler = async (req, res) => {",
                "  await prisma.invoice.create({ data: req.body });",
                "  res.status(201).json({ ok: true });",
                "};",
                "export default handler;",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    login_page = tmp_path / "pages" / "api" / "login.ts"
    login_page.write_text(
        "\n".join(
            [
                "export default async function handler(req, res) {",
                "  await prisma.user.create({ data: req.body });",
                "  res.status(200).json({ ok: true });",
                "}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    lookalike_page = tmp_path / "pages" / "api" / "healthcheck-admin.ts"
    lookalike_page.write_text(
        "export default async function handler(_req, res) {\n  res.json({ ok: true });\n}\n",
        encoding="utf-8",
    )

    # 3. Non-router receivers, same-line middleware, prefix scoping, Fastify request.body
    (tmp_path / "non_routes.ts").write_text(
        "\n".join(
            [
                'import axios from "axios";',
                "const cache = new Map<string, string>();",
                'cache.delete("user");',
                'await axios.post("/orders", payload);',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    (tmp_path / "scoped_express.ts").write_text(
        "\n".join(
            [
                'import { Router } from "express";',
                "const sameLine = Router();",
                'sameLine.use(requireAuth); sameLine.post("/items", async (_req, res) => '
                "{ res.json({ ok: true }); });",
                "const scoped = Router();",
                'scoped.use("/private", requireAuth);',
                'scoped.post("/orders", async (request, reply) => {',
                "  await prisma.user.create({ data: request.body });",
                "  reply.send({ ok: true });",
                "});",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    findings = scan_js_routes(walk_source_files(tmp_path))
    by_file = {(item.file_path, item.rule_id) for item in findings}

    assert ("src/app/orders/route.ts", "ROUTE_NEXTJS_MISSING_AUTH") in by_file
    assert ("src/app/orders/route.ts", "DB_ORM_MASS_ASSIGNMENT") in by_file
    assert all(item.file_path != "src/app/protected/route.ts" for item in findings)

    assert ("pages/api/invoices.ts", "ROUTE_NEXTJS_MISSING_AUTH") in by_file
    assert ("pages/api/invoices.ts", "DB_ORM_MASS_ASSIGNMENT") in by_file
    assert ("pages/api/login.ts", "ROUTE_NEXTJS_MISSING_AUTH") not in by_file
    assert ("pages/api/login.ts", "DB_ORM_MASS_ASSIGNMENT") in by_file
    assert ("pages/api/healthcheck-admin.ts", "ROUTE_NEXTJS_MISSING_AUTH") in by_file

    assert all(item.file_path != "non_routes.ts" for item in findings)
    assert ("scoped_express.ts", "ROUTE_EXPRESS_MISSING_AUTH") in by_file
    assert ("scoped_express.ts", "DB_ORM_MASS_ASSIGNMENT") in by_file
    assert sum(1 for item in findings if item.file_path == "scoped_express.ts") == 2

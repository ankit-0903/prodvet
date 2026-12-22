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

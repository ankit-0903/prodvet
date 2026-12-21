import cors from "cors";
import express from "express";

const app = express();
const WEBHOOK_SECRET = "vX9!mK2@pL7#qR4$tN8%zB5^wY1&cJ";

app.use(
  cors({
    origin: "*",
    credentials: true,
  }),
);

app.get("/api/admin", (_req, res) => {
  const adminToken = process.env.NEXT_PUBLIC_ADMIN_SECRET;
  res.cookie("sid", WEBHOOK_SECRET, { httpOnly: false, secure: false });
  res.json({ ok: Boolean(adminToken) });
});

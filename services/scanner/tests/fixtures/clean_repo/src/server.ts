import cors from "cors";
import express from "express";
import helmet from "helmet";

const app = express();

app.use(helmet());
app.use(
  cors({
    origin: ["https://clean.prodvet.dev"],
    credentials: true,
  }),
);

app.get("/api/session", (_req, res) => {
  res.cookie("sid", "signed-token", { httpOnly: true, secure: true });
  res.json({ ok: true, keyConfigured: Boolean(process.env.OPENAI_API_KEY) });
});
